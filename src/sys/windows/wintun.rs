//! Wintun, the TUN driver for Windows: its DLL, embedded in `weft.exe`
//! (see `vendor/README.md`), written to disk and loaded at runtime.
//!
//! Loading a DLL from a directory others can write to would let them run
//! code in our (privileged) process, so:
//! - the DLL goes into `%ProgramData%\Weft`, which Weft creates with access
//!   for SYSTEM and Administrators only; if it already exists, it must be
//!   owned by one of them, and not be a junction or symlink (anyone may
//!   create directories in `%ProgramData%`, so someone could plant it).
//!   Either way, Weft sets its access rights to theirs alone: the same
//!   directory is `weft enroll`'s default state directory, which an older
//!   version created with the rights it inherits (Users may create files)
//! - Weft reopens the written file read-only, sharing it only for reading:
//!   while that handle is open, nobody can change, rename or delete it.
//!   Through it, Weft checks the file's SHA-256 against the embedded DLL's
//!   and that SYSTEM or Administrators own it (an owner may change its
//!   access rights, or hold a writable mapping from before), and keeps it
//!   open until the DLL is loaded, by its full path. A file that fails is
//!   removed, never written to (its name may be a hard link to another
//!   file), and one that can't be (e.g. held open) is left alone: the DLL
//!   goes to a fresh name
//! - the DLL's own dependencies are only searched for in System32

#![allow(unsafe_code)]

use std::{
    ffi::{OsStr, c_void},
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr,
    sync::OnceLock,
};

use aws_lc_rs::digest::{SHA256, digest};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_ALREADY_EXISTS, GENERIC_READ, HLOCAL, HMODULE, LocalFree},
        NetworkManagement::Ndis::NET_LUID_LH,
        Security::{
            ACL,
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
                SDDL_REVISION_1, SE_FILE_OBJECT, SetSecurityInfo,
            },
            CreateWellKnownSid, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
            IsWellKnownSid, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
            PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE,
            SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_OWNER, TokenOwner,
            WinBuiltinAdministratorsSid, WinLocalSystemSid,
        },
        Storage::FileSystem::{
            CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, READ_CONTROL,
            WRITE_DAC,
        },
        System::{
            LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
    },
    core::{GUID, PCWSTR},
};

#[cfg(target_arch = "x86_64")]
const DLL: &[u8] = include_bytes!("../../../vendor/wintun/bin/amd64/wintun.dll");
#[cfg(target_arch = "x86_64")]
const DLL_SHA256: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
#[cfg(target_arch = "aarch64")]
const DLL: &[u8] = include_bytes!("../../../vendor/wintun/bin/arm64/wintun.dll");
#[cfg(target_arch = "aarch64")]
const DLL_SHA256: &str = "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80";

/// SYSTEM and Administrators: full access, inherited by what's inside; no
/// access list inherited from `%ProgramData%` (protected). Owned by
/// Administrators, as we check: by default, it would be the user in some
/// setups (e.g. without UAC).
const DIRECTORY_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// The same for a file.
const FILE_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

pub type Adapter = *mut c_void;

/// Wintun's functions (see `vendor/wintun/include/wintun.h`).
pub struct Wintun {
    pub create_adapter: unsafe extern "system" fn(PCWSTR, PCWSTR, *const GUID) -> Adapter,
    pub close_adapter: unsafe extern "system" fn(Adapter),
    pub get_adapter_luid: unsafe extern "system" fn(Adapter, *mut NET_LUID_LH),
    set_logger: unsafe extern "system" fn(Option<Logger>),
}

type Logger = unsafe extern "system" fn(i32, u64, PCWSTR);

static WINTUN: OnceLock<Wintun> = OnceLock::new();

/// Wintun, loaded on first use (and then for the process's lifetime).
pub fn wintun() -> io::Result<&'static Wintun> {
    if let Some(wintun) = WINTUN.get() {
        return Ok(wintun);
    }
    let wintun = load()?;
    Ok(WINTUN.get_or_init(|| wintun))
}

pub fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}

/// Call `f` with security attributes for `sddl`, a security descriptor
/// in the Security Descriptor Definition Language.
pub fn with_sddl<T>(sddl: &str, f: impl FnOnce(&SECURITY_ATTRIBUTES) -> T) -> io::Result<T> {
    let sddl = wide(OsStr::new(sddl));
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: a zero-terminated string; the descriptor is allocated by
    // the system and freed below
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let result = f(&attributes);
    // SAFETY: allocated by the system above, not used anymore
    unsafe { LocalFree(descriptor as HLOCAL) };
    Ok(result)
}

fn sha256_hex(data: &[u8]) -> String {
    digest(&SHA256, data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn directory() -> PathBuf {
    let root = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    PathBuf::from(root).join("Weft")
}

/// Create `dir` for SYSTEM and Administrators only, or check that the
/// existing one is theirs (owned by them, not a junction or symlink); either
/// way, its access rights are set to theirs alone, without what it
/// inherits: e.g. a directory in `%ProgramData%` that `weft enroll` created
/// before, which lets Users create files. Files already in it keep their
/// own access rights (see `secure_file`).
pub fn secure_directory(dir: &Path) -> io::Result<()> {
    let path = wide(dir.as_os_str());
    let (created, error) = with_sddl(DIRECTORY_SDDL, |attributes| {
        // SAFETY: a zero-terminated path, and live attributes
        let created = unsafe { CreateDirectoryW(path.as_ptr(), attributes) } != 0;
        (created, io::Error::last_os_error())
    })?;
    if !created && error.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
        return Err(error);
    }
    // checked even if we just created it: someone may have been faster
    let handle = OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir)?;
    let meta = handle.metadata()?;
    if !meta.is_dir()
        || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || !owned_by_us(&handle)?
    {
        return Err(not_ours(dir));
    }
    set_dacl(&handle, DIRECTORY_SDDL)
}

/// If `path` exists: check that it's a plain file owned by SYSTEM or
/// Administrators, and set its access rights to theirs alone.
pub fn secure_file(path: &Path) -> io::Result<()> {
    let handle = match OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    {
        Ok(handle) => handle,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let meta = handle.metadata()?;
    if !meta.is_file()
        || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || !owned_by_us(&handle)?
    {
        return Err(not_ours(path));
    }
    set_dacl(&handle, FILE_SDDL)
}

/// Whether `dir` is Weft's own directory in `%ProgramData%` (the DLL's,
/// and where the networks' directories are), however it's spelled.
pub fn is_directory(dir: &Path) -> bool {
    dir.as_os_str()
        .eq_ignore_ascii_case(directory().as_os_str())
}

/// If `path` exists: check that it's a file or directory owned by SYSTEM
/// or Administrators, and not a junction or link. What an older
/// `weft enroll` left in `%ProgramData%` let Users create files and
/// folders, which keep their owner when the directory's access rights are
/// set: nothing of theirs is taken for ours.
pub fn check_ours(path: &Path) -> io::Result<()> {
    let handle = match OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    {
        Ok(handle) => handle,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if handle.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || !owned_by_us(&handle)?
    {
        return Err(not_ours(path));
    }
    Ok(())
}

/// The contents of the file at `path`, which must be ours (see
/// `check_ours`): checked on the handle that is read.
pub fn read_ours(path: &Path) -> io::Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .access_mode(GENERIC_READ | READ_CONTROL)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || !owned_by_us(&file)?
    {
        return Err(not_ours(path));
    }
    let mut contents = Vec::new();
    file.read_to_end(&mut contents)?;
    Ok(contents)
}

/// A secret file's access rights: its owner, SYSTEM and Administrators.
const SECRET_FILE_SDDL: &str = "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)";

/// Give the file behind `handle` (opened with WRITE_DAC) a secret's
/// access rights (`SECRET_FILE_SDDL`).
pub fn protect_secret(handle: &File) -> io::Result<()> {
    set_dacl(handle, SECRET_FILE_SDDL)
}

/// Replace the access rights of the object behind `handle` (opened with
/// WRITE_DAC) by the DACL of `sddl`, protected from inheritance.
fn set_dacl(handle: &File, sddl: &str) -> io::Result<()> {
    with_sddl(sddl, |attributes| {
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        // SAFETY: a live descriptor from `with_sddl`; the DACL points into it
        if unsafe {
            GetSecurityDescriptorDacl(
                attributes.lpSecurityDescriptor,
                &mut present,
                &mut dacl,
                &mut defaulted,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a live handle opened with WRITE_DAC, and a live DACL
        let result = unsafe {
            SetSecurityInfo(
                handle.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null(),
            )
        };
        match result {
            0 => Ok(()),
            e => Err(io::Error::from_raw_os_error(e as i32)),
        }
    })?
}

/// Let Administrators own what this process creates from now on, if it runs
/// elevated, as Windows does by default with UAC: without it (e.g. the
/// built-in Administrator), the user would, and `owned_by_us` refuses that.
pub fn own_as_administrators() -> io::Result<()> {
    let mut administrators = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut size = SECURITY_MAX_SID_SIZE;
    // SAFETY: a buffer of `size` bytes, enough for any SID
    if unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            ptr::null_mut(),
            administrators.as_mut_ptr().cast(),
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut token = ptr::null_mut();
    // SAFETY: our own process, and a live out pointer
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_DEFAULT, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new handle that nothing else owns
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let owner = TOKEN_OWNER {
        Owner: administrators.as_mut_ptr().cast(),
    };
    // SAFETY: a live token handle; the owner points to a live SID
    if unsafe {
        SetTokenInformation(
            token.as_raw_handle(),
            TokenOwner,
            (&raw const owner).cast(),
            size_of::<TOKEN_OWNER>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Whether the object behind `handle` (opened with READ_CONTROL) is owned
/// by SYSTEM or Administrators.
pub(super) fn owned_by_us(handle: &File) -> io::Result<bool> {
    let mut owner: PSID = ptr::null_mut();
    let mut owner_descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: a live handle opened with read access (READ_CONTROL); the
    // owner points into the descriptor, which is freed below
    let result = unsafe {
        GetSecurityInfo(
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut owner_descriptor,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    // SAFETY: `owner` points into the live descriptor
    let trusted = unsafe {
        IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
            || IsWellKnownSid(owner, WinLocalSystemSid) != 0
    };
    // SAFETY: allocated by the system above, not used anymore
    unsafe { LocalFree(owner_descriptor as HLOCAL) };
    Ok(trusted)
}

fn not_ours(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{} must be owned by Administrators or SYSTEM, and not be a junction or link \
             (Weft creates it): remove it",
            path.display()
        ),
    )
}

/// Write the DLL (unless it's there already), and open it so that nobody
/// can change it while the handle is open; checks its hash and owner
/// through it. Returns the file and its path: if the one at `path` isn't
/// ours and can't be removed (someone planted it before the directory
/// was secured, and may keep it open, or a writable mapping of it), the
/// DLL goes to a fresh name next to it.
fn write_and_lock(path: &Path) -> io::Result<(File, PathBuf)> {
    let open = |path: &Path| {
        OpenOptions::new()
            .read(true)
            .access_mode(GENERIC_READ | READ_CONTROL)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    };
    if let Ok(file) = open(path)
        && let Ok(locked) = check(file)
    {
        return Ok((locked, path.to_owned()));
    }
    // always a new file: an existing name may be a hard link someone made
    // to a file of ours, which writing through it would overwrite
    let write = |path: &Path| -> io::Result<File> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        file.write_all(DLL)?;
        file.sync_all()?;
        drop(file);
        check(open(path)?)
    };
    // the name goes, not what it may link to
    let _ = std::fs::remove_file(path);
    match write(path) {
        Ok(file) => Ok((file, path.to_owned())),
        Err(_) => {
            let mut random = [0u8; 8];
            aws_lc_rs::rand::fill(&mut random).map_err(|_| io::Error::other("no randomness"))?;
            let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
            let stem = path.file_stem().unwrap_or_default().to_string_lossy();
            let fresh = path.with_file_name(format!("{stem}-{suffix}.dll"));
            write(&fresh).map(|file| (file, fresh))
        }
    }
}

/// `file` if it is the embedded DLL (and a plain file owned by SYSTEM or
/// Administrators: whoever owns it may change its access rights).
fn check(mut file: File) -> io::Result<File> {
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other("wintun.dll is a reparse point"));
    }
    if !owned_by_us(&file)? {
        return Err(io::Error::other(
            "wintun.dll isn't owned by Administrators or SYSTEM",
        ));
    }
    let mut contents = Vec::with_capacity(DLL.len());
    file.read_to_end(&mut contents)?;
    if sha256_hex(&contents) != DLL_SHA256 {
        return Err(io::Error::other(
            "wintun.dll doesn't match the embedded one",
        ));
    }
    Ok(file)
}

fn load() -> io::Result<Wintun> {
    let dir = directory();
    secure_directory(&dir)?;
    // named after its hash: another version never overwrites it
    let path = dir.join(format!("wintun-{}.dll", &DLL_SHA256[..16]));
    let (locked, path) = write_and_lock(&path)?;
    let wide_path = wide(path.as_os_str());
    // SAFETY: a zero-terminated path. The file can't change while
    // `locked` is open (see the module's description)
    let module = unsafe {
        LoadLibraryExW(
            wide_path.as_ptr(),
            ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    let error = io::Error::last_os_error();
    // a loaded DLL's file can't be changed either
    drop(locked);
    if module.is_null() {
        return Err(io::Error::new(
            error.kind(),
            format!("can't load {}: {error}", path.display()),
        ));
    }
    let wintun = functions(module)?;
    // SAFETY: a function with the right signature, for the process's
    // lifetime
    unsafe { (wintun.set_logger)(Some(log_wintun)) };
    Ok(wintun)
}

/// The function `name` of `module`, as `F`.
///
/// # Safety
///
/// `F` must be the function's type: a function pointer with its signature.
pub(super) unsafe fn function<F: Copy>(
    module: HMODULE,
    library: &str,
    name: &str,
) -> io::Result<F> {
    assert_eq!(size_of::<F>(), size_of::<usize>(), "not a function pointer");
    let zero_terminated = format!("{name}\0");
    // SAFETY: a loaded module and a zero-terminated name
    let f = unsafe { GetProcAddress(module, zero_terminated.as_ptr()) }
        .ok_or_else(|| io::Error::other(format!("{library} has no {name}")))?;
    // SAFETY: by the caller, F is the function's type, and both are
    // function pointers of the same size
    Ok(unsafe { std::mem::transmute_copy::<unsafe extern "system" fn() -> isize, F>(&f) })
}

fn functions(module: HMODULE) -> io::Result<Wintun> {
    // SAFETY: these are Wintun's functions with the signatures of
    // wintun.h, which the declarations of `Wintun` follow
    unsafe {
        Ok(Wintun {
            create_adapter: function(module, "wintun.dll", "WintunCreateAdapter")?,
            close_adapter: function(module, "wintun.dll", "WintunCloseAdapter")?,
            get_adapter_luid: function(module, "wintun.dll", "WintunGetAdapterLUID")?,
            set_logger: function(module, "wintun.dll", "WintunSetLogger")?,
        })
    }
}

/// Wintun's own messages, in our log at debug level: they're details, and
/// Weft reports what fails itself, through the errors it returns.
unsafe extern "system" fn log_wintun(level: i32, _timestamp: u64, message: PCWSTR) {
    if message.is_null() {
        return;
    }
    // SAFETY: Wintun passes a zero-terminated string
    let len = (0..)
        .take_while(|&i| unsafe { *message.add(i) } != 0)
        .count();
    // SAFETY: `len` units up to the terminator
    let message = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(message, len) });
    let level = match level {
        2 => "error",
        1 => "warning",
        _ => "info",
    };
    log::debug!(source = "wintun", level; "{message}");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The embedded DLL is the vendored one (vendor/README.md).
    #[test]
    fn embedded_dll_matches_its_hash() {
        assert_eq!(sha256_hex(DLL), DLL_SHA256);
    }
}
