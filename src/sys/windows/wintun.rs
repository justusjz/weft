//! Wintun, the TUN driver for Windows: its DLL, embedded in `weft.exe`
//! (see `vendor/README.md`), written to disk and loaded at runtime.
//!
//! Loading a DLL from a directory others can write to would let them run
//! code in our (privileged) process, so:
//! - the DLL goes into `%ProgramData%\Weft`, which Weft creates with access
//!   for SYSTEM and Administrators only; if it already exists, it must be
//!   owned by one of them, and not be a junction or symlink (anyone may
//!   create directories in `%ProgramData%`, so someone could plant it)
//! - Weft reopens the written file read-only, sharing it only for reading:
//!   while that handle is open, nobody can change, rename or delete it.
//!   Through it, Weft checks the file's SHA-256 against the embedded DLL's,
//!   and keeps it open until the DLL is loaded, by its full path
//! - the DLL's own dependencies are only searched for in System32

use std::{
    ffi::{OsStr, c_void},
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
    ptr,
    sync::OnceLock,
};

use aws_lc_rs::digest::{SHA256, digest};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HLOCAL, HMODULE, LocalFree},
        NetworkManagement::Ndis::NET_LUID_LH,
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
                SDDL_REVISION_1, SE_FILE_OBJECT,
            },
            IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
            SECURITY_ATTRIBUTES, WinBuiltinAdministratorsSid, WinLocalSystemSid,
        },
        Storage::FileSystem::{
            CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        },
        System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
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
/// access list inherited from `%ProgramData%` (protected).
const DIRECTORY_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

pub type Adapter = *mut c_void;
pub type Session = *mut c_void;

/// Wintun's functions (see `vendor/wintun/include/wintun.h`).
pub struct Wintun {
    pub create_adapter: unsafe extern "system" fn(PCWSTR, PCWSTR, *const GUID) -> Adapter,
    pub close_adapter: unsafe extern "system" fn(Adapter),
    pub get_adapter_luid: unsafe extern "system" fn(Adapter, *mut NET_LUID_LH),
    pub start_session: unsafe extern "system" fn(Adapter, u32) -> Session,
    pub end_session: unsafe extern "system" fn(Session),
    pub get_read_wait_event: unsafe extern "system" fn(Session) -> HANDLE,
    pub receive_packet: unsafe extern "system" fn(Session, *mut u32) -> *mut u8,
    pub release_receive_packet: unsafe extern "system" fn(Session, *const u8),
    pub allocate_send_packet: unsafe extern "system" fn(Session, u32) -> *mut u8,
    pub send_packet: unsafe extern "system" fn(Session, *const u8),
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
/// existing one is theirs.
fn secure_directory(dir: &Path) -> io::Result<()> {
    let path = wide(dir.as_os_str());
    let (created, error) = with_sddl(DIRECTORY_SDDL, |attributes| {
        // SAFETY: a zero-terminated path, and live attributes
        let created = unsafe { CreateDirectoryW(path.as_ptr(), attributes) } != 0;
        // SAFETY: no preconditions
        (created, unsafe { GetLastError() })
    })?;
    if !created && error != ERROR_ALREADY_EXISTS {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    // checked even if we just created it: someone may have been faster
    let handle = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir)?;
    let meta = handle.metadata()?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(not_ours(dir));
    }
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
    if !trusted {
        return Err(not_ours(dir));
    }
    Ok(())
}

fn not_ours(dir: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{} must be a directory owned by Administrators or SYSTEM (Weft creates it): \
             remove it",
            dir.display()
        ),
    )
}

/// Write the DLL (unless it's there already), and open it so that nobody
/// can change it while the handle is open; checks its hash through it.
fn write_and_lock(path: &Path) -> io::Result<File> {
    let open = || {
        OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    };
    if let Ok(file) = open()
        && let Ok(locked) = check(file)
    {
        return Ok(locked);
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    file.write_all(DLL)?;
    file.sync_all()?;
    drop(file);
    check(open()?)
}

/// `file` if it is the embedded DLL (and a plain file).
fn check(mut file: File) -> io::Result<File> {
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other("wintun.dll is a reparse point"));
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
    let locked = write_and_lock(&path)?;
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
unsafe fn function<F: Copy>(module: HMODULE, name: &str) -> io::Result<F> {
    assert_eq!(size_of::<F>(), size_of::<usize>(), "not a function pointer");
    let zero_terminated = format!("{name}\0");
    // SAFETY: a loaded module and a zero-terminated name
    let f = unsafe { GetProcAddress(module, zero_terminated.as_ptr()) }
        .ok_or_else(|| io::Error::other(format!("wintun.dll has no {name}")))?;
    // SAFETY: by the caller, F is the function's type, and both are
    // function pointers of the same size
    Ok(unsafe { std::mem::transmute_copy::<unsafe extern "system" fn() -> isize, F>(&f) })
}

fn functions(module: HMODULE) -> io::Result<Wintun> {
    // SAFETY: these are Wintun's functions with the signatures of
    // wintun.h, which the declarations of `Wintun` follow
    unsafe {
        Ok(Wintun {
            create_adapter: function(module, "WintunCreateAdapter")?,
            close_adapter: function(module, "WintunCloseAdapter")?,
            get_adapter_luid: function(module, "WintunGetAdapterLUID")?,
            start_session: function(module, "WintunStartSession")?,
            end_session: function(module, "WintunEndSession")?,
            get_read_wait_event: function(module, "WintunGetReadWaitEvent")?,
            receive_packet: function(module, "WintunReceivePacket")?,
            release_receive_packet: function(module, "WintunReleaseReceivePacket")?,
            allocate_send_packet: function(module, "WintunAllocateSendPacket")?,
            send_packet: function(module, "WintunSendPacket")?,
            set_logger: function(module, "WintunSetLogger")?,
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
