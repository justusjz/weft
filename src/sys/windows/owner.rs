//! Whose a pipe is, for the desktop app (`desktop/src/instance.rs`): its
//! starts tell each other over a pipe, whose name another user may take
//! once nobody listens on it. (The service's pipe has `wintun::owned_by_us`
//! for that: SYSTEM and Administrators.)

#![allow(unsafe_code)]

use std::{
    fs::File,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
};

use windows_sys::Win32::{
    Foundation::{HLOCAL, LocalFree},
    Security::{
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        EqualSid, GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_MAX_SID_SIZE, TOKEN_INFORMATION_CLASS, TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER,
        TokenOwner, TokenUser,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

/// A SID of this process's token: `TokenUser` or `TokenOwner`, whose
/// structures both begin with the pointer to it. It points into the buffer
/// that comes with it.
fn token_sid(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> io::Result<(Vec<u64>, PSID)> {
    // the structure, and the SID it points to; aligned for both
    let size =
        size_of::<TOKEN_USER>().max(size_of::<TOKEN_OWNER>()) + SECURITY_MAX_SID_SIZE as usize;
    let mut buffer = vec![0u64; size.div_ceil(8)];
    let mut length = 0;
    // SAFETY: a live token handle, and a buffer of the size given
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer[..]) as u32,
            &mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the system wrote the structure to the start of the buffer,
    // which is aligned for it, and it begins with the pointer
    let sid = unsafe { *buffer.as_ptr().cast::<PSID>() };
    Ok((buffer, sid))
}

/// Whether the object behind `handle` (opened with READ_CONTROL) is this
/// user's: owned by the user, or by whom this process makes the owner of
/// what it creates (Administrators, if it runs elevated).
pub fn owned_like_ours(handle: &File) -> io::Result<bool> {
    let mut token = ptr::null_mut();
    // SAFETY: our own process, and a live out pointer
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new handle that nothing else owns
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let (_user_buffer, user) = token_sid(&token, TokenUser)?;
    let (_owner_buffer, default_owner) = token_sid(&token, TokenOwner)?;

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
    // SAFETY: `owner` points into the live descriptor (null without an
    // owner), the others into their buffers, which live and which the
    // system filled
    let same = !owner.is_null()
        && unsafe { EqualSid(owner, user) != 0 || EqualSid(owner, default_owner) != 0 };
    // SAFETY: allocated by the system above, not used anymore
    unsafe { LocalFree(owner_descriptor as HLOCAL) };
    Ok(same)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn our_files_are_ours() {
        let path = std::env::temp_dir().join(format!("weft-owner-{}", std::process::id()));
        let file = File::create(&path).unwrap();
        assert!(owned_like_ours(&file).unwrap());
        drop(file);
        std::fs::remove_file(path).unwrap();
        // TrustedInstaller's
        let system = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        let system = File::open(system.join("System32").join("kernel32.dll")).unwrap();
        assert!(!owned_like_ours(&system).unwrap());
    }
}
