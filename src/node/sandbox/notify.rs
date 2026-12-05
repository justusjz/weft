//! Log mode of the seccomp sandbox (`sandbox = "log"`): a system call
//! outside the allowlist goes to a watcher thread instead of killing the
//! process (`SECCOMP_RET_USER_NOTIF`). The watcher logs it, the first time
//! for each system call number, and then lets the kernel carry it out
//! (`SECCOMP_USER_NOTIF_FLAG_CONTINUE`, Linux 5.5).
//!
//! The kernel documentation warns that "continue" can't be the basis of
//! security decisions (the arguments can change between the check and the
//! call). It isn't one here: log mode lets every call through anyway.
//!
//! The watcher starts before the filter is installed, so the filter doesn't
//! apply to it: it can't end up waiting for itself, and the allowlist needs
//! no `ioctl`. It is still under Landlock and without capabilities.
//!
//! This module has `unsafe` code for the system calls no crate wraps
//! (installing a filter with a listener, and the listener's `ioctl`s). Its
//! API is safe: the kernel only reads the filter during the call, and only
//! writes into the notification structure, which is plain integers.

#![allow(unsafe_code)]

use std::{
    collections::HashSet,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::mpsc,
};

use seccompiler::BpfProgram;

/// Start the watcher, then install `filter` with a listener for it and hand
/// the listener over. Like `seccompiler::apply_filter`, this sets
/// no_new_privs first.
pub fn install_and_watch(filter: &BpfProgram) -> io::Result<()> {
    let (tx, rx) = mpsc::channel::<OwnedFd>();
    std::thread::Builder::new()
        .name("seccomp-log".into())
        .spawn(move || {
            // no listener if installing failed: nothing to watch
            if let Ok(listener) = rx.recv() {
                watch(&listener);
            }
        })?;
    let listener = install(filter)?;
    tx.send(listener)
        .map_err(|_| io::Error::other("the seccomp watcher ended"))?;
    Ok(())
}

fn install(filter: &BpfProgram) -> io::Result<OwnedFd> {
    let mut instructions: Vec<libc::sock_filter> = filter
        .iter()
        .map(|i| libc::sock_filter {
            code: i.code,
            jt: i.jt,
            jf: i.jf,
            k: i.k,
        })
        .collect();
    let program = libc::sock_fprog {
        len: u16::try_from(instructions.len())
            .map_err(|_| io::Error::other("seccomp filter too long"))?,
        filter: instructions.as_mut_ptr(),
    };
    // SAFETY: plain integer arguments
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `program` points to `instructions`, both live for the call;
    // the kernel only copies them
    let fd = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
            &program as *const libc::sock_fprog,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = i32::try_from(fd).map_err(|_| io::Error::other("invalid listener"))?;
    // SAFETY: the kernel just created this descriptor, and nothing else owns
    // it
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Receive notifications until the listener fails. Returning closes it,
/// after which calls outside the allowlist fail with ENOSYS.
fn watch(listener: &OwnedFd) {
    let mut seen = HashSet::new();
    loop {
        let notification = match receive(listener) {
            Ok(n) => n,
            // interrupted, or the calling thread died before we got it
            Err(e) if matches!(e.raw_os_error(), Some(libc::EINTR | libc::ENOENT)) => continue,
            Err(e) => {
                log::error!(
                    error:% = e;
                    "seccomp log mode stopped: system calls outside the allowlist now fail"
                );
                return;
            }
        };
        let data = notification.data;
        // log before letting the call through, in case it's the last thing
        // Weft does
        if seen.insert(data.nr) {
            let args = data
                .args
                .iter()
                .map(|a| format!("{a:#x}"))
                .collect::<Vec<_>>()
                .join(",");
            log::warn!(
                syscall = data.nr,
                args = args.as_str(),
                thread = notification.pid;
                "system call outside the seccomp allowlist (sandbox = true would end Weft \
                 here); only its first call is logged"
            );
        }
        match allow(listener, notification.id) {
            // the calling thread got a signal or died: nothing to continue
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
            Err(e) => log::error!(error:% = e; "can't let a system call continue"),
            Ok(()) => {}
        }
    }
}

fn receive(listener: &OwnedFd) -> io::Result<libc::seccomp_notif> {
    // the kernel requires it zeroed
    let mut notification = libc::seccomp_notif {
        id: 0,
        pid: 0,
        flags: 0,
        data: libc::seccomp_data {
            nr: 0,
            arch: 0,
            instruction_pointer: 0,
            args: [0; 6],
        },
    };
    // SAFETY: the kernel writes a `seccomp_notif` into `notification`
    let result = unsafe {
        libc::ioctl(
            listener.as_raw_fd(),
            libc::SECCOMP_IOCTL_NOTIF_RECV,
            &mut notification as *mut libc::seccomp_notif,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(notification)
}

/// Let the call with notification `id` continue as if the filter had
/// allowed it.
fn allow(listener: &OwnedFd, id: u64) -> io::Result<()> {
    let mut response = libc::seccomp_notif_resp {
        id,
        val: 0,
        error: 0,
        flags: libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32,
    };
    // SAFETY: the kernel reads a `seccomp_notif_resp` from `response`
    let result = unsafe {
        libc::ioctl(
            listener.as_raw_fd(),
            libc::SECCOMP_IOCTL_NOTIF_SEND,
            &mut response as *mut libc::seccomp_notif_resp,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
