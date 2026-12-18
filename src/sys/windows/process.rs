//! Starting the node's process on Windows, sandboxed from the start: in a
//! Less Privileged AppContainer (LPAC), whose access checks need an
//! explicit grant to the AppContainer (or to all restricted application
//! packages) besides the user's, so that the node, although started by
//! SYSTEM or an administrator, can open practically nothing: no files, no
//! registry beyond what `registryRead` allows (which Winsock needs for its
//! configuration), no other processes. It gets the network capabilities to
//! use sockets, and everything else from the parent. A job object ends it
//! with the parent, and allows it no processes of its own.
//!
//! The node gets no console: attached to ours, it could read what's typed
//! there (an administrator's, typically), change the console's modes, and
//! send escape sequences to the terminal. Its standard error is a pipe
//! instead, whose lines we pass on to ours, escaped (`logging::relay`).

#![allow(unsafe_code)]

use std::{
    ffi::OsStr,
    io, mem,
    os::windows::{
        ffi::OsStrExt,
        io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
        process::ExitStatusExt,
    },
    process::ExitStatus,
    ptr,
    thread::{self, JoinHandle},
};

use windows_sys::Win32::{
    Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_ACCESS_DENIED, HANDLE, LocalFree},
    Security::{
        Authorization::ConvertStringSidToSidW,
        CopySid, DeriveCapabilitySidsFromName, FreeSid, GetLengthSid,
        Isolation::{CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName},
        PSID, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES,
    },
    System::{
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        },
        Memory::{LMEM_FIXED, LocalAlloc},
        Threading::{
            CREATE_SUSPENDED, CreateProcessW, DETACHED_PROCESS, EXTENDED_STARTUPINFO_PRESENT,
            GetCurrentProcess, GetExitCodeProcess, InitializeProcThreadAttributeList,
            LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
            PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION, ResumeThread,
            STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute,
        },
    },
};

use super::channel::{Channel, NodeEnd, pipe};
use crate::node::logging;

/// ERROR_ALREADY_EXISTS as an HRESULT.
const HRESULT_ALREADY_EXISTS: i32 = 0x8007_00b7_u32 as i32;
/// `SE_GROUP_ENABLED`: the capabilities count.
const SE_GROUP_ENABLED: u32 = 4;
/// The AppContainer's name: its SID is derived from it.
const APP_CONTAINER: &str = "Weft.Node";
/// internetClient, internetClientServer, privateNetworkClientServer: UDP
/// to and from anywhere (inbound through the parent's sockets).
const NETWORK_CAPABILITIES: [&str; 3] = ["S-1-15-3-1", "S-1-15-3-2", "S-1-15-3-3"];
/// Named capabilities: Winsock reads its configuration from the registry,
/// which an LPAC can't without this.
const NAMED_CAPABILITIES: [&str; 1] = ["registryRead"];
/// `PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT`: LPAC.
const ALL_APPLICATION_PACKAGES_OPT_OUT: u32 = 1;
/// `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED`.
const CHILD_PROCESS_RESTRICTED: u32 = 1;

pub struct Child {
    process: OwnedHandle,
    // ends the node when closed (with us, at the latest)
    _job: OwnedHandle,
    // passes the node's standard error on to ours, until the node ends
    relay: Option<JoinHandle<()>>,
}

impl Child {
    pub fn kill(&mut self) -> io::Result<()> {
        // SAFETY: a process handle of ours
        if unsafe { TerminateProcess(self.process.as_raw_handle(), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Something to kill the node with from another thread.
    pub fn killer(&self) -> Killer {
        Killer(self.process.try_clone().ok())
    }

    /// Whether the node exits within `timeout` (then `wait` won't block).
    pub fn exits_within(&mut self, timeout: std::time::Duration) -> io::Result<bool> {
        Ok(super::event::wait_any(&[self.process.as_handle()], Some(timeout))?.is_some())
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        super::event::wait_any(&[self.process.as_handle()], None)?;
        let mut code = 0u32;
        // SAFETY: as above, and a live value to write to
        if unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &mut code) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // its last lines (an error, typically), before we go on
        if let Some(relay) = self.relay.take() {
            let _ = relay.join();
        }
        Ok(ExitStatus::from_raw(code))
    }
}

/// Kills the node (see `Child::killer`): a handle of its own to the
/// process, so it never names another one.
pub struct Killer(Option<OwnedHandle>);

impl Killer {
    pub fn kill(&self) {
        if let Some(process) = &self.0 {
            // SAFETY: a process handle of ours
            unsafe { TerminateProcess(process.as_raw_handle(), 1) };
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain([0]).collect()
}

/// SIDs, freed with `LocalFree` when dropped.
struct Sids(Vec<PSID>);

impl Drop for Sids {
    fn drop(&mut self) {
        for &sid in &self.0 {
            // SAFETY: allocated by ConvertStringSidToSidW or
            // DeriveCapabilitySidsFromName, freed once
            unsafe { LocalFree(sid as _) };
        }
    }
}

/// The AppContainer's SID, and the capabilities' SIDs.
fn sids() -> io::Result<(Sids, Sids)> {
    let mut container = Sids(Vec::new());
    let mut sid: PSID = ptr::null_mut();
    let name = wide(APP_CONTAINER);
    let display = wide("Weft node");
    // a process can only run in a registered AppContainer: register it
    // the first time (it stays, as for any app), afterwards it exists
    // SAFETY: zero-terminated strings, no capabilities, and a live value
    // to write to
    let hr = unsafe {
        CreateAppContainerProfile(
            name.as_ptr(),
            display.as_ptr(),
            display.as_ptr(),
            ptr::null(),
            0,
            &mut sid,
        )
    };
    if hr == HRESULT_ALREADY_EXISTS {
        // SAFETY: a zero-terminated name, and a live value to write to
        let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
        if hr != 0 {
            return Err(io::Error::from_raw_os_error(hr));
        }
    } else if hr != 0 {
        return Err(io::Error::other(format!(
            "can't register the node's AppContainer (HRESULT {hr:#x})"
        )));
    }
    // both the registered and the derived SID are freed with FreeSid; copy
    // it into one freed with LocalFree, like the others
    container.0.push(local_copy(sid)?);
    let mut capabilities = Sids(Vec::new());
    for text in NETWORK_CAPABILITIES {
        let mut sid: PSID = ptr::null_mut();
        // SAFETY: a zero-terminated SID string, and a live value to write to
        if unsafe { ConvertStringSidToSidW(wide(text).as_ptr(), &mut sid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        capabilities.0.push(sid);
    }
    for name in NAMED_CAPABILITIES {
        let (mut groups, mut group_count) = (ptr::null_mut(), 0u32);
        let (mut sids, mut count) = (ptr::null_mut::<PSID>(), 0u32);
        // SAFETY: a zero-terminated name, and live values to write to
        if unsafe {
            DeriveCapabilitySidsFromName(
                wide(name).as_ptr(),
                &mut groups,
                &mut group_count,
                &mut sids,
                &mut count,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: arrays of that many SIDs, each allocated separately, as
        // the arrays are
        unsafe {
            for i in 0..group_count as usize {
                LocalFree(*groups.add(i) as _);
            }
            LocalFree(groups as _);
            for i in 0..count as usize {
                capabilities.0.push(*sids.add(i));
            }
            LocalFree(sids as _);
        }
    }
    Ok((container, capabilities))
}

/// `sid` (from `CreateAppContainerProfile` or
/// `DeriveAppContainerSidFromAppContainerName`, freed here with `FreeSid`)
/// as a copy allocated with `LocalAlloc`.
fn local_copy(sid: PSID) -> io::Result<PSID> {
    // SAFETY: a valid SID
    let len = unsafe { GetLengthSid(sid) };
    // SAFETY: a fixed allocation of `len` bytes
    let copy = unsafe { LocalAlloc(LMEM_FIXED, len as usize) };
    // SAFETY: `len` bytes each; the original is freed once
    let ok = !copy.is_null() && unsafe { CopySid(len, copy as PSID, sid) } != 0;
    // SAFETY: the derived SID, freed once, as it was allocated
    unsafe { FreeSid(sid) };
    if !ok {
        return Err(io::Error::last_os_error());
    }
    Ok(copy as PSID)
}

/// An inheritable copy of one of our handles, for the node.
fn inheritable(handle: HANDLE) -> io::Result<OwnedHandle> {
    let mut copy = ptr::null_mut();
    // SAFETY: the current process's pseudo-handle, and a handle of ours
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            handle,
            GetCurrentProcess(),
            &mut copy,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new handle that nothing else owns
    Ok(unsafe { OwnedHandle::from_raw_handle(copy) })
}

/// Start the node, with `end` as its standard input and output, and a pipe
/// as its standard error, relayed to ours (if we have one); `channel`
/// learns its process.
pub fn spawn_node(end: NodeEnd, channel: &mut Channel) -> io::Result<Child> {
    let exe = std::env::current_exe()?;
    let (container, capabilities) = sids()?;
    let mut attributes: Vec<SID_AND_ATTRIBUTES> = capabilities
        .0
        .iter()
        .map(|&sid| SID_AND_ATTRIBUTES {
            Sid: sid,
            Attributes: SE_GROUP_ENABLED,
        })
        .collect();
    let security = SECURITY_CAPABILITIES {
        AppContainerSid: container.0[0],
        Capabilities: attributes.as_mut_ptr(),
        CapabilityCount: attributes.len() as u32,
        Reserved: 0,
    };

    // only these handles are inherited
    let stdin = inheritable(end.stdin.as_raw_handle())?;
    let stdout = inheritable(end.stdout.as_raw_handle())?;
    drop(end);
    let our_stderr = std::io::stderr().as_raw_handle();
    // never our own standard error (a console, possibly): a pipe, whose
    // other end we read
    let (relayed, stderr) = if our_stderr.is_null() || our_stderr as isize == -1 {
        (None, None)
    } else {
        let (read, write) = pipe()?;
        (Some(read), Some(inheritable(write.as_raw_handle())?))
    };
    let mut handles: Vec<HANDLE> = vec![stdin.as_raw_handle(), stdout.as_raw_handle()];
    handles.extend(stderr.as_ref().map(|h| h.as_raw_handle()));

    let lpac = ALL_APPLICATION_PACKAGES_OPT_OUT;
    let child_processes = CHILD_PROCESS_RESTRICTED;
    let mut size = 0usize;
    // SAFETY: asking for the size of a list of 4 attributes
    unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 4, 0, &mut size) };
    // u64 for the list's alignment
    let mut buffer = vec![0u64; size.div_ceil(8)];
    let list = buffer.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
    // SAFETY: a buffer of `size` bytes
    if unsafe { InitializeProcThreadAttributeList(list, 4, 0, &mut size) } == 0 {
        return Err(io::Error::last_os_error());
    }
    struct List(LPPROC_THREAD_ATTRIBUTE_LIST);
    impl Drop for List {
        fn drop(&mut self) {
            // SAFETY: an initialized list, deleted once
            unsafe { windows_sys::Win32::System::Threading::DeleteProcThreadAttributeList(self.0) };
        }
    }
    let list = List(list);
    let update = |attribute: usize, value: *const core::ffi::c_void, size: usize| {
        // SAFETY: an initialized list, and a value of `size` bytes that
        // outlives the list (all are locals of this function, declared
        // before it)
        if unsafe {
            UpdateProcThreadAttribute(
                list.0,
                0,
                attribute,
                value,
                size,
                ptr::null_mut(),
                ptr::null(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };
    update(
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
        &security as *const _ as _,
        mem::size_of::<SECURITY_CAPABILITIES>(),
    )?;
    update(
        PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY as usize,
        &lpac as *const _ as _,
        4,
    )?;
    update(
        PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY as usize,
        &child_processes as *const _ as _,
        4,
    )?;
    update(
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
        handles.as_ptr() as _,
        handles.len() * mem::size_of::<HANDLE>(),
    )?;
    let mut startup: STARTUPINFOEXW = Default::default();
    startup.StartupInfo.cb = mem::size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = stdin.as_raw_handle();
    startup.StartupInfo.hStdOutput = stdout.as_raw_handle();
    startup.StartupInfo.hStdError = stderr
        .as_ref()
        .map_or(ptr::null_mut(), |h| h.as_raw_handle());
    startup.lpAttributeList = list.0;
    let application: Vec<u16> = exe.as_os_str().encode_wide().chain([0]).collect();
    let mut command_line = wide(&format!("\"{}\" node", exe.display()));
    let mut info: PROCESS_INFORMATION = Default::default();
    // SAFETY: zero-terminated strings (the command line writable), the
    // extended startup info with a live attribute list, and a live value to
    // write to; the handles in the list are inheritable
    let ok = unsafe {
        CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            // no console: neither ours nor one of its own
            EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | DETACHED_PROCESS,
            ptr::null(),
            ptr::null(),
            &startup.StartupInfo,
            &mut info,
        )
    };
    if ok == 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
            return Err(io::Error::new(
                e.kind(),
                format!(
                    "{e}: the node's sandbox needs read and execute access to {} (as in \
                     Program Files): icacls <file> /grant *S-1-15-2-2:RX",
                    exe.display()
                ),
            ));
        }
        return Err(e);
    }
    // SAFETY: new handles that nothing else owns
    let (process, thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(info.hProcess),
            OwnedHandle::from_raw_handle(info.hThread),
        )
    };
    // only the node writes to the pipe now, so that it ends with the node
    drop(stderr);
    let started = (|| {
        let job = job()?;
        // SAFETY: a job and a process handle of ours
        if unsafe { AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        channel.set_peer(std::os::windows::io::AsHandle::as_handle(&process))?;
        // SAFETY: the suspended thread of the process
        if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    })();
    match started {
        Ok(job) => {
            let relay = relayed
                .map(|read| {
                    thread::Builder::new()
                        .name("node stderr".into())
                        .spawn(move || logging::relay(std::fs::File::from(read)))
                })
                .transpose();
            match relay {
                Ok(relay) => Ok(Child {
                    process,
                    _job: job,
                    relay,
                }),
                Err(e) => {
                    // SAFETY: a process handle of ours
                    unsafe { TerminateProcess(process.as_raw_handle(), 1) };
                    Err(e)
                }
            }
        }
        Err(e) => {
            // SAFETY: a process handle of ours
            unsafe { TerminateProcess(process.as_raw_handle(), 1) };
            Err(e)
        }
    }
}

/// A job that ends its process when closed, and allows it no others.
fn job() -> io::Result<OwnedHandle> {
    // SAFETY: no security attributes or name, both optional
    let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if job.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new handle that nothing else owns
    let job = unsafe { OwnedHandle::from_raw_handle(job) };
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = Default::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    // SAFETY: a job of ours, and limits of the size given
    if unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            &limits as *const _ as _,
            mem::size_of_val(&limits) as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(job)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_and_container() {
        let (container, capabilities) = sids().unwrap();
        assert_eq!(container.0.len(), 1);
        // the three network capabilities, and registryRead
        assert!(capabilities.0.len() >= 4);
    }
}
