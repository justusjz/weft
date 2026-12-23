//! The service with Windows' service manager: installed to start with the
//! computer, and started again if it crashes.

#![allow(unsafe_code)]

use std::{
    ffi::OsStr,
    io,
    path::Path,
    ptr,
    sync::OnceLock,
    time::{Duration, Instant},
};

use crossbeam_channel::{Receiver, Sender, bounded};
use windows_sys::Win32::{
    Foundation::{
        ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST,
        ERROR_SERVICE_EXISTS, NO_ERROR,
    },
    System::Services::{
        ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
        CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
        RegisterServiceCtrlHandlerExW, SC_ACTION, SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_CONNECT,
        SC_MANAGER_CREATE_SERVICE, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
        SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION,
        SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN,
        SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW,
        SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING,
        SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
        StartServiceCtrlDispatcherW, StartServiceW,
    },
};

use super::wintun::wide;

const NAME: &str = "WeftService";

type Main = fn(Receiver<()>) -> io::Result<()>;

/// What the service's main function runs, and how the control handler
/// tells it to stop.
static MAIN: OnceLock<Main> = OnceLock::new();
static STOP: OnceLock<Sender<()>> = OnceLock::new();

/// In the process Windows started as the service: run `main`, which
/// returns soon after its channel gets a message.
pub fn run(main: Main) -> io::Result<()> {
    let _ = MAIN.set(main);
    let mut name = wide(OsStr::new(NAME));
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: a table that ends with an empty entry; returns when the
    // service has stopped
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn report(handle: SERVICE_STATUS_HANDLE, state: u32, exit_code: u32) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        // the nodes get 10 seconds
        dwWaitHint: 15_000,
    };
    // SAFETY: the handle from RegisterServiceCtrlHandlerExW, and a live
    // status
    unsafe { SetServiceStatus(handle, &status) };
}

unsafe extern "system" fn service_main(_count: u32, _arguments: *mut windows_sys::core::PWSTR) {
    let (stop, stopped) = bounded(1);
    let _ = STOP.set(stop);
    let name = wide(OsStr::new(NAME));
    // SAFETY: a zero-terminated name, and a handler for the process's
    // lifetime, without a context
    let handle =
        unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(handler), ptr::null()) };
    if handle.is_null() {
        return;
    }
    report(handle, SERVICE_RUNNING, NO_ERROR);
    let result = match MAIN.get() {
        Some(main) => main(stopped),
        None => Ok(()),
    };
    if let Err(e) = &result {
        log::error!("{e}");
    }
    let code = match result {
        Ok(()) => NO_ERROR,
        Err(e) => e.raw_os_error().map_or(1, |e| e as u32),
    };
    report(handle, SERVICE_STOPPED, code);
}

unsafe extern "system" fn handler(
    control: u32,
    _event: u32,
    _data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(stop) = STOP.get() {
                let _ = stop.try_send(());
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

/// A handle of the service manager's.
struct Handle(SC_HANDLE);

impl Handle {
    fn new(handle: SC_HANDLE) -> io::Result<Handle> {
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Handle(handle))
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: a live handle that's ours
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn is(e: &io::Error, code: u32) -> bool {
    e.raw_os_error() == Some(code as i32)
}

fn check(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn manager() -> io::Result<Handle> {
    // SAFETY: null for this computer and its active database
    Handle::new(unsafe {
        OpenSCManagerW(
            ptr::null(),
            ptr::null(),
            SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
        )
    })
}

fn open(manager: &Handle) -> io::Result<Handle> {
    let name = wide(OsStr::new(NAME));
    // SAFETY: a live handle, and a zero-terminated name
    Handle::new(unsafe { OpenServiceW(manager.0, name.as_ptr(), SERVICE_ALL_ACCESS) })
}

/// SYSTEM runs `program` from now on: it has to be in a directory only
/// administrators can write to.
fn check_program(program: &Path) -> io::Result<()> {
    let protected = ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"]
        .iter()
        .filter_map(std::env::var_os)
        .any(|dir| program.starts_with(dir));
    if protected {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{} may be changed by users who aren't administrators, who would then control the \
             service: put weft.exe into a directory in C:\\Program Files",
            program.display()
        ),
    ))
}

pub fn install() -> io::Result<()> {
    let program = std::env::current_exe()?;
    check_program(&program)?;
    let command = wide(OsStr::new(&format!(
        "\"{}\" service run --windows-service",
        program.display()
    )));
    let name = wide(OsStr::new(NAME));
    let display = wide(OsStr::new("Weft"));
    let manager = manager()?;
    // SAFETY: a live handle, and zero-terminated strings; as SYSTEM (null)
    let created = Handle::new(unsafe {
        CreateServiceW(
            manager.0,
            name.as_ptr(),
            display.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            command.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    });
    let service = match created {
        Ok(service) => service,
        // an earlier version's: this program from now on
        Err(e) if is(&e, ERROR_SERVICE_EXISTS) => {
            let service = open(&manager)?;
            stop(&service)?;
            // SAFETY: as above; null: unchanged
            check(unsafe {
                ChangeServiceConfigW(
                    service.0,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    command.as_ptr(),
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                    display.as_ptr(),
                )
            })?;
            service
        }
        Err(e) => return Err(e),
    };
    let mut text = wide(OsStr::new(
        "Connects this computer to Weft networks, for the Weft app.",
    ));
    let description = SERVICE_DESCRIPTIONW {
        lpDescription: text.as_mut_ptr(),
    };
    let mut restart = [SC_ACTION {
        Type: SC_ACTION_RESTART,
        Delay: 5_000,
    }; 3];
    let failure = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 3600,
        lpRebootMsg: ptr::null_mut(),
        lpCommand: ptr::null_mut(),
        cActions: restart.len() as u32,
        lpsaActions: restart.as_mut_ptr(),
    };
    // SAFETY: a live handle, and the structures each level takes
    unsafe {
        check(ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_DESCRIPTION,
            (&raw const description).cast(),
        ))?;
        check(ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            (&raw const failure).cast(),
        ))?;
    }
    // SAFETY: a live handle, no arguments
    match check(unsafe { StartServiceW(service.0, 0, ptr::null()) }) {
        Err(e) if !is(&e, ERROR_SERVICE_ALREADY_RUNNING) => Err(e),
        _ => Ok(()),
    }
}

/// Stop the service, and wait until it has.
fn stop(service: &Handle) -> io::Result<()> {
    let mut status = SERVICE_STATUS::default();
    // SAFETY: a live handle and status; fails if it isn't running
    unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) };
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        // SAFETY: as above
        check(unsafe { QueryServiceStatus(service.0, &mut status) })?;
        if status.dwCurrentState == SERVICE_STOPPED {
            return Ok(());
        }
        if Instant::now() > deadline {
            let doing = match status.dwCurrentState {
                SERVICE_STOP_PENDING => "it's still stopping",
                _ => "it doesn't stop",
            };
            return Err(io::Error::new(io::ErrorKind::TimedOut, doing));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

pub fn uninstall() -> io::Result<()> {
    let manager = manager()?;
    let service = match open(&manager) {
        Err(e) if is(&e, ERROR_SERVICE_DOES_NOT_EXIST) => return Ok(()),
        service => service?,
    };
    stop(&service)?;
    // SAFETY: a live handle
    check(unsafe { DeleteService(service.0) })
}
