//! Console events on Windows: Ctrl-C, Ctrl-Break, closing the console,
//! logging off and shutting down all stop the node. Nothing reloads.
//!
//! Windows calls the handler on a thread of its own. For closing, logging
//! off and shutting down, it ends the process once the handler returns
//! (or after about five seconds), so the handler waits until the node has
//! stopped (`Handle::close`), to let it tell its peers.

#![allow(unsafe_code)]

use std::{
    io,
    sync::{Condvar, Mutex, OnceLock},
    time::Duration,
};

use crossbeam_channel::{Receiver, Sender, bounded};
use windows_sys::Win32::{
    Foundation::{FALSE, TRUE},
    System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
        SetConsoleCtrlHandler,
    },
};

use crate::sys::signals::Signal;

/// How long the handler waits for the node to stop, within the five
/// seconds Windows gives it.
const GRACE: Duration = Duration::from_millis(4500);

/// What the handler reaches: where to send events (`None` ends the
/// iteration), and whether the node has stopped.
struct Shared {
    events: Sender<Option<Signal>>,
    closed: Mutex<bool>,
    done: Condvar,
}

static SHARED: OnceLock<Shared> = OnceLock::new();

pub struct Signals(Receiver<Option<Signal>>);

pub struct Handle;

/// (A safe function: a safe `fn` coerces to the unsafe one Windows takes.)
extern "system" fn handler(event: u32) -> i32 {
    let (name, wait) = match event {
        CTRL_C_EVENT => ("Ctrl-C", false),
        CTRL_BREAK_EVENT => ("Ctrl-Break", false),
        CTRL_CLOSE_EVENT => ("console closed", true),
        CTRL_LOGOFF_EVENT => ("logoff", true),
        CTRL_SHUTDOWN_EVENT => ("shutdown", true),
        _ => return FALSE,
    };
    let Some(shared) = SHARED.get() else {
        return FALSE;
    };
    let _ = shared.events.try_send(Some(Signal::Stop(name)));
    if wait {
        let closed = shared.closed.lock().unwrap_or_else(|e| e.into_inner());
        let _ = shared
            .done
            .wait_timeout_while(closed, GRACE, |closed| !*closed);
    }
    TRUE
}

impl Signals {
    pub fn new() -> io::Result<Signals> {
        let (tx, rx) = bounded(8);
        let shared = Shared {
            events: tx,
            closed: Mutex::new(false),
            done: Condvar::new(),
        };
        if SHARED.set(shared).is_err() {
            return Err(io::Error::other("console events are already handled"));
        }
        // SAFETY: a handler with the right signature, for the process's
        // lifetime
        if unsafe { SetConsoleCtrlHandler(Some(handler), TRUE) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Signals(rx))
    }

    pub fn handle(&self) -> Handle {
        Handle
    }

    pub fn forever(&mut self) -> impl Iterator<Item = Signal> + '_ {
        self.0.iter().map_while(|event| event)
    }
}

impl Handle {
    pub fn close(&self) {
        if let Some(shared) = SHARED.get() {
            let _ = shared.events.try_send(None);
            *shared.closed.lock().unwrap_or_else(|e| e.into_inner()) = true;
            shared.done.notify_all();
        }
    }
}

/// (Before `Signals::new()`, this ends the process.)
pub fn stop_self() {
    match SHARED.get() {
        Some(shared) => {
            let _ = shared.events.try_send(Some(Signal::Stop("end of input")));
        }
        None => std::process::exit(0),
    }
}

/// The node's console handler: the parent handles console events, and
/// stops the node. Ctrl-C and Ctrl-Break are ignored; for closing, logging
/// off and shutting down, after which Windows ends every process on the
/// console once its handler returns, it waits for the parent to stop the
/// node (which then exits by itself).
extern "system" fn node_handler(event: u32) -> i32 {
    if matches!(
        event,
        CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT
    ) {
        std::thread::sleep(GRACE);
    }
    TRUE
}

/// In the node (see `node::privsep`): leave console events to the parent.
pub fn leave_to_parent() -> io::Result<()> {
    // SAFETY: a handler that is valid for the process's lifetime
    if unsafe { SetConsoleCtrlHandler(Some(node_handler), TRUE) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
