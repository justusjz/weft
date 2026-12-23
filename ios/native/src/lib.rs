//! The bridge between the iOS app and Weft: the C functions of
//! `include/weft.h`, which says how they're used, for the app and its
//! packet tunnel extension. Swift wraps them in `ios/Shared/Weft.swift`.
//!
//! What goes in are C strings; what comes out is JSON, in a C string the
//! caller frees with `weft_string_free`: `{"ok": ...}`, or `{"error":
//! "..."}`. Only the packets have a faster way, `packets`.
//!
//! Handles are numbers in registries, not pointers: using one twice, or
//! after it ended, does nothing. (Except for the packets: looking up a
//! handle for each would take a lock.)

mod packets;

use std::{
    collections::HashMap,
    ffi::{CStr, CString, c_char, c_int},
    io,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    path::PathBuf,
    ptr, slice,
    sync::{
        Arc, Mutex, MutexGuard, Once, OnceLock,
        atomic::{AtomicI64, Ordering},
    },
};

use serde::Deserialize;
use serde_json::{Value, json};
use weft::{
    Ask, Config, Node, Prepared, Record, SystemInfo, Tun,
    enrollment::{self, CollectError, Enrolling, Enrollment, Event, Progress, State, Stored},
    inbound,
};

use packets::{Packets, Received};

type Handle = i64;

/// The next handle, for nodes, enrollments and enrollment threads alike.
fn next_handle() -> Handle {
    static NEXT: AtomicI64 = AtomicI64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Values by handle.
struct Registry<T>(Mutex<Option<HashMap<Handle, T>>>);

impl<T> Registry<T> {
    const fn new() -> Registry<T> {
        Registry(Mutex::new(None))
    }

    fn lock(&self) -> MutexGuard<'_, Option<HashMap<Handle, T>>> {
        // panics end the process
        self.0.lock().unwrap()
    }

    fn insert(&self, handle: Handle, value: T) {
        self.lock()
            .get_or_insert_with(HashMap::new)
            .insert(handle, value);
    }

    fn remove(&self, handle: Handle) -> Option<T> {
        self.lock().as_mut()?.remove(&handle)
    }

    fn with<R>(&self, handle: Handle, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        self.lock().as_mut()?.get_mut(&handle).map(f)
    }
}

/// A running node.
#[derive(Clone)]
struct Running {
    node: Arc<Node>,
    packets: Arc<Packets>,
    /// Whether the node asks the system's DNS servers (the profile has
    /// none of its own): then it follows them to other networks.
    system_dns: bool,
    /// The queries the extension is asking the system, by their IDs: at
    /// most as many as the resolver has waiting (it gets an answer to
    /// each).
    asks: Arc<Mutex<HashMap<u64, Ask>>>,
}

static NODES: Registry<Running> = Registry::new();

/// Enrollments waiting for the user.
static ENROLLING: Registry<Enrolling> = Registry::new();

/// Enrollment threads (a node's, under its handle, or their own), with the
/// answer to the state the app is storing.
static THREADS: Registry<Thread> = Registry::new();

struct Thread {
    enrollment: Arc<Enrollment>,
    storing: Option<Stored>,
}

fn running(handle: Handle) -> Option<Running> {
    NODES.with(handle, |r| r.clone())
}

fn thread(handle: Handle) -> Result<Arc<Enrollment>, String> {
    THREADS
        .with(handle, |t| t.enrollment.clone())
        .ok_or_else(|| "not running".into())
}

// --- strings ------------------------------------------------------------------

/// A C string from Swift; `None` for null.
///
/// # Safety
/// `text` is null, or a C string that lives for the call.
unsafe fn optional(text: *const c_char) -> Option<String> {
    if text.is_null() {
        return None;
    }
    // SAFETY: a C string, as the caller promises
    let text = unsafe { CStr::from_ptr(text) };
    Some(text.to_string_lossy().into_owned())
}

/// Like `optional`, with null as an empty string.
///
/// # Safety
/// As for `optional`.
unsafe fn string(text: *const c_char) -> String {
    // SAFETY: passed on
    unsafe { optional(text) }.unwrap_or_default()
}

/// The JSON for Swift, which frees it.
fn answer(result: Result<Value, String>) -> *mut c_char {
    let json = match result {
        Ok(value) => json!({ "ok": value }),
        Err(message) => json!({ "error": message }),
    };
    // JSON escapes NUL
    CString::new(json.to_string())
        .expect("no NUL in JSON")
        .into_raw()
}

/// Frees a string from this library.
///
/// # Safety
/// `text` is null, or came from one of these functions, and isn't used
/// again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weft_string_free(text: *mut c_char) {
    if !text.is_null() {
        // SAFETY: from `answer`'s `into_raw`, once, as the caller promises
        drop(unsafe { CString::from_raw(text) });
    }
}

fn text(e: impl ToString) -> String {
    e.to_string()
}

// --- nodes --------------------------------------------------------------------

/// A profile, with its enrollment's state and the decisions on its routes
/// if it's enrolled.
fn parse(profile: &str, state: Option<&str>, routes: Option<&str>) -> Result<Config, String> {
    match state {
        None => Config::parse(profile),
        Some(state) => enrollment::config(profile, &State::parse(state).map_err(text)?, routes),
    }
}

fn strings<T: ToString>(items: &[T]) -> Vec<String> {
    items.iter().map(T::to_string).collect()
}

/// # Safety
/// The strings are null or C strings that live for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weft_inspect(
    profile: *const c_char,
    state: *const c_char,
    routes: *const c_char,
) -> *mut c_char {
    // SAFETY: C strings, as the caller promises
    let (profile, state, routes) = unsafe { (string(profile), optional(state), optional(routes)) };
    answer(
        parse(&profile, state.as_deref(), routes.as_deref()).and_then(|config| {
            let interface = weft::inspect(&config).map_err(text)?;
            Ok(json!({
                "name": interface.name,
                "addresses": strings(&interface.addresses),
                "routes": strings(&interface.routes),
                "mtu": interface.mtu,
                "dns": strings(&interface.dns),
                "zones": weft::zones(&config),
            }))
        }),
    )
}

/// # Safety
/// The strings are null or C strings that live for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weft_start(
    profile: *const c_char,
    state: *const c_char,
    routes: *const c_char,
    dns_servers: *const c_char,
) -> *mut c_char {
    // SAFETY: C strings, as the caller promises
    let (profile, state, routes, servers) = unsafe {
        (
            string(profile),
            optional(state),
            optional(routes),
            string(dns_servers),
        )
    };
    answer(start(profile, state, routes, &servers).map(Value::from))
}

fn start(
    profile: String,
    state: Option<String>,
    routes: Option<String>,
    servers: &str,
) -> Result<Handle, String> {
    let mut config = parse(&profile, state.as_deref(), routes.as_deref())?;
    let system_dns = config.dns_servers.is_empty();
    let servers = parse_servers(servers);
    if system_dns {
        config.dns_servers = servers.clone();
    }
    log::set_max_level(config.log_level);
    let interface = weft::inspect(&config).map_err(text)?;
    // the enrollment thread's, before the node takes the configuration
    let enrolled = match &state {
        Some(state) => Some((
            State::parse(state).map_err(text)?,
            parse(&profile, Some(state), routes.as_deref())?,
        )),
        None => None,
    };
    let (packets, tun) = Packets::new().map_err(text)?;
    let node = SystemInfo::read(&config)
        .and_then(|system| Prepared::new(config, &system, Tun::Fd(tun)))
        .and_then(Prepared::start)
        .map_err(text)?;
    let node = Arc::new(node);
    let handle = next_handle();
    if let Some((state, config)) = enrolled {
        let apply = apply(
            node.clone(),
            profile,
            routes,
            interface,
            system_dns.then_some(servers),
        );
        match Enrollment::start(&config, &state, apply) {
            Ok(thread) => add_thread(handle, thread),
            Err(e) => {
                node.stop();
                let _ = node.wait();
                return Err(text(e));
            }
        }
    }
    let running = Running {
        node,
        packets: Arc::new(packets),
        system_dns,
        asks: Arc::default(),
    };
    NODES.insert(handle, running);
    Ok(handle)
}

/// What a running node does with a new state from its enrollment thread:
/// reload, unless its TUN device needs other addresses, routes or MTU (the
/// extension then starts it anew, seeing the same in `weft_inspect`); stop
/// after a removal. `routes`: the decisions it started with (the app
/// connects again after new ones).
fn apply(
    node: Arc<Node>,
    profile: String,
    routes: Option<String>,
    interface: weft::Interface,
    servers: Option<Vec<SocketAddr>>,
) -> enrollment::Apply {
    Box::new(move |state: &State| {
        if state.summary().removed {
            node.stop();
            return Ok(());
        }
        let mut config =
            enrollment::config(&profile, state, routes.as_deref()).map_err(io::Error::other)?;
        if weft::inspect(&config)? != interface {
            log::info!("the new certificate needs a new tunnel: the extension starts it anew");
            return Ok(());
        }
        if let Some(servers) = &servers {
            config.dns_servers = servers.clone();
        }
        node.reload(config)
    })
}

/// The system's DNS servers, one per line, on port 53: addresses, those
/// that are link-local with their interface's index (`fe80::1%4`).
fn parse_servers(servers: &str) -> Vec<SocketAddr> {
    let server = |line: &str| match line.split_once('%') {
        None => Some(SocketAddr::new(line.parse::<IpAddr>().ok()?, 53)),
        Some((ip, scope)) => {
            let v6 = SocketAddrV6::new(ip.parse().ok()?, 53, 0, scope.parse().ok()?);
            Some(v6.into())
        }
    };
    servers.lines().filter_map(server).collect()
}

/// # Safety
/// `dns_servers` is null or a C string that lives for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weft_network_changed(handle: Handle, dns_servers: *const c_char) {
    // SAFETY: a C string, as the caller promises
    let servers = unsafe { string(dns_servers) };
    if let Some(running) = running(handle) {
        let servers = match running.system_dns {
            true => parse_servers(&servers),
            false => Vec::new(),
        };
        // it may have stopped meanwhile: `weft_wait` says why
        let _ = running.node.network_changed(servers);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn weft_stop(handle: Handle) {
    if let Some(running) = running(handle) {
        running.node.stop();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn weft_wait(handle: Handle) -> *mut c_char {
    let result = match running(handle) {
        Some(running) => {
            let result = running.node.wait();
            running.packets.close();
            result
        }
        None => Ok(()),
    };
    if let Ok(thread) = thread(handle) {
        thread.stop();
    }
    // the node has stopped: dropping it frees what's left
    NODES.remove(handle);
    answer(Ok(json!(result.err().map(text))))
}

// --- packets ------------------------------------------------------------------

/// The extension's end of a node's packets, as an opaque pointer.
pub struct WeftPackets(Arc<Packets>);

#[unsafe(no_mangle)]
pub extern "C" fn weft_packets_open(handle: Handle) -> *mut WeftPackets {
    match running(handle) {
        Some(running) => Box::into_raw(Box::new(WeftPackets(running.packets))),
        None => ptr::null_mut(),
    }
}

/// # Safety
/// `packets` is from `weft_packets_open`, not freed; `data` points to `len`
/// bytes that live, unchanged, for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weft_packets_send(
    packets: *const WeftPackets,
    data: *const u8,
    len: usize,
) -> bool {
    if packets.is_null() || data.is_null() || len == 0 {
        return false;
    }
    // SAFETY: as the caller promises
    let (packets, data) = unsafe { (&*packets, slice::from_raw_parts(data, len)) };
    packets.0.send(data)
}

/// # Safety
/// `packets` is from `weft_packets_open`, not freed; `data` points to `len`
/// initialized bytes that nothing else uses for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weft_packets_receive(
    packets: *const WeftPackets,
    data: *mut u8,
    len: usize,
    wait: bool,
) -> isize {
    if packets.is_null() || data.is_null() {
        return -1;
    }
    // SAFETY: as the caller promises
    let (packets, data) = unsafe { (&*packets, slice::from_raw_parts_mut(data, len)) };
    match packets.0.receive(data, wait) {
        Received::Packet(n) => n as isize,
        Received::Nothing => 0,
        Received::Closed => -1,
    }
}

/// # Safety
/// `packets` is null, or from `weft_packets_open` and not used again, in no
/// thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weft_packets_free(packets: *mut WeftPackets) {
    if !packets.is_null() {
        // SAFETY: from `into_raw`, once, as the caller promises
        drop(unsafe { Box::from_raw(packets) });
    }
}

// --- DNS ----------------------------------------------------------------------

/// A record from the system (see `weft::Record`).
#[derive(Deserialize)]
struct JsonRecord {
    name: String,
    #[serde(rename = "type")]
    rtype: u16,
    class: u16,
    ttl: u32,
    data: Vec<u8>,
}

#[unsafe(no_mangle)]
pub extern "C" fn weft_dns_next(handle: Handle) -> *mut c_char {
    let next = || {
        let running = running(handle)?;
        let upstream = running.node.upstream()?;
        loop {
            let ask = upstream.next()?;
            let Some(question) = ask.question() else {
                upstream.answer(ask.id, None);
                continue;
            };
            let id = ask.id;
            running.asks.lock().unwrap().insert(id, ask);
            return Some(json!({
                "id": id,
                "name": question.name,
                "type": question.rtype,
                "class": question.class,
            }));
        }
    };
    answer(Ok(next().unwrap_or(Value::Null)))
}

/// # Safety
/// `records` is null or a C string that lives for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weft_dns_answer(
    handle: Handle,
    id: u64,
    rcode: c_int,
    records: *const c_char,
) {
    // SAFETY: a C string, as the caller promises
    let records = unsafe { optional(records) };
    let Some(running) = running(handle) else {
        return;
    };
    let Some(ask) = running.asks.lock().unwrap().remove(&id) else {
        return;
    };
    if let Some(upstream) = running.node.upstream() {
        upstream.answer(id, reply(&ask, rcode, records.as_deref()));
    }
}

/// The reply to `ask`; `None` if there's none, or it can't be made.
fn reply(ask: &Ask, rcode: c_int, records: Option<&str>) -> Option<Vec<u8>> {
    let rcode = u8::try_from(rcode).ok().filter(|r| *r < 16)?;
    let records: Vec<JsonRecord> = match records {
        Some(json) => serde_json::from_str(json).ok()?,
        None => Vec::new(),
    };
    let records: Vec<Record> = records
        .into_iter()
        .map(|r| Record {
            name: r.name,
            rtype: r.rtype,
            class: r.class,
            ttl: r.ttl,
            data: r.data,
        })
        .collect();
    ask.reply(rcode, &records)
}

#[unsafe(no_mangle)]
pub extern "C" fn weft_dns_status(handle: Handle) -> *mut c_char {
    let status = running(handle).and_then(|r| r.node.dns_status());
    answer(serde_json::to_value(status).map_err(text))
}

// --- enrollment ---------------------------------------------------------------

/// # Safety
/// `invite` is null or a C string that lives for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weft_read_invite(invite: *const c_char) -> *mut c_char {
    // SAFETY: a C string, as the caller promises
    let invite = unsafe { string(invite) };
    answer(
        enrollment::read_invite(&invite).map(
            |i| json!({ "server": i.server, "ca": i.ca, "code": i.code, "machine": i.machine }),
        ),
    )
}

/// Where an enrollment is: done (forgotten), or kept under `handle`.
fn went_on(
    handle: Handle,
    enrolling: Enrolling,
    result: Result<Progress, CollectError>,
) -> Result<Value, String> {
    let (keep, value) = match result {
        Ok(Progress::Done(state)) => (false, json!({ "state": state.text() })),
        Ok(Progress::SignIn(url)) => (true, json!({ "handle": handle, "url": url })),
        Ok(Progress::Waiting) => (true, json!({ "handle": handle })),
        Err(e) => {
            let handle = e.again.then_some(handle);
            let value = json!({ "handle": handle, "error": e.message, "again": e.again });
            (e.again, value)
        }
    };
    if keep {
        ENROLLING.insert(handle, enrolling);
    }
    Ok(value)
}

/// # Safety
/// The strings are null or C strings that live for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weft_enroll(
    invite: *const c_char,
    name: *const c_char,
    machine: bool,
) -> *mut c_char {
    // SAFETY: C strings, as the caller promises
    let (invite, name) = unsafe { (string(invite), string(name)) };
    answer(
        enrollment::enroll(&invite, &name, "ios", machine)
            .and_then(|(enrolling, progress)| went_on(next_handle(), enrolling, Ok(progress))),
    )
}

/// # Safety
/// `code` is null or a C string that lives for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weft_collect(handle: Handle, code: *const c_char) -> *mut c_char {
    // SAFETY: a C string, as the caller promises
    let code = unsafe { optional(code) };
    // out of the registry while it's asking the server
    let Some(mut enrolling) = ENROLLING.remove(handle) else {
        return answer(Err("no such enrollment".into()));
    };
    let result = enrolling.collect(code.as_deref());
    answer(went_on(handle, enrolling, result))
}

#[unsafe(no_mangle)]
pub extern "C" fn weft_cancel(handle: Handle) {
    ENROLLING.remove(handle);
}

/// # Safety
/// `state` is null or a C string that lives for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weft_summary(state: *const c_char) -> *mut c_char {
    // SAFETY: a C string, as the caller promises
    let state = unsafe { string(state) };
    answer(State::parse(&state).map_err(text).map(|state| {
        let s = state.summary();
        json!({
            "server": s.server,
            "network": s.network,
            "name": s.name,
            "addresses": s.addresses,
            "groups": s.groups,
            "notAfter": s.not_after,
            "valid": s.valid,
            "removed": s.removed,
            "machine": s.machine,
        })
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn weft_default_profile() -> *mut c_char {
    answer(Ok(enrollment::default_profile().into()))
}

/// # Safety
/// The strings are null or C strings that live for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weft_offers(
    profile: *const c_char,
    state: *const c_char,
    routes: *const c_char,
) -> *mut c_char {
    // SAFETY: C strings, as the caller promises
    let (profile, state, routes) = unsafe { (string(profile), optional(state), optional(routes)) };
    answer(
        parse(&profile, state.as_deref(), routes.as_deref())
            .and_then(|config| serde_json::to_value(enrollment::offers(&config)).map_err(text)),
    )
}

/// # Safety
/// The strings are null or C strings that live for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weft_decide(
    routes: *const c_char,
    names: *const c_char,
    accept: bool,
) -> *mut c_char {
    // SAFETY: C strings, as the caller promises
    let (routes, names) = unsafe { (optional(routes), string(names)) };
    let names: Vec<String> = names.lines().map(String::from).collect();
    answer(enrollment::decide(routes.as_deref(), &names, accept).map(Value::from))
}

#[unsafe(no_mangle)]
pub extern "C" fn weft_machine_decisions() -> *mut c_char {
    answer(Ok(enrollment::machine_decisions().into()))
}

/// # Safety
/// The string is null or a C string that lives for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weft_inbound_rules(profile: *const c_char) -> *mut c_char {
    // SAFETY: a C string, as the caller promises
    let profile = unsafe { string(profile) };
    answer(inbound::list(&profile).and_then(|rules| serde_json::to_value(rules).map_err(text)))
}

/// # Safety
/// The strings are null or C strings that live for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weft_add_inbound_rule(
    profile: *const c_char,
    proto: *const c_char,
    port: *const c_char,
    groups: *const c_char,
) -> *mut c_char {
    // SAFETY: C strings, as the caller promises
    let (profile, proto) = unsafe { (string(profile), string(proto)) };
    // SAFETY: as above
    let (port, groups) = unsafe { (optional(port), optional(groups)) };
    let added = inbound::add(&profile, &proto, port.as_deref(), groups.as_deref());
    answer(added.map(Value::from))
}

/// # Safety
/// The string is null or a C string that lives for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weft_remove_inbound_rule(
    profile: *const c_char,
    index: usize,
) -> *mut c_char {
    // SAFETY: a C string, as the caller promises
    let profile = unsafe { string(profile) };
    answer(inbound::remove(&profile, index).map(Value::from))
}

fn add_thread(handle: Handle, enrollment: Enrollment) {
    let thread = Thread {
        enrollment: Arc::new(enrollment),
        storing: None,
    };
    THREADS.insert(handle, thread);
}

/// # Safety
/// The strings are null or C strings that live for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weft_start_enrollment(
    profile: *const c_char,
    state: *const c_char,
) -> *mut c_char {
    // SAFETY: C strings, as the caller promises
    let (profile, state) = unsafe { (string(profile), string(state)) };
    let start = || {
        let parsed = State::parse(&state).map_err(text)?;
        // the thread renews and polls: no routes needed
        let config = parse(&profile, Some(&state), None)?;
        let thread =
            Enrollment::start(&config, &parsed, Box::new(|_: &State| Ok(()))).map_err(text)?;
        let handle = next_handle();
        add_thread(handle, thread);
        Ok(handle.into())
    };
    answer(start())
}

#[unsafe(no_mangle)]
pub extern "C" fn weft_stop_enrollment(handle: Handle) {
    if let Ok(thread) = thread(handle) {
        thread.stop();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn weft_event(handle: Handle) -> *mut c_char {
    let event = thread(handle).ok().and_then(|t| t.event());
    answer(Ok(match event {
        None => {
            THREADS.remove(handle);
            Value::Null
        }
        Some(Event::Store(state, stored)) => {
            THREADS.with(handle, |t| t.storing = Some(stored));
            json!({ "kind": "store", "state": state.text() })
        }
        Some(Event::Notice(n)) => {
            // Swift's integers are signed
            let signed = |n: u64| n.min(i64::MAX as u64);
            json!({ "kind": "notice", "text": n.text, "id": signed(n.id), "time": signed(n.time) })
        }
        Some(Event::Reauth) => json!({ "kind": "reauth" }),
    }))
}

/// # Safety
/// `error` is null or a C string that lives for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weft_stored(handle: Handle, error: *const c_char) {
    // SAFETY: a C string, as the caller promises
    let error = unsafe { optional(error) };
    if let Some(stored) = THREADS.with(handle, |t| t.storing.take()).flatten() {
        stored.answer(match error {
            None => Ok(()),
            Some(e) => Err(io::Error::other(e)),
        });
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn weft_reauth(handle: Handle) -> *mut c_char {
    answer(
        thread(handle)
            .and_then(|t| t.reauth())
            .map(|url| url.into()),
    )
}

/// # Safety
/// `code` is null or a C string that lives for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weft_reauth_code(handle: Handle, code: *const c_char) -> *mut c_char {
    // SAFETY: a C string, as the caller promises
    let code = unsafe { string(code) };
    let error = match thread(handle) {
        Ok(thread) => thread.reauth_code(&code).err(),
        Err(message) => Some(CollectError {
            message,
            again: false,
        }),
    };
    answer(Ok(match error {
        None => json!({}),
        Some(e) => json!({ "error": e.message, "again": e.again }),
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn weft_refresh(handle: Handle) -> *mut c_char {
    answer(thread(handle).and_then(|t| t.refresh()).map(|refreshed| {
        match refreshed {
            enrollment::Refreshed::Updated => "updated",
            enrollment::Refreshed::Unchanged => "unchanged",
            enrollment::Refreshed::TooSoon => "too_soon",
        }
        .into()
    }))
}

// --- logs and crashes ---------------------------------------------------------

type LogFunction = extern "C" fn(level: c_int, text: *const c_char);

/// Hands the log to Swift, for the system's.
struct Logger(LogFunction);

impl Logger {
    /// `level`: 1 (error) to 5 (trace), 0 for a panic.
    fn write(&self, level: c_int, text: &str) {
        if let Ok(text) = CString::new(text.replace('\0', "\\0")) {
            (self.0)(level, text.as_ptr());
        }
    }
}

impl log::Log for Logger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            self.write(record.level() as c_int, &weft::log_message(record));
        }
    }

    fn flush(&self) {}
}

static LOGGER: OnceLock<Logger> = OnceLock::new();

/// # Safety
/// `crash_file` is null or a C string that lives for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weft_init(crash_file: *const c_char, log: LogFunction) {
    // SAFETY: a C string, as the caller promises
    let crash_file = unsafe { optional(crash_file) }.map(PathBuf::from);
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let logger = LOGGER.get_or_init(|| Logger(log));
        let _ = log::set_logger(logger);
        log::set_max_level(log::LevelFilter::Info);
        // a panic ends the process (panic = "abort"): say why first
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let thread = std::thread::current();
            let text = format!(
                "Weft {}: thread '{}' {info}",
                env!("CARGO_PKG_VERSION"),
                thread.name().unwrap_or("<unnamed>")
            );
            logger.write(0, &text);
            // into a temporary file first, so that nobody reads half of it
            if let Some(path) = &crash_file {
                let temporary = path.with_extension("tmp");
                if std::fs::write(&temporary, &text).is_ok() {
                    let _ = std::fs::rename(&temporary, path);
                }
            }
            default(info);
        }));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn servers_from_the_system() {
        assert_eq!(
            parse_servers("192.0.2.53\n2001:db8::53\nfe80::1%4\nfe80::1%en0\n\nnonsense"),
            [
                "192.0.2.53:53".parse().unwrap(),
                "[2001:db8::53]:53".parse().unwrap(),
                SocketAddr::from(SocketAddrV6::new("fe80::1".parse().unwrap(), 53, 0, 4)),
            ]
        );
    }

    #[test]
    fn unknown_handles_do_nothing() {
        assert!(running(12345).is_none());
        assert!(weft_packets_open(12345).is_null());
        weft_stop(12345);
        let ended = weft_wait(12345);
        // SAFETY: from the library, freed once
        let json = unsafe { CStr::from_ptr(ended) }
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(json, r#"{"ok":null}"#);
        // SAFETY: as above
        unsafe { weft_string_free(ended) };
    }

    #[test]
    fn dns_replies() {
        let msg = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04corp\x00\x00\x01\x00\x01";
        let ask = Ask {
            id: 7,
            msg: msg.to_vec(),
        };
        let records =
            r#"[{"name": "corp.", "type": 1, "class": 1, "ttl": 60, "data": [10, 0, 0, 1]}]"#;
        let answered = reply(&ask, 0, Some(records)).unwrap();
        assert_eq!(answered[7], 1);
        assert!(answered.ends_with(&[0, 4, 10, 0, 0, 1]));
        assert_eq!(reply(&ask, 3, None).unwrap()[3] & 0xf, 3);
        assert_eq!(reply(&ask, -1, None), None);
        assert_eq!(reply(&ask, 0, Some("nonsense")), None);
    }
}
