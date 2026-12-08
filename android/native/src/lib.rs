//! The JNI bridge: the native methods of the Kotlin object
//! `dev.nefario.weft.Weft`.
//!
//! - `inspect(profile): Interface` checks a profile (a configuration with
//!   inline keys) and says what its TUN device needs, for
//!   `VpnService.Builder`.
//! - `start(profile, tunFd, dnsServers): Long` runs a node on the TUN
//!   device the builder established, and returns a handle.
//! - `networkChanged(handle, dnsServers)`: the underlying network changed
//!   (Wi-Fi, mobile data): tells the peers where we are now.
//! - `stop(handle)` stops it (telling the peers); `await(handle): String?`
//!   waits for the end, and says why if it wasn't `stop`.
//!
//! Handles are numbers in a registry of running nodes, not pointers: using
//! one twice, or after `await`, does nothing. Errors become exceptions:
//! `IllegalArgumentException` for profiles, `IOException` for starting.
//! Logs go to logcat (tag "weft").

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    os::fd::{FromRawFd, OwnedFd},
    sync::{Arc, Mutex, Once},
};

use jni::{
    Env, EnvUnowned, JValue, jni_sig, jni_str,
    objects::{JClass, JObject, JObjectArray, JString},
    strings::JNIString,
    sys::{jint, jlong},
};
use weft::{Config, Node, Prepared, SystemInfo, Tun};

/// Running nodes, by handle.
static NODES: Mutex<Registry> = Mutex::new(Registry {
    next: 1,
    nodes: None,
});

struct Registry {
    next: jlong,
    nodes: Option<HashMap<jlong, Running>>,
}

#[derive(Clone)]
struct Running {
    node: Arc<Node>,
    /// Whether the node asks Android's DNS servers (the profile has none
    /// of its own): then it follows them to other networks.
    android_dns: bool,
}

fn running(handle: jlong) -> Option<Running> {
    let registry = NODES.lock().unwrap();
    registry.nodes.as_ref()?.get(&handle).cloned()
}

fn node(handle: jlong) -> Option<Arc<Node>> {
    running(handle).map(|r| r.node)
}

/// What a native method failed with, as the exception Kotlin sees.
enum Failure {
    Profile(String),
    Io(io::Error),
}

impl Failure {
    fn throw(self, env: &mut Env) {
        let (class, message) = match self {
            Failure::Profile(m) => (jni_str!("java/lang/IllegalArgumentException"), m),
            Failure::Io(e) => (jni_str!("java/io/IOException"), e.to_string()),
        };
        let _ = env.throw_new(class, JNIString::from(message));
    }
}

fn parse(env: &Env, profile: &JString) -> Result<Config, Failure> {
    let text = profile
        .try_to_string(env)
        .map_err(|e| Failure::Profile(e.to_string()))?;
    Config::parse(&text).map_err(Failure::Profile)
}

/// `inspect(profile: String): Interface`
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_inspect<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    profile: JString<'caller>,
) -> JObject<'caller> {
    init_logging();
    unowned
        .with_env(|env| -> jni::errors::Result<JObject<'caller>> {
            let interface = parse(env, &profile).and_then(|config| {
                weft::inspect(&config).map_err(|e| Failure::Profile(e.to_string()))
            });
            let interface = match interface {
                Ok(interface) => interface,
                Err(failure) => {
                    failure.throw(env);
                    return Ok(JObject::null());
                }
            };
            let name = env.new_string(&interface.name)?;
            let addresses = strings(env, interface.addresses.iter().map(ToString::to_string))?;
            let routes = strings(env, interface.routes.iter().map(ToString::to_string))?;
            env.new_object(
                jni_str!("dev/nefario/weft/Interface"),
                jni_sig!((java.lang.String, java.lang.String[], java.lang.String[], jint) -> void),
                &[
                    JValue::Object(&name),
                    JValue::Object(&addresses),
                    JValue::Object(&routes),
                    JValue::Int(jint::from(interface.mtu)),
                ],
            )
        })
        .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// A `String[]`.
fn strings<'local>(
    env: &mut Env<'local>,
    items: impl ExactSizeIterator<Item = String>,
) -> jni::errors::Result<JObjectArray<'local, JString<'local>>> {
    let array = JObjectArray::<JString>::new(env, items.len(), JString::null())?;
    for (i, item) in items.enumerate() {
        let item = env.new_string(item)?;
        array.set_element(env, i, &item)?;
    }
    Ok(array)
}

/// `start(profile: String, tunFd: Int, dnsServers: Array<String>): Long`.
/// Takes ownership of `tunFd` (from `ParcelFileDescriptor.detachFd()`),
/// also if it fails. `dnsServers` are the underlying network's, used
/// unless the profile sets `dns_servers`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_start<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    profile: JString<'caller>,
    tun_fd: jint,
    dns_servers: JObjectArray<'caller, JString<'caller>>,
) -> jlong {
    init_logging();
    if tun_fd < 0 {
        return unowned
            .with_env(|env| -> jni::errors::Result<jlong> {
                Failure::Io(io::Error::other("no TUN device")).throw(env);
                Ok(0)
            })
            .resolve::<jni::errors::ThrowRuntimeExAndDefault>();
    }
    // SAFETY: Kotlin hands us the descriptor (detached from its
    // ParcelFileDescriptor), so nothing else owns or closes it
    let tun = unsafe { OwnedFd::from_raw_fd(tun_fd) };
    unowned
        .with_env(|env| -> jni::errors::Result<jlong> {
            let servers = strings_from(env, &dns_servers)?;
            match start(env, &profile, tun, &servers) {
                Ok(handle) => Ok(handle),
                Err(failure) => {
                    failure.throw(env);
                    Ok(0)
                }
            }
        })
        .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// The items of a `String[]`.
fn strings_from(env: &mut Env, array: &JObjectArray<JString>) -> jni::errors::Result<Vec<String>> {
    (0..array.len(env)?)
        .map(|i| array.get_element(env, i)?.try_to_string(env))
        .collect()
}

fn start(env: &Env, profile: &JString, tun: OwnedFd, servers: &[String]) -> Result<jlong, Failure> {
    let mut config = parse(env, profile)?;
    let android_dns = config.dns_servers.is_empty();
    if android_dns {
        config.dns_servers = dns_servers(servers);
    }
    log::set_max_level(config.log_level);
    let node = SystemInfo::read(&config)
        .and_then(|system| Prepared::new(config, &system, Tun::Fd(tun)))
        .and_then(Prepared::start)
        .map_err(Failure::Io)?;
    let mut registry = NODES.lock().unwrap();
    let handle = registry.next;
    registry.next += 1;
    registry.nodes.get_or_insert_with(HashMap::new).insert(
        handle,
        Running {
            node: Arc::new(node),
            android_dns,
        },
    );
    Ok(handle)
}

/// Android's DNS servers (`InetAddress.hostAddress`), on port 53. A
/// link-local IPv6 address comes with its interface (`fe80::1%wlan0`),
/// which we can't use: it's skipped.
fn dns_servers(servers: &[String]) -> Vec<SocketAddr> {
    servers
        .iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .collect()
}

/// `networkChanged(handle: Long, dnsServers: Array<String>)`: the
/// underlying network changed; `dnsServers` are the new one's. Blocks only
/// briefly (until the node takes the news).
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_networkChanged<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
    servers: JObjectArray<'caller, JString<'caller>>,
) {
    let Some(running) = running(handle) else {
        return;
    };
    unowned
        .with_env(|env| -> jni::errors::Result<()> {
            let servers = if running.android_dns {
                dns_servers(&strings_from(env, &servers)?)
            } else {
                Vec::new()
            };
            // it may have stopped meanwhile: `await` says why
            let _ = running.node.network_changed(servers);
            Ok(())
        })
        .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// `stop(handle: Long)`
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_stop<'caller>(
    _unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
) {
    if let Some(node) = node(handle) {
        node.stop();
    }
}

/// `await(handle: Long): String?`: blocks until the node has stopped (call
/// it from a thread of its own), then releases the handle. `null` after
/// `stop`, otherwise the error that stopped the node.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_await<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
) -> JString<'caller> {
    let result = match node(handle) {
        Some(node) => node.wait(),
        None => Ok(()),
    };
    // the node has stopped: dropping it frees what's left
    if let Some(nodes) = NODES.lock().unwrap().nodes.as_mut() {
        nodes.remove(&handle);
    }
    unowned
        .with_env(|env| -> jni::errors::Result<JString<'caller>> {
            match result {
                Ok(()) => Ok(JString::null()),
                Err(e) => env.new_string(e.to_string()),
            }
        })
        .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

fn init_logging() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = log::set_logger(&logcat::Logcat);
        log::set_max_level(log::LevelFilter::Info);
    });
}

/// A logger for logcat, with the lines Weft logs elsewhere (without the
/// timestamp and level, which logcat has).
mod logcat {
    #[cfg(target_os = "android")]
    use std::ffi::c_char;
    use std::ffi::{CString, c_int};

    use log::{Level, Log, Metadata, Record};

    pub struct Logcat;

    #[cfg(target_os = "android")]
    #[link(name = "log")]
    unsafe extern "C" {
        fn __android_log_write(priority: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    }

    impl Log for Logcat {
        fn enabled(&self, metadata: &Metadata) -> bool {
            metadata.level() <= log::max_level()
        }

        fn log(&self, record: &Record) {
            if !self.enabled(record.metadata()) {
                return;
            }
            // android/log.h
            let priority: c_int = match record.level() {
                Level::Error => 6,
                Level::Warn => 5,
                Level::Info => 4,
                Level::Debug => 3,
                Level::Trace => 2,
            };
            // the message escapes control characters, NUL among them
            let Ok(text) = CString::new(weft::log_message(record)) else {
                return;
            };
            write(priority, &text);
        }

        fn flush(&self) {}
    }

    #[cfg(target_os = "android")]
    fn write(priority: c_int, text: &CString) {
        // SAFETY: both strings are NUL-terminated and outlive the call
        unsafe {
            __android_log_write(priority, c"weft".as_ptr(), text.as_ptr());
        }
    }

    /// Elsewhere (building and testing on Linux): stderr.
    #[cfg(not(target_os = "android"))]
    fn write(_priority: c_int, text: &CString) {
        eprintln!("{}", text.to_string_lossy());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_servers_from_android() {
        let servers = ["192.0.2.53", "2001:db8::53", "fe80::1%wlan0", ""].map(String::from);
        assert_eq!(
            dns_servers(&servers),
            ["192.0.2.53:53", "[2001:db8::53]:53"].map(|s| s.parse::<SocketAddr>().unwrap())
        );
    }

    #[test]
    fn unknown_handles_do_nothing() {
        assert!(node(12345).is_none());
    }
}
