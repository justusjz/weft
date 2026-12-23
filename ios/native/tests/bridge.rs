//! The bridge through its C interface, as Swift uses it: on Linux, where a
//! node takes packets without their address family, and otherwise works the
//! same.

use std::{
    ffi::{CStr, CString, c_char, c_int},
    net::UdpSocket,
    ptr,
    time::{Duration, Instant},
};

use serde_json::Value;
use weft_ios::*;

/// A function's result, checked for an error and freed.
fn result(answer: *mut c_char) -> Result<Value, String> {
    // SAFETY: a C string from the library, freed once
    let json: Value = unsafe {
        let json = serde_json::from_slice(CStr::from_ptr(answer).to_bytes()).unwrap();
        weft_string_free(answer);
        json
    };
    match json.get("error") {
        Some(e) => Err(e.as_str().unwrap().to_owned()),
        None => Ok(json["ok"].clone()),
    }
}

fn c(text: &str) -> CString {
    CString::new(text).unwrap()
}

extern "C" fn log(level: c_int, text: *const c_char) {
    // SAFETY: a C string that lives for the call
    let text = unsafe { CStr::from_ptr(text) }.to_string_lossy();
    eprintln!("{level} {text}");
}

fn init() {
    // SAFETY: no crash file
    unsafe { weft_init(ptr::null(), log) };
}

fn free_port() -> u16 {
    let socket = UdpSocket::bind("[::1]:0").unwrap();
    socket.local_addr().unwrap().port()
}

fn start(profile: &CStr) -> i64 {
    // SAFETY: C strings, or null
    result(unsafe { weft_start(profile.as_ptr(), ptr::null(), ptr::null(), c"".as_ptr()) })
        .unwrap()
        .as_i64()
        .unwrap()
}

/// An IPv4 UDP packet from 10.42.0.2 to 10.42.0.1 (without UDP checksum).
fn packet() -> Vec<u8> {
    let payload = b"through the bridge";
    let len = 28 + payload.len();
    let mut p = vec![0u8; 28];
    p[0] = 0x45;
    p[3] = len as u8;
    p[8] = 64;
    p[9] = 17;
    p[12..20].copy_from_slice(&[10, 42, 0, 2, 10, 42, 0, 1]);
    let sum: u32 = p[..20]
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], c[1]])))
        .sum();
    let sum = !((sum >> 16) + (sum & 0xffff)) as u16;
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p[20..22].copy_from_slice(&5000u16.to_be_bytes());
    p[22..24].copy_from_slice(&6000u16.to_be_bytes());
    p[25] = (len - 20) as u8;
    p.extend(payload);
    p
}

#[test]
fn two_nodes() {
    init();
    let (port1, port2) = (free_port().to_string(), free_port().to_string());
    let one = c(&include_str!("../../Tests/Fixtures/node1.toml").replace("PORT", &port1));
    let two = c(&include_str!("../../Tests/Fixtures/node2.toml")
        .replace("PORT", &port2)
        .replace("PEER", &port1));

    // SAFETY: a C string, and nulls
    let interface =
        result(unsafe { weft_inspect(two.as_ptr(), ptr::null(), ptr::null()) }).unwrap();
    assert_eq!(interface["name"], "node2");
    assert_eq!(interface["mtu"], 1280);
    assert_eq!(interface["addresses"][1], "10.42.0.2/24");
    assert_eq!(interface["zones"], Value::Array(vec![]));

    let (a, b) = (start(&one), start(&two));
    let (a_packets, b_packets) = (weft_packets_open(a), weft_packets_open(b));
    let sent = packet();
    // SAFETY: open packets, and live buffers of these lengths
    unsafe {
        assert!(weft_packets_send(b_packets, sent.as_ptr(), sent.len()));
        let mut got = vec![0; 2000];
        let deadline = Instant::now() + Duration::from_secs(10);
        let n = loop {
            match weft_packets_receive(a_packets, got.as_mut_ptr(), got.len(), false) {
                0 if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
                n => break n,
            }
        };
        assert_eq!(n, sent.len() as isize, "nothing came through");
        assert_eq!(got[28..sent.len()], sent[28..]);
    }

    // no resolver: nothing to ask, no status
    assert_eq!(result(weft_dns_next(a)), Ok(Value::Null));
    assert_eq!(result(weft_dns_status(a)), Ok(Value::Null));

    // stopping ends a waiting receive, also after the handle is gone
    let waiting = {
        let packets = a_packets as usize;
        std::thread::spawn(move || {
            let mut buf = vec![0; 2000];
            // SAFETY: freed only after this thread ended
            unsafe { weft_packets_receive(packets as *const _, buf.as_mut_ptr(), buf.len(), true) }
        })
    };
    for handle in [a, b] {
        weft_stop(handle);
        assert_eq!(result(weft_wait(handle)), Ok(Value::Null));
        assert!(weft_packets_open(handle).is_null());
    }
    assert_eq!(waiting.join().unwrap(), -1);
    // SAFETY: each once, and unused from here on
    unsafe {
        weft_packets_free(a_packets);
        weft_packets_free(b_packets);
    }
}

#[test]
fn errors() {
    init();
    // SAFETY: C strings, or null
    unsafe {
        let nonsense = weft_inspect(c"nonsense".as_ptr(), ptr::null(), ptr::null());
        assert!(result(nonsense).is_err());
        assert!(result(weft_read_invite(c"weft://nothing".as_ptr())).is_err());
        assert!(result(weft_summary(ptr::null())).is_err());
        assert!(result(weft_collect(999, ptr::null())).is_err());
        assert!(result(weft_reauth(999)).is_err());
        assert_eq!(result(weft_event(999)), Ok(Value::Null));
    }
}

/// Joining as a machine, which the user has to agree to: run by test.sh.
#[test]
#[ignore = "needs a server (test.sh)"]
fn enrolls_as_a_machine() {
    init();
    let invite = c(&std::env::var("WEFT_TEST_MACHINE").unwrap());
    // SAFETY: C strings or null, for the whole block
    unsafe {
        let info = result(weft_read_invite(invite.as_ptr())).unwrap();
        assert_eq!(info["machine"], true);
        let name = c"kiosk".as_ptr();
        assert!(result(weft_enroll(invite.as_ptr(), name, false)).is_err());
        let progress = result(weft_enroll(invite.as_ptr(), name, true)).unwrap();
        let state = c(progress["state"].as_str().unwrap());
        assert_eq!(
            result(weft_summary(state.as_ptr())).unwrap()["machine"],
            true
        );
        let profile = c(result(weft_default_profile()).unwrap().as_str().unwrap());
        let decisions = c(result(weft_machine_decisions()).unwrap().as_str().unwrap());
        let interface = weft_inspect(profile.as_ptr(), state.as_ptr(), decisions.as_ptr());
        assert_eq!(result(interface).unwrap()["name"], "kiosk");
    }
}

/// Joining a network of a real server, renewing, and a node of the enrolled
/// device: run by test.sh, which starts the server.
#[test]
#[ignore = "needs a server (test.sh)"]
fn enrolls() {
    init();
    let invite = c(&std::env::var("WEFT_TEST_INVITE").unwrap());
    // SAFETY: C strings or null, for the whole block
    unsafe {
        let info = result(weft_read_invite(invite.as_ptr())).unwrap();
        assert!(info["server"].as_str().unwrap().starts_with("http"));
        assert_eq!(info["code"], true);
        assert_eq!(info["machine"], false);
        let progress = result(weft_enroll(invite.as_ptr(), c"phone".as_ptr(), false)).unwrap();
        let state = c(progress["state"].as_str().unwrap());
        let summary = result(weft_summary(state.as_ptr())).unwrap();
        assert_eq!(summary["network"], "test CA");
        assert_eq!(
            (&summary["valid"], &summary["removed"]),
            (&true.into(), &false.into())
        );
        assert!(summary["notAfter"].as_i64().unwrap() > 0);

        let profile = result(weft_default_profile()).unwrap();
        let profile = c(profile.as_str().unwrap());
        let offered = weft_offers(profile.as_ptr(), state.as_ptr(), ptr::null());
        assert_eq!(
            result(offered),
            Ok(serde_json::json!({"routes": [], "zones": [], "segments": []}))
        );
        let rule = weft_add_inbound_rule(
            profile.as_ptr(),
            c"tcp".as_ptr(),
            c"53317".as_ptr(),
            ptr::null(),
        );
        let open = c(result(rule).unwrap().as_str().unwrap());
        assert_eq!(
            result(weft_inbound_rules(open.as_ptr())),
            Ok(serde_json::json!([{"proto": "tcp", "port": "53317"}]))
        );
        assert!(result(weft_inspect(open.as_ptr(), state.as_ptr(), ptr::null())).is_ok());
        let closed = c(result(weft_remove_inbound_rule(open.as_ptr(), 0))
            .unwrap()
            .as_str()
            .unwrap());
        assert_eq!(
            result(weft_inbound_rules(closed.as_ptr())),
            Ok(serde_json::json!([]))
        );
        assert!(result(weft_remove_inbound_rule(closed.as_ptr(), 0)).is_err());
        let decided = weft_decide(ptr::null(), c"192.168.1.0/24\ninternal\n".as_ptr(), true);
        let decided = c(result(decided).unwrap().as_str().unwrap());
        let interface = weft_inspect(profile.as_ptr(), state.as_ptr(), decided.as_ptr());
        assert_eq!(result(interface).unwrap()["name"], summary["name"]);

        let node = weft_start(profile.as_ptr(), state.as_ptr(), ptr::null(), c"".as_ptr());
        let node = result(node).unwrap().as_i64().unwrap();
        // the certificate lives for 20 seconds: asked now, or by itself
        // soon, the server gives a new one, and the thread stores it
        let events = std::thread::spawn(move || {
            let mut stored = 0;
            loop {
                let event = result(weft_event(node)).unwrap();
                if event.is_null() {
                    return stored;
                }
                if event["kind"] == "store" {
                    let state = c(event["state"].as_str().unwrap());
                    assert!(result(weft_summary(state.as_ptr())).is_ok());
                    weft_stored(node, ptr::null());
                    stored += 1;
                }
            }
        });
        let refreshed = result(weft_refresh(node)).unwrap();
        assert!(["updated", "unchanged"].contains(&refreshed.as_str().unwrap()));
        assert_eq!(result(weft_refresh(node)), Ok("too_soon".into()));
        weft_stop(node);
        assert_eq!(result(weft_wait(node)), Ok(Value::Null));
        // the thread ended with the node
        events.join().unwrap();

        // alone, while the tunnel is down
        let alone = result(weft_start_enrollment(profile.as_ptr(), state.as_ptr())).unwrap();
        let alone = alone.as_i64().unwrap();
        weft_stop_enrollment(alone);
        while !result(weft_event(alone)).unwrap().is_null() {
            weft_stored(alone, ptr::null());
        }
    }
}

/// Packets as fast as they go for some seconds, and what that takes: how
/// many came through, and the process's peak memory (Linux), with both
/// nodes in it. For tuning what a node may have in flight on iOS (`SMALL`
/// in Weft's node/instance.rs), with that set here too:
///
///     cargo test --release --test bridge floods -- --ignored --nocapture
#[test]
#[ignore = "a measurement"]
fn floods() {
    let (port1, port2) = (free_port().to_string(), free_port().to_string());
    let one = include_str!("../../Tests/Fixtures/node1.toml").replace("PORT", &port1);
    let two = include_str!("../../Tests/Fixtures/node2.toml")
        .replace("PORT", &port2)
        .replace("PEER", &port1);
    let (a, b) = (start(&c(&one)), start(&c(&two)));
    let (a_packets, b_packets) = (weft_packets_open(a), weft_packets_open(b));
    let receiver = {
        let packets = a_packets as usize;
        std::thread::spawn(move || {
            let mut buf = vec![0; 2000];
            let mut received = 0u64;
            // SAFETY: freed only after this thread ended
            while unsafe {
                weft_packets_receive(packets as *const _, buf.as_mut_ptr(), buf.len(), true)
            } > 0
            {
                received += 1;
            }
            received
        })
    };
    let mut full = packet();
    full.resize(1200, 0);
    full[2..4].copy_from_slice(&1200u16.to_be_bytes());
    full[24..26].copy_from_slice(&1180u16.to_be_bytes());
    full[10..12].fill(0);
    let sum: u32 = full[..20]
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], c[1]])))
        .sum();
    let sum = !((sum >> 16) + (sum & 0xffff)) as u16;
    full[10..12].copy_from_slice(&sum.to_be_bytes());
    let begun = Instant::now();
    let mut sent = 0u64;
    while begun.elapsed() < Duration::from_secs(5) {
        // SAFETY: open packets, and a live buffer
        if unsafe { weft_packets_send(b_packets, full.as_ptr(), full.len()) } {
            sent += 1;
        } else {
            std::thread::yield_now();
        }
    }
    std::thread::sleep(Duration::from_millis(500));
    for handle in [a, b] {
        weft_stop(handle);
        assert_eq!(result(weft_wait(handle)), Ok(Value::Null));
    }
    let received = receiver.join().unwrap();
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let peak = status.lines().find(|l| l.starts_with("VmHWM"));
    println!(
        "{sent} sent, {received} received ({} Mbit/s), {}",
        received * 1200 * 8 / 5_000_000,
        peak.unwrap_or("memory unknown")
    );
    assert!(received > sent / 10);
    // SAFETY: each once, and unused from here on
    unsafe {
        weft_packets_free(a_packets);
        weft_packets_free(b_packets);
    }
}
