//! What TUN devices on macOS (`utun`) and FreeBSD (`tun`) share. Every
//! packet read or written starts with a 4-byte header, the address family
//! in network byte order; Weft's packets are plain IP packets, without
//! offloads, and there is one queue.
//!
//! The device's addresses, MTU and routes are set with `ifconfig` and
//! `route`, like `wg-quick` does: fixed programs with fixed arguments, no
//! shell. Their arguments and messages are the same on both systems.

use std::{
    io::{self, IoSlice, IoSliceMut},
    net::IpAddr,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    process::Command,
};

use arrayvec::ArrayVec;
use nix::{
    errno::Errno,
    fcntl::{FcntlArg, OFlag, fcntl},
    poll::{PollFd, PollFlags, PollTimeout, poll},
    sys::uio::{readv, writev},
};

use crate::{
    sys::{event::StopEvent, tun::Route},
    util::prefix::Prefix,
};

const IFCONFIG: &str = "/sbin/ifconfig";
pub(in crate::sys) const ROUTE: &str = "/sbin/route";

/// The one queue of a device.
pub struct Device {
    fd: OwnedFd,
    /// The interface to destroy when this is dropped: on FreeBSD, where a
    /// `tun` interface outlives its descriptor, the one `create` made.
    /// Never set for a device handed over to the node. After `fd`, since
    /// fields are dropped in order: destroying an interface waits until
    /// its device is closed.
    destroy: Option<Destroy>,
}

/// Destroys the interface it names when dropped.
struct Destroy(String);

impl Drop for Destroy {
    fn drop(&mut self) {
        if let Err(e) = run(IFCONFIG, &[&self.0, "destroy"]) {
            log::warn!(interface = self.0.as_str(), error:% = e; "can't remove the TUN device");
        }
    }
}

/// The header of a packet in the given IP version.
fn header(version: u8) -> [u8; 4] {
    let family = if version == 6 {
        libc::AF_INET6
    } else {
        libc::AF_INET
    };
    (family as u32).to_be_bytes()
}

impl Device {
    /// A device on `fd`, destroying the interface `destroy` when dropped.
    pub(in crate::sys) fn new(fd: OwnedFd, destroy: Option<String>) -> io::Result<Device> {
        fcntl(&fd, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
        Ok(Device {
            fd,
            destroy: destroy.map(Destroy),
        })
    }

    /// The interface to destroy is now called `name`.
    #[cfg(target_os = "freebsd")]
    pub(in crate::sys) fn renamed(&mut self, name: &str) {
        if let Some(destroy) = &mut self.destroy {
            destroy.0 = name.to_string();
        }
    }

    /// A device the privileged parent created and handed over, or, on iOS,
    /// the end of a socket pair that stands for one (see `sys::ios::tun`).
    pub fn from_fd(fd: OwnedFd) -> io::Result<Device> {
        Device::new(fd, None)
    }

    /// A device handed over as its handles (`handles`): one descriptor.
    pub fn from_handles(handles: Vec<OwnedFd>) -> io::Result<Device> {
        let Ok([fd]) = <[OwnedFd; 1]>::try_from(handles) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a TUN queue takes one descriptor",
            ));
        };
        Device::from_fd(fd)
    }

    /// The handles to give another process the device.
    pub fn handles(&self) -> Vec<BorrowedFd<'_>> {
        vec![self.fd.as_fd()]
    }

    /// The reader of the queue: nothing to keep, the kernel has it.
    pub fn reader(&self) -> Reader {
        Reader(())
    }

    pub fn read(&self, _: &mut Reader, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let mut family = [0u8; 4];
        loop {
            let mut slices = [IoSliceMut::new(&mut family), IoSliceMut::new(buf)];
            match readv(&self.fd, &mut slices) {
                // without the header
                Ok(n) => return Ok(Some(n.saturating_sub(4))),
                Err(Errno::EAGAIN) => return Ok(None),
                Err(Errno::EINTR) => continue,
                Err(err) => return Err(err.into()),
            }
        }
    }

    /// Write one packet, after its header. Dropped if the device refuses
    /// it (e.g. its queue is full).
    pub fn write(&self, pieces: &[&[u8]]) -> bool {
        let Some(&version) = pieces
            .iter()
            .find(|p| !p.is_empty())
            .and_then(|p| p.first())
        else {
            return false;
        };
        let family = header(version >> 4);
        let slices: ArrayVec<IoSlice, 4> = [&family[..]]
            .into_iter()
            .chain(pieces.iter().copied())
            .map(IoSlice::new)
            .collect();
        loop {
            match writev(&self.fd, &slices) {
                Ok(_) => return true,
                Err(Errno::EINTR) => continue,
                Err(_) => return false,
            }
        }
    }

    pub fn wait_readable(&self, stop: &StopEvent) -> io::Result<()> {
        let mut fds = [
            PollFd::new(self.fd.as_fd(), PollFlags::POLLIN),
            PollFd::new(stop.as_fd(), PollFlags::POLLIN),
        ];
        loop {
            match poll(&mut fds, PollTimeout::NONE) {
                Ok(_) => return Ok(()),
                Err(Errno::EINTR) => continue,
                Err(err) => return Err(err.into()),
            }
        }
    }
}

/// The reader of a queue (see `Device::reader`).
pub struct Reader(());

impl AsFd for Device {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// Run `program` with `args`; its error output becomes the error.
pub(in crate::sys) fn run(program: &str, args: &[&str]) -> io::Result<()> {
    let output = Command::new(program).args(args).output()?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    Err(io::Error::other(format!(
        "{program} {}: {}",
        args.join(" "),
        stderr.trim()
    )))
}

/// Set `route` to the interface. Already there is fine: the system has one
/// route per prefix, so it yields to that one either way.
pub fn add_route(interface: &str, route: Route) -> io::Result<()> {
    let prefix = route.prefix;
    let family = match prefix.addr() {
        IpAddr::V4(_) => "-inet",
        IpAddr::V6(_) => "-inet6",
    };
    let network = prefix.network().to_string();
    match run(
        ROUTE,
        &["-q", "-n", "add", family, &network, "-interface", interface],
    ) {
        Err(e) if e.to_string().contains("File exists") => Ok(()),
        result => result,
    }
}

/// Remove `route` from the interface, on reload. Already
/// gone is fine.
pub fn delete_route(interface: &str, route: Route) -> io::Result<()> {
    let prefix = route.prefix;
    let family = match prefix.addr() {
        IpAddr::V4(_) => "-inet",
        IpAddr::V6(_) => "-inet6",
    };
    let network = prefix.network().to_string();
    match run(
        ROUTE,
        &[
            "-q",
            "-n",
            "delete",
            family,
            &network,
            "-interface",
            interface,
        ],
    ) {
        // macOS says "not in table", FreeBSD "has not been found"
        Err(e)
            if e.to_string().contains("not in table")
                || e.to_string().contains("not been found") =>
        {
            Ok(())
        }
        result => result,
    }
}

/// Route `address`, our resolver's, to the interface. Unlike with
/// `add_route`, `AlreadyExists` if another interface has it: it's the same
/// for every node, so then another one runs here.
#[cfg(not(target_os = "ios"))]
pub fn add_host_route(interface: &str, address: IpAddr) -> io::Result<()> {
    // `route add` says so differently on each system, if at all
    let output = get_route(address)?;
    if let Some(other) = host_route_of(&output, address)
        && other != interface
    {
        // of a node that was killed: FreeBSD's device stays, and the route
        // may, too
        #[cfg(target_os = "freebsd")]
        if unused(other) {
            log::info!(interface = other; "removing the resolver's route of a node that was killed");
            delete_host_route(other, address)?;
            return add_host_route(interface, address);
        }
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{other} has a route to {address}"),
        ));
    }
    add_route(
        interface,
        Route {
            prefix: Prefix::host(address),
            yields: false,
        },
    )
}

/// The interface of the route to just the network `prefix`, if any.
#[cfg(target_os = "macos")]
pub(in crate::sys) fn route_interface(prefix: Prefix) -> io::Result<Option<String>> {
    let family = match prefix.addr() {
        IpAddr::V4(_) => "-inet",
        IpAddr::V6(_) => "-inet6",
    };
    let output = Command::new(ROUTE)
        .args(["-n", "get", family, "-net", &prefix.network().to_string()])
        .env("LC_ALL", "C")
        .output()?;
    let output = String::from_utf8_lossy(&output.stdout);
    let field = |name: &str| {
        let line = output.lines().find_map(|l| l.trim().strip_prefix(name));
        line.map(str::trim)
    };
    // the system's own default route, which has no such mask
    let half = matches!(field("mask:"), Some("128.0.0.0" | "8000::"));
    Ok(field("interface:").filter(|_| half).map(str::to_string))
}

/// What the system says about its route to `address`.
#[cfg(not(target_os = "ios"))]
fn get_route(address: IpAddr) -> io::Result<String> {
    let family = match address {
        IpAddr::V4(_) => "-inet",
        IpAddr::V6(_) => "-inet6",
    };
    let output = Command::new(ROUTE)
        .args(["-n", "get", family, "-host", &address.to_string()])
        .env("LC_ALL", "C")
        .output()?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Whether `interface` is a TUN device no program has open.
#[cfg(target_os = "freebsd")]
fn unused(interface: &str) -> bool {
    let output = Command::new(IFCONFIG)
        .arg(interface)
        .env("LC_ALL", "C")
        .output();
    output.is_ok_and(|o| {
        let text = String::from_utf8_lossy(&o.stdout);
        // `groups: tun`, whatever its name
        let tun = text
            .lines()
            .filter_map(|l| l.trim().strip_prefix("groups:"))
            .any(|groups| groups.split_whitespace().any(|g| g == "tun"));
        o.status.success() && tun && !text.contains("Opened by PID")
    })
}

/// The interface with a route to just `address`, in what `route get` says.
#[cfg(not(target_os = "ios"))]
fn host_route_of(output: &str, address: IpAddr) -> Option<&str> {
    let field = |name: &str| {
        output
            .lines()
            .find_map(|l| l.trim().strip_prefix(name))
            .map(str::trim)
    };
    // a wider route has its network there, and a mask
    if field("destination:")?.parse() != Ok(address)
        || field("mask:").is_some_and(|m| {
            !matches!(
                m,
                "255.255.255.255" | "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
            )
        })
    {
        return None;
    }
    field("interface:")
}

/// Undo `add_host_route`; already gone is fine, and so is another
/// interface's, which stays (macOS' `route delete` takes any interface's).
#[cfg(not(target_os = "ios"))]
pub fn delete_host_route(interface: &str, address: IpAddr) -> io::Result<()> {
    if host_route_of(&get_route(address)?, address).is_some_and(|i| i != interface) {
        return Ok(());
    }
    delete_route(
        interface,
        Route {
            prefix: Prefix::host(address),
            yields: false,
        },
    )
}

/// Rename the interface `from` to `to`.
#[cfg(target_os = "freebsd")]
pub(in crate::sys) fn rename_interface(from: &str, to: &str) -> io::Result<()> {
    run(IFCONFIG, &[from, "name", to])
}

/// Set the MTU of the device named `name` (one we created), on reload.
pub fn set_mtu(name: &str, mtu: u16) -> io::Result<()> {
    run(IFCONFIG, &[name, "mtu", &mtu.to_string()])
}

/// Set up the interface: its MTU, addresses (and their networks' routes),
/// `routes`, and up.
pub(in crate::sys) fn configure(
    interface: &str,
    addresses: &[Prefix],
    routes: &[Route],
    mtu: u16,
) -> io::Result<()> {
    let mtu = mtu.to_string();
    run(IFCONFIG, &[interface, "mtu", &mtu])?;
    for &address in addresses {
        let addr = address.addr().to_string();
        let len = address.len().to_string();
        match address.addr() {
            IpAddr::V6(_) => run(
                IFCONFIG,
                &[interface, "inet6", &addr, "prefixlen", &len, "alias"],
            )?,
            // the device is point-to-point: the peer address is ours as
            // well
            IpAddr::V4(_) => run(
                IFCONFIG,
                &[interface, "inet", &format!("{addr}/{len}"), &addr, "alias"],
            )?,
        }
        // the address's network goes to the device (a single address has
        // none)
        let host = if address.addr().is_ipv4() { 32 } else { 128 };
        if address.len() < host {
            add_route(
                interface,
                Route {
                    prefix: address,
                    yields: false,
                },
            )?;
        }
    }
    for &route in routes {
        add_route(interface, route).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("can't add the route to {}: {e}", route.prefix),
            )
        })?;
    }
    run(IFCONFIG, &[interface, "up"])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::imp::tun::create;

    #[test]
    fn headers() {
        #[cfg(target_vendor = "apple")]
        assert_eq!(header(6), [0, 0, 0, 30]);
        #[cfg(target_os = "freebsd")]
        assert_eq!(header(6), [0, 0, 0, 28]);
        assert_eq!(header(4), [0, 0, 0, 2]);
    }

    #[test]
    fn finds_a_host_route() {
        let resolver: IpAddr = "100.100.100.53".parse().unwrap();
        let host = "   route to: 100.100.100.53\ndestination: 100.100.100.53\n        fib: 0\n  \
                    interface: tun0\n      flags: <UP,HOST,DONE,STATIC>\n";
        assert_eq!(host_route_of(host, resolver), Some("tun0"));
        for other in [
            "",
            "   route to: 100.100.100.53\ndestination: default\n       mask: default\n    \
             gateway: 192.0.2.1\n  interface: en0\n",
            "   route to: 100.100.100.53\ndestination: 100.100.100.0\n       mask: 255.255.255.0\n  \
             interface: en0\n",
        ] {
            assert_eq!(host_route_of(other, resolver), None, "{other}");
        }
    }

    use crate::dataplane::segment::{checksum, pseudo_header_sum, set_ipv4_header_checksum};
    use std::{
        net::{SocketAddr, UdpSocket},
        time::{Duration, Instant},
    };

    /// The next packet from the device to `dst`, within 3 s (others, like
    /// the system's own, are skipped).
    fn read_to(device: &Device, dst: IpAddr) -> Vec<u8> {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut buf = vec![0u8; 2000];
        let mut reader = device.reader();
        while Instant::now() < deadline {
            let Some(n) = device.read(&mut reader, &mut buf).unwrap() else {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            };
            let packet = &buf[..n];
            let to = match packet.first().map(|b| b >> 4) {
                Some(6) if n >= 40 => IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap()),
                Some(4) if n >= 20 => IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).unwrap()),
                _ => continue,
            };
            if to == dst {
                return packet.to_vec();
            }
        }
        panic!("nothing to {dst} from the device");
    }

    /// A UDP packet from `src` to `dst`, with valid checksums.
    fn udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let (mut p, l4) = match (src.ip(), dst.ip()) {
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                let mut p = vec![0u8; 40 + udp_len];
                p[0] = 0x60;
                p[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
                p[6] = 17;
                p[7] = 64;
                p[8..24].copy_from_slice(&s.octets());
                p[24..40].copy_from_slice(&d.octets());
                (p, 40)
            }
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                let mut p = vec![0u8; 20 + udp_len];
                p[0] = 0x45;
                p[2..4].copy_from_slice(&((20 + udp_len) as u16).to_be_bytes());
                p[8] = 64;
                p[9] = 17;
                p[12..16].copy_from_slice(&s.octets());
                p[16..20].copy_from_slice(&d.octets());
                set_ipv4_header_checksum(&mut p);
                (p, 20)
            }
            _ => panic!("mixed families"),
        };
        p[l4..l4 + 2].copy_from_slice(&src.port().to_be_bytes());
        p[l4 + 2..l4 + 4].copy_from_slice(&dst.port().to_be_bytes());
        p[l4 + 4..l4 + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        p[l4 + 8..].copy_from_slice(payload);
        let pseudo = pseudo_header_sum(&p, 17, udp_len);
        let sum = match checksum(&p[l4..], u64::from(pseudo)) {
            0 => 0xffff,
            sum => sum,
        };
        p[l4 + 6..l4 + 8].copy_from_slice(&sum.to_be_bytes());
        p
    }

    /// A real device, both ways: what the system sends to its networks (and
    /// a route) comes out of it, and what Weft writes into it reaches local
    /// sockets. Needs root: `sudo cargo test -- --ignored bsd_tun`.
    #[test]
    #[ignore = "needs root"]
    fn device_reads_and_writes() {
        let created = create(
            None,
            &[
                "fd00:5::1/64".parse().unwrap(),
                "10.98.0.1/24".parse().unwrap(),
            ],
            &[Route {
                prefix: "10.97.0.0/24".parse().unwrap(),
                yields: false,
            }],
            1400,
            1,
        )
        .unwrap();
        assert!(created.name.starts_with("utun") || created.name.starts_with("tun"));
        let device = &created.queues[0];
        // the system to the device
        for (bind, dst) in [
            ("[::]:0", "[fd00:5::2]:9"),
            ("0.0.0.0:0", "10.98.0.2:9"),
            ("0.0.0.0:0", "10.97.0.5:9"),
        ] {
            let dst: SocketAddr = dst.parse().unwrap();
            UdpSocket::bind(bind)
                .unwrap()
                .send_to(b"weft", dst)
                .unwrap();
            let packet = read_to(device, dst.ip());
            assert!(packet.ends_with(b"weft"), "{dst}");
        }
        // the device to the system
        for (local, peer) in [
            ("[fd00:5::1]:0", "[fd00:5::2]:1234"),
            ("10.98.0.1:0", "10.98.0.2:1234"),
        ] {
            let socket = UdpSocket::bind(local).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let packet = udp_packet(
                peer.parse().unwrap(),
                socket.local_addr().unwrap(),
                b"hello",
            );
            assert!(device.write(&[&packet]));
            let mut buf = [0u8; 100];
            let (n, from) = socket.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"hello");
            assert_eq!(from, peer.parse::<SocketAddr>().unwrap());
        }
    }
}
