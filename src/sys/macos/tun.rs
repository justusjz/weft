//! TUN devices on macOS: `utun`, a kernel control socket. Every packet read
//! or written starts with a 4-byte header, the address family in network
//! byte order; Weft's packets are plain IP packets, without offloads, and
//! there is one queue.
//!
//! The device's addresses, MTU and routes are set with `ifconfig` and
//! `route`, like `wg-quick` does on macOS: fixed programs with fixed
//! arguments, no shell. The device, and its routes, go away when its socket
//! is closed.

use std::{
    io::{self, IoSlice, IoSliceMut},
    net::IpAddr,
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
    process::Command,
};

use arrayvec::ArrayVec;
use nix::{
    errno::Errno,
    fcntl::{FcntlArg, FdFlag, OFlag, fcntl},
    poll::{PollFd, PollFlags, PollTimeout, poll},
    sys::{
        socket::{
            AddressFamily, SockFlag, SockProtocol, SockType, SysControlAddr, connect, getpeername,
            socket,
        },
        uio::{readv, writev},
    },
};

use super::event::StopEvent;
use crate::{sys::tun::Created, util::prefix::Prefix};

const UTUN_CONTROL: &str = "com.apple.net.utun_control";
const IFCONFIG: &str = "/sbin/ifconfig";
const ROUTE: &str = "/sbin/route";

/// The one queue of a `utun` device.
pub struct Device(OwnedFd);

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
    /// A device the privileged parent created and handed over.
    pub fn from_fd(fd: OwnedFd) -> io::Result<Device> {
        fcntl(&fd, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
        Ok(Device(fd))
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
        vec![self.0.as_fd()]
    }

    pub fn read(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let mut family = [0u8; 4];
        loop {
            let mut slices = [IoSliceMut::new(&mut family), IoSliceMut::new(buf)];
            match readv(&self.0, &mut slices) {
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
            match writev(&self.0, &slices) {
                Ok(_) => return true,
                Err(Errno::EINTR) => continue,
                Err(_) => return false,
            }
        }
    }

    pub fn wait_readable(&self, stop: &StopEvent) -> io::Result<()> {
        let mut fds = [
            PollFd::new(self.0.as_fd(), PollFlags::POLLIN),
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

impl AsFd for Device {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

/// The `utun` unit for a name: `utun3` is unit 4; none (0) lets the kernel
/// choose.
fn unit(name: Option<&str>) -> io::Result<u32> {
    let Some(name) = name else {
        return Ok(0);
    };
    name.strip_prefix("utun")
        .and_then(|n| n.parse::<u32>().ok())
        .and_then(|n| n.checked_add(1))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("tun_name must be utun followed by a number on macOS, not {name}"),
            )
        })
}

/// Run `program` with `args`; its error output becomes the error.
fn run(program: &str, args: &[&str]) -> io::Result<()> {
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

/// Route `prefix` to the interface. Already there is fine.
pub fn add_route(interface: &str, prefix: Prefix) -> io::Result<()> {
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

/// Remove the route to `prefix` from the interface, on reload. Already
/// gone is fine.
pub fn delete_route(interface: &str, prefix: Prefix) -> io::Result<()> {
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
        Err(e) if e.to_string().contains("not in table") => Ok(()),
        result => result,
    }
}

/// Set the MTU of the device named `name` (one we created), on reload.
pub fn set_mtu(name: &str, mtu: u16) -> io::Result<()> {
    run(IFCONFIG, &[name, "mtu", &mtu.to_string()])
}

pub fn create(
    name: Option<&str>,
    addresses: &[Prefix],
    routes: &[Prefix],
    mtu: u16,
    queues: usize,
) -> io::Result<Created> {
    if queues != 1 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "utun has one queue: tun_queues must be 1 on macOS",
        ));
    }
    let unit = unit(name)?;
    let fd = socket(
        AddressFamily::System,
        SockType::Datagram,
        SockFlag::empty(),
        SockProtocol::KextControl,
    )?;
    let addr = SysControlAddr::from_name(fd.as_raw_fd(), UTUN_CONTROL, unit)?;
    connect(fd.as_raw_fd(), &addr).map_err(|e| match e {
        Errno::EPERM | Errno::EACCES => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "creating the utun device needs root",
        ),
        Errno::EBUSY => io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} is in use", name.unwrap_or("the utun device")),
        ),
        e => e.into(),
    })?;
    let unit = getpeername::<SysControlAddr>(fd.as_raw_fd())?.unit();
    let interface = format!("utun{}", unit - 1);
    fcntl(&fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
    fcntl(&fd, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
    let mtu = mtu.to_string();
    run(IFCONFIG, &[&interface, "mtu", &mtu])?;
    for &address in addresses {
        let addr = address.addr().to_string();
        let len = address.len().to_string();
        match address.addr() {
            IpAddr::V6(_) => run(
                IFCONFIG,
                &[&interface, "inet6", &addr, "prefixlen", &len, "alias"],
            )?,
            // utun is point-to-point: the peer address is ours as well
            IpAddr::V4(_) => run(
                IFCONFIG,
                &[&interface, "inet", &format!("{addr}/{len}"), &addr, "alias"],
            )?,
        }
        // the address's network goes to the device (a single address has
        // none)
        let host = if address.addr().is_ipv4() { 32 } else { 128 };
        if address.len() < host {
            add_route(&interface, address)?;
        }
    }
    for &route in routes {
        add_route(&interface, route).map_err(|e| {
            io::Error::new(e.kind(), format!("can't add the route to {route}: {e}"))
        })?;
    }
    run(IFCONFIG, &[&interface, "up"])?;
    Ok(Created {
        queues: vec![Device(fd)],
        vnet_hdr: false,
        udp_offload: false,
        name: interface,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units_from_names() {
        assert_eq!(unit(None).unwrap(), 0);
        assert_eq!(unit(Some("utun0")).unwrap(), 1);
        assert_eq!(unit(Some("utun7")).unwrap(), 8);
        assert!(unit(Some("weft")).is_err());
        assert!(unit(Some("utun")).is_err());
    }

    #[test]
    fn headers() {
        assert_eq!(header(6), [0, 0, 0, 30]);
        assert_eq!(header(4), [0, 0, 0, 2]);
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
        while Instant::now() < deadline {
            let Some(n) = device.read(&mut buf).unwrap() else {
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

    /// A real utun device, both ways: what the system sends to its networks
    /// (and a route) comes out of it, and what Weft writes into it reaches
    /// local sockets. Needs root: `sudo cargo test -- --ignored utun`.
    #[test]
    #[ignore = "needs root"]
    fn utun_reads_and_writes() {
        let created = create(
            None,
            &[
                "fd00:5::1/64".parse().unwrap(),
                "10.98.0.1/24".parse().unwrap(),
            ],
            &["10.97.0.0/24".parse().unwrap()],
            1400,
            1,
        )
        .unwrap();
        assert!(created.name.starts_with("utun"));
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
