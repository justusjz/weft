//! Resolving host names, in a helper process.
//!
//! The sandboxed node process can't resolve names: the C library reads
//! `/etc/resolv.conf` and `/etc/hosts` on every lookup, and Landlock would
//! have to allow reading all of `/etc` (programs that update `resolv.conf`
//! replace it by renaming, and Landlock rules belong to inodes), which
//! includes `/etc/shadow` and other secrets: the node process stays root
//! (it reads its root-owned files again on reload), so file permissions
//! wouldn't protect them. glibc's name service modules also need new
//! executable memory, which the node's sandbox forbids.
//!
//! So `run` starts a helper: the same binary, executed again (`weft
//! resolver`), so it inherits none of the node's memory (no secrets, and its
//! own randomized layout). It switches to user and group 65534 (`nobody`),
//! which leaves it without capabilities, so file permissions protect root's
//! files from it, and it can't trace or signal the node process. It then
//! enters its own sandbox: Landlock lets it only read the system's
//! configuration and libraries and talk to local resolver daemons, and
//! seccomp limits it to what the C library's resolver needs. If it can't
//! switch users (Weft not started as root), it refuses to run: it never
//! resolves as root.
//!
//! The node talks to it over a `SOCK_SEQPACKET` socket pair (its stdin), one
//! message per request or reply. All integers are big-endian.
//!
//! - Once set up, the helper sends one message: 0 when ready, otherwise 1
//!   and why it failed (UTF-8), and exits.
//! - Request: ID (u32), port (u16), host name (ASCII, see [`is_valid_name`]).
//! - Resolved: ID (u32), then 0 and up to [`MAX_ADDRS`] addresses, each an IPv6
//!   address (IPv4 mapped into IPv6) of 16 bytes, port (u16) and scope ID
//!   (u32); or 1 and an error message (UTF-8).
//!
//! The helper resolves up to [`MAX_CONCURRENT`] names at once, each in its
//! own thread, and replies in whatever order lookups finish. The node checks
//! every reply strictly: the helper parses DNS replies from the network,
//! so it's the more exposed of the two.

use std::{
    collections::BTreeMap,
    io::{self, Read},
    net::{Ipv6Addr, SocketAddr, SocketAddrV6, ToSocketAddrs},
    os::fd::{AsFd, OwnedFd},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::Arc,
    thread,
    time::Duration,
};

use caps::{CapSet, CapsHashSet};
use crossbeam_channel::bounded;
use landlock::{
    ABI, Access, AccessFs, AccessNet, NetPort, Ruleset, RulesetAttr, RulesetCreatedAttr,
    RulesetStatus, Scope, path_beneath_rules,
};
use nix::unistd::{Gid, Uid, getgroups, getresgid, getresuid, setgroups, setresgid, setresuid};
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, SeccompRule};
use socket2::{Domain, Socket, Type};

use crate::{
    controlplane::{
        hosts::{Lookups, Resolved},
        message::MAX_ADDRS,
    },
    node::{
        memory,
        sandbox::{drop_bounding, error, masked, rule},
    },
};

/// The user and group the helper runs as (`nobody`).
const NOBODY: u32 = 65534;
/// Longest host name (in its text form, without a trailing dot).
const MAX_NAME_LEN: usize = 253;
/// Most lookups the helper runs at once.
pub const MAX_CONCURRENT: usize = 16;
/// Longest error message in a reply.
const MAX_ERROR_LEN: usize = 200;
/// Largest message either side accepts: a reply with the most addresses or
/// the longest error, or a request with the longest name.
const MAX_MESSAGE_LEN: usize = 5 + MAX_ADDRS * ADDR_LEN;
const ADDR_LEN: usize = 16 + 2 + 4;
/// How long the node waits for the helper to set itself up.
const READY_TIMEOUT: Duration = Duration::from_secs(10);

const OK: u8 = 0;
const FAILED: u8 = 1;

/// Whether `name` is a host name the helper resolves: letters, digits,
/// hyphens, underscores (some internal names have them) and dots, at most
/// 253 characters. Nothing else reaches the C library's resolver.
pub fn is_valid_name(name: &str) -> bool {
    (1..=MAX_NAME_LEN).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn encode_request(id: u32, name: &str, port: u16) -> Vec<u8> {
    let mut msg = Vec::with_capacity(6 + name.len());
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&port.to_be_bytes());
    msg.extend_from_slice(name.as_bytes());
    msg
}

fn decode_request(msg: &[u8]) -> Option<(u32, String, u16)> {
    let (id, rest) = msg.split_first_chunk::<4>()?;
    let (port, name) = rest.split_first_chunk::<2>()?;
    let name = std::str::from_utf8(name).ok()?;
    is_valid_name(name).then(|| {
        (
            u32::from_be_bytes(*id),
            name.into(),
            u16::from_be_bytes(*port),
        )
    })
}

fn encode_reply(reply: &Resolved) -> Vec<u8> {
    let mut msg = Vec::with_capacity(MAX_MESSAGE_LEN);
    msg.extend_from_slice(&reply.id.to_be_bytes());
    match &reply.result {
        Ok(addrs) => {
            msg.push(OK);
            for addr in addrs.iter().take(MAX_ADDRS) {
                let (ip, scope) = match addr {
                    SocketAddr::V4(a) => (a.ip().to_ipv6_mapped(), 0),
                    SocketAddr::V6(a) => (*a.ip(), a.scope_id()),
                };
                msg.extend_from_slice(&ip.octets());
                msg.extend_from_slice(&addr.port().to_be_bytes());
                msg.extend_from_slice(&scope.to_be_bytes());
            }
        }
        Err(e) => {
            msg.push(FAILED);
            msg.extend_from_slice(truncate(e, MAX_ERROR_LEN).as_bytes());
        }
    }
    msg
}

/// Decode a reply from the helper, rejecting anything malformed.
fn decode_reply(msg: &[u8]) -> Option<Resolved> {
    let (id, rest) = msg.split_first_chunk::<4>()?;
    let (&status, rest) = rest.split_first()?;
    let result = match status {
        OK => {
            let (chunks, remainder) = rest.as_chunks::<ADDR_LEN>();
            if !remainder.is_empty() || chunks.is_empty() || chunks.len() > MAX_ADDRS {
                return None;
            }
            Ok(chunks
                .iter()
                .map(|c| {
                    let (ip, rest) = c.split_first_chunk::<16>().unwrap();
                    let (port, scope) = rest.split_first_chunk::<2>().unwrap();
                    let (ip, port) = (Ipv6Addr::from(*ip), u16::from_be_bytes(*port));
                    let scope = u32::from_be_bytes(scope.try_into().unwrap());
                    match ip.to_ipv4_mapped() {
                        Some(v4) => SocketAddr::new(v4.into(), port),
                        None => SocketAddrV6::new(ip, port, 0, scope).into(),
                    }
                })
                .collect())
        }
        FAILED if rest.len() <= MAX_ERROR_LEN => Err(std::str::from_utf8(rest).ok()?.into()),
        _ => return None,
    };
    Some(Resolved {
        id: u32::from_be_bytes(*id),
        result,
    })
}

/// At most `max` bytes of `s`, cut at a character boundary.
fn truncate(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn invalid_data(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("resolver: {what}"))
}

/// Receive one message; `None` once the other side has closed its end.
fn recv(socket: &Socket) -> io::Result<Option<Vec<u8>>> {
    // one more than the largest message, to notice longer ones (which the
    // kernel truncates)
    let mut buf = vec![0; MAX_MESSAGE_LEN + 1];
    loop {
        match (&*socket).read(&mut buf) {
            // no message is empty, so this is the end
            Ok(0) => return Ok(None),
            Ok(n) if n > MAX_MESSAGE_LEN => return Err(invalid_data("message too long")),
            Ok(n) => return Ok(Some(buf[..n].to_vec())),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// The node's side: a running helper.
pub struct Resolver {
    socket: Arc<Socket>,
    child: Child,
}

/// Start the helper (before the node's sandbox: this executes a program).
/// `sandbox` is the configuration's setting: without it, the helper still
/// switches users, but enters no Landlock or seccomp sandbox.
pub fn spawn(sandbox: bool) -> io::Result<Resolver> {
    let mut command = Command::new("/proc/self/exe");
    command.arg0("weft").arg("resolver");
    if !sandbox {
        command.arg("--no-sandbox");
    }
    command.env_clear();
    spawn_command(command)
}

fn spawn_command(mut command: Command) -> io::Result<Resolver> {
    let (ours, theirs) = Socket::pair(Domain::UNIX, Type::SEQPACKET, None)?;
    let mut child = command
        .stdin(Stdio::from(OwnedFd::from(theirs)))
        .stdout(Stdio::null())
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("can't start the resolver: {e}")))?;
    // the command holds the other end until dropped
    drop(command);
    ours.set_read_timeout(Some(READY_TIMEOUT))?;
    let ready = recv(&ours);
    ours.set_read_timeout(None)?;
    let outcome = match ready {
        Ok(Some(msg)) if msg == [OK] => Ok(()),
        Ok(Some(msg)) => match msg.split_first() {
            Some((&FAILED, why)) => {
                let why = &why[..why.len().min(MAX_ERROR_LEN)];
                Err(String::from_utf8_lossy(why).into_owned())
            }
            _ => Err("malformed setup message".into()),
        },
        Ok(None) => Err("exited during setup".into()),
        Err(e) => Err(format!("no answer during setup: {e}")),
    };
    match outcome {
        Ok(()) => Ok(Resolver {
            socket: Arc::new(ours),
            child,
        }),
        Err(why) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(io::Error::other(format!("resolver: {why}")))
        }
    }
}

impl Resolver {
    /// Split into the sending side (for the control thread, never blocks)
    /// and the receiving side (for a thread of its own).
    pub fn split(self) -> (Requests, Replies) {
        (
            Requests {
                socket: self.socket.clone(),
            },
            Replies {
                socket: self.socket,
                child: self.child,
            },
        )
    }
}

/// Sends lookups to the helper.
pub struct Requests {
    socket: Arc<Socket>,
}

impl Requests {
    /// Ask for the addresses of `name`, with `port`. Never blocks: fails
    /// with `WouldBlock` if the socket's buffer is full (it holds far more
    /// requests than the helper runs at once).
    pub fn send(&self, id: u32, name: &str, port: u16) -> io::Result<()> {
        if !is_valid_name(name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{name:?} is not a valid host name"),
            ));
        }
        self.socket
            .send_with_flags(&encode_request(id, name, port), libc::MSG_DONTWAIT)?;
        Ok(())
    }
}

impl Lookups for Requests {
    fn send(&self, id: u32, name: &str, port: u16) -> io::Result<()> {
        Requests::send(self, id, name, port)
    }
}

/// Receives the helper's replies.
pub struct Replies {
    socket: Arc<Socket>,
    child: Child,
}

impl Replies {
    /// The next reply, blocking; `None` once the helper has exited. A
    /// malformed reply is an error: the helper is broken or compromised,
    /// and shouldn't be trusted with anything anymore.
    pub fn recv(&self) -> io::Result<Option<Resolved>> {
        match recv(&self.socket)? {
            None => Ok(None),
            Some(msg) => decode_reply(&msg)
                .map(Some)
                .ok_or_else(|| invalid_data("malformed reply")),
        }
    }

    /// Wait for the helper to exit (after `recv` returned `None`).
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        self.child.wait()
    }
}

/// The helper's side (`weft resolver`): set up, then serve requests until
/// the node closes its end.
pub fn helper_main(sandbox: bool) -> io::Result<()> {
    let socket = stdin_socket()?;
    // executed as /proc/self/exe, it would show up as "exe"
    nix::sys::prctl::set_name(c"weft-resolver")?;
    start(&socket, sandbox)?;
    serve(socket)
}

/// Our end of the socket pair: stdin, which must be a seqpacket socket
/// (anything else means someone ran `weft resolver` by hand).
fn stdin_socket() -> io::Result<Socket> {
    let socket = Socket::from(io::stdin().as_fd().try_clone_to_owned()?);
    match socket.r#type() {
        Ok(t) if t == Type::SEQPACKET => Ok(socket),
        _ => Err(io::Error::other(
            "`weft resolver` is internal: `weft run` starts it",
        )),
    }
}

/// Set up, and tell the node whether that worked.
fn start(socket: &Socket, sandbox: bool) -> io::Result<()> {
    match setup(sandbox) {
        Ok(()) => {
            socket.send(&[OK])?;
            Ok(())
        }
        Err(e) => {
            let mut msg = vec![FAILED];
            msg.extend_from_slice(truncate(&e.to_string(), MAX_ERROR_LEN).as_bytes());
            let _ = socket.send(&msg);
            Err(e)
        }
    }
}

fn setup(sandbox: bool) -> io::Result<()> {
    become_nobody()?;
    // no core dumps, and no tracing by other processes running as nobody
    memory::no_dumps()?;
    if sandbox {
        landlock()?;
        seccomp()?;
    }
    Ok(())
}

/// Switch to user and group 65534 without supplementary groups, which
/// clears all capabilities, and check that there's no way back.
fn become_nobody() -> io::Result<()> {
    let failed = |e: &dyn std::fmt::Display| {
        io::Error::other(format!(
            "can't switch to user nobody ({NOBODY}): {e}. Resolving host names needs Weft to \
             start as root"
        ))
    };
    // while we still can: nothing we execute could regain capabilities
    drop_bounding(&CapsHashSet::new())?;
    let (uid, gid) = (Uid::from_raw(NOBODY), Gid::from_raw(NOBODY));
    setgroups(&[]).map_err(|e| failed(&e))?;
    setresgid(gid, gid, gid).map_err(|e| failed(&e))?;
    setresuid(uid, uid, uid).map_err(|e| failed(&e))?;
    let uids = getresuid().map_err(|e| failed(&e))?;
    let gids = getresgid().map_err(|e| failed(&e))?;
    let ids = [uids.real, uids.effective, uids.saved].map(Uid::as_raw);
    let group_ids = [gids.real, gids.effective, gids.saved].map(Gid::as_raw);
    if ids != [NOBODY; 3] || group_ids != [NOBODY; 3] || !getgroups().is_ok_and(|g| g.is_empty()) {
        return Err(failed(&"the IDs didn't change"));
    }
    // dropping root's user ID clears the capabilities (we never set
    // keep-caps); check it, and that root can't come back
    for set in [CapSet::Effective, CapSet::Permitted, CapSet::Ambient] {
        if !caps::read(None, set).map_err(|e| failed(&e))?.is_empty() {
            return Err(failed(&format!("still have {set:?} capabilities")));
        }
    }
    if setresuid(Uid::from_raw(0), Uid::from_raw(0), Uid::from_raw(0)).is_ok() {
        return Err(failed(&"could switch back to root"));
    }
    Ok(())
}

/// Paths the C library's resolver reads: the system configuration and
/// shared libraries (glibc loads name service modules), and the directory
/// `/etc/resolv.conf` really lives in (often a symlink, e.g. into
/// `/run/systemd/resolve`).
fn readable_paths() -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = ["/etc", "/usr", "/lib", "/lib64", "/lib32"]
        .into_iter()
        .map(PathBuf::from)
        .collect();
    for file in ["/etc/resolv.conf", "/etc/hosts"] {
        if let Some(dir) = Path::new(file)
            .canonicalize()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
        {
            paths.push(dir);
        }
    }
    paths.retain(|p| p.exists());
    paths
}

/// Directories with the sockets of local resolver daemons (systemd-resolved
/// for glibc's `resolve` module, nscd).
const DAEMON_DIRS: &[&str] = &["/run/systemd/resolve", "/run/nscd", "/var/run/nscd"];

fn landlock() -> io::Result<()> {
    // as in the node's sandbox: all file system rights of the newest ABI,
    // network rights listed explicitly. DNS needs UDP to any address
    // (connecting a UDP socket also checks routes, for glibc's address
    // sorting), binding an ephemeral UDP port (musl does), and TCP to port
    // 53 (for replies too large for UDP).
    let abi = ABI::V10;
    let daemon_dirs: Vec<&str> = DAEMON_DIRS
        .iter()
        .copied()
        .filter(|d| Path::new(d).exists())
        .collect();
    let status = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .and_then(|r| {
            r.handle_access(AccessNet::BindTcp | AccessNet::ConnectTcp | AccessNet::BindUdp)
        })
        .and_then(|r| r.scope(Scope::Signal | Scope::AbstractUnixSocket))
        .and_then(|r| r.create())
        .and_then(|r| {
            r.add_rules(path_beneath_rules(
                readable_paths(),
                AccessFs::ReadFile | AccessFs::ReadDir,
            ))
        })
        .and_then(|r| r.add_rules(path_beneath_rules(daemon_dirs, AccessFs::ResolveUnix)))
        .and_then(|r| r.add_rule(NetPort::new(53, AccessNet::ConnectTcp)))
        .and_then(|r| r.add_rule(NetPort::new(0, AccessNet::BindUdp)))
        .and_then(|r| r.restrict_self())
        .map_err(|e| error("resolver Landlock", e))?;
    if status.ruleset == RulesetStatus::NotEnforced {
        return Err(error(
            "resolver Landlock",
            "not supported by this kernel (needs Linux 5.13)",
        ));
    }
    Ok(())
}

// c_int on musl, c_ulong on glibc
#[allow(clippy::unnecessary_cast)]
const FIONREAD: u64 = libc::FIONREAD as u64;

/// System calls the helper may make without conditions: those glibc's and
/// musl's resolvers made in a trace (`strace -f`, with systemd-resolved,
/// and with DNS over UDP and TCP), plus rare but legitimate ones (signals,
/// sleeping, `realloc`).
const ALLOWED: &[libc::c_long] = &[
    // I/O on descriptors we have
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_writev,
    libc::SYS_close,
    libc::SYS_lseek,
    libc::SYS_fcntl,
    // DNS, talking to the node and to resolver daemons
    libc::SYS_connect,
    libc::SYS_bind,
    libc::SYS_getsockname,
    libc::SYS_getsockopt,
    libc::SYS_setsockopt,
    libc::SYS_sendto,
    libc::SYS_recvfrom,
    libc::SYS_sendmsg,
    libc::SYS_recvmsg,
    libc::SYS_sendmmsg,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_poll,
    libc::SYS_ppoll,
    // reading files (Landlock decides which)
    libc::SYS_newfstatat,
    libc::SYS_statx,
    libc::SYS_fstat,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_stat,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_lstat,
    // memory: glibc maps its name service modules executable. Unlike the
    // node, the helper may do that: it's unprivileged, and Landlock only
    // lets it read the system's libraries.
    libc::SYS_brk,
    libc::SYS_mmap,
    libc::SYS_mprotect,
    libc::SYS_munmap,
    libc::SYS_mremap,
    libc::SYS_madvise,
    // threads and synchronization
    libc::SYS_futex,
    libc::SYS_set_robust_list,
    libc::SYS_rseq,
    libc::SYS_sigaltstack,
    libc::SYS_gettid,
    libc::SYS_getpid,
    libc::SYS_sched_getaffinity,
    libc::SYS_sched_yield,
    libc::SYS_exit,
    libc::SYS_exit_group,
    // signals
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_restart_syscall,
    // time, sleeping, randomness (DNS query IDs)
    libc::SYS_clock_gettime,
    libc::SYS_gettimeofday,
    libc::SYS_clock_nanosleep,
    libc::SYS_nanosleep,
    libc::SYS_getrandom,
    libc::SYS_uname,
    // fail with EOPNOTSUPP (second filter): systemd's name service modules
    // probe whether sockets support extended attributes, and do without
    libc::SYS_fgetxattr,
    libc::SYS_fsetxattr,
];

fn seccomp() -> io::Result<()> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> =
        ALLOWED.iter().map(|&nr| (nr, Vec::new())).collect();
    // sockets only for DNS (IPv4 and IPv6), resolver daemons (Unix), and
    // glibc's address sorting (it asks the kernel for our addresses over
    // netlink)
    let domains = [
        libc::AF_INET,
        libc::AF_INET6,
        libc::AF_UNIX,
        libc::AF_NETLINK,
    ];
    rules.insert(
        libc::SYS_socket,
        domains
            .iter()
            .map(|&d| rule(vec![masked(0, 0xffff_ffff, d as u64)]))
            .collect(),
    );
    // only FIONREAD (glibc's resolver asks how large a reply is)
    rules.insert(
        libc::SYS_ioctl,
        vec![rule(vec![masked(1, 0xffff_ffff, FIONREAD)])],
    );
    // only naming threads
    rules.insert(
        libc::SYS_prctl,
        vec![rule(vec![masked(0, u64::MAX, libc::PR_SET_NAME as u64)])],
    );
    // only threads, no processes
    let thread = libc::CLONE_THREAD as u64;
    rules.insert(libc::SYS_clone, vec![rule(vec![masked(0, thread, thread)])]);
    // clone3 fails with ENOSYS (second filter), see the node's sandbox
    rules.insert(libc::SYS_clone3, Vec::new());
    // abort() signals its own process, nothing else
    let pid = std::process::id() as u64;
    rules.insert(libc::SYS_tgkill, vec![rule(vec![masked(0, u64::MAX, pid)])]);
    // opening files only for reading
    let write = (libc::O_ACCMODE | libc::O_CREAT | libc::O_TRUNC) as u64;
    rules.insert(libc::SYS_openat, vec![rule(vec![masked(2, write, 0)])]);
    #[cfg(target_arch = "x86_64")]
    rules.insert(libc::SYS_open, vec![rule(vec![masked(1, write, 0)])]);

    let arch = std::env::consts::ARCH
        .try_into()
        .map_err(|e| error("resolver seccomp", e))?;
    let allowlist: BpfProgram = SeccompFilter::new(
        rules,
        SeccompAction::KillProcess,
        SeccompAction::Allow,
        arch,
    )
    .and_then(|f| f.try_into())
    .map_err(|e| error("resolver seccomp", e))?;
    let no_clone3: BpfProgram = SeccompFilter::new(
        [(libc::SYS_clone3, Vec::new())].into(),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        arch,
    )
    .and_then(|f| f.try_into())
    .map_err(|e| error("resolver seccomp", e))?;
    let no_xattrs: BpfProgram = SeccompFilter::new(
        [
            (libc::SYS_fgetxattr, Vec::new()),
            (libc::SYS_fsetxattr, Vec::new()),
        ]
        .into(),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EOPNOTSUPP as u32),
        arch,
    )
    .and_then(|f| f.try_into())
    .map_err(|e| error("resolver seccomp", e))?;
    seccompiler::apply_filter(&no_clone3).map_err(|e| error("resolver seccomp", e))?;
    seccompiler::apply_filter(&no_xattrs).map_err(|e| error("resolver seccomp", e))?;
    seccompiler::apply_filter(&allowlist).map_err(|e| error("resolver seccomp", e))?;
    Ok(())
}

/// Serve requests until the node closes its end, each lookup in a thread of
/// its own, at most [`MAX_CONCURRENT`] at once.
fn serve(socket: Socket) -> io::Result<()> {
    let socket = Arc::new(socket);
    let (tokens_tx, tokens_rx) = bounded(MAX_CONCURRENT);
    for _ in 0..MAX_CONCURRENT {
        tokens_tx.send(()).unwrap();
    }
    while let Some(msg) = recv(&socket)? {
        let (id, name, port) =
            decode_request(&msg).ok_or_else(|| invalid_data("malformed request"))?;
        tokens_rx.recv().unwrap();
        let socket = socket.clone();
        let tokens_tx = tokens_tx.clone();
        thread::Builder::new()
            .name("resolve".into())
            .spawn(move || {
                let reply = Resolved {
                    id,
                    result: resolve(&name, port),
                };
                // the node may be gone; then the next recv ends the loop
                let _ = socket.send(&encode_reply(&reply));
                tokens_tx.send(()).unwrap();
            })?;
    }
    Ok(())
}

/// Look `name` up with the C library (`getaddrinfo`): IPv4 and IPv6, from
/// `/etc/hosts`, DNS, or whatever else the system is configured for.
fn resolve(name: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let mut addrs = Vec::new();
    for addr in (name, port).to_socket_addrs().map_err(|e| e.to_string())? {
        if !addrs.contains(&addr) && addrs.len() < MAX_ADDRS {
            addrs.push(addr);
        }
    }
    if addrs.is_empty() {
        return Err("no addresses".into());
    }
    Ok(addrs)
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt, os::unix::process::ExitStatusExt};

    use super::*;

    #[test]
    fn names() {
        assert!(is_valid_name("lighthouse-1.example.org"));
        assert!(is_valid_name("_srv.internal"));
        assert!(is_valid_name("localhost"));
        assert!(is_valid_name(&"a".repeat(253)));
        assert!(!is_valid_name(&"a".repeat(254)));
        assert!(!is_valid_name(""));
        assert!(!is_valid_name("exa mple.org"));
        assert!(!is_valid_name("bücher.example"));
        assert!(!is_valid_name("a/b"));
        assert!(!is_valid_name("a%eth0"));
    }

    #[test]
    fn requests_round_trip() {
        let msg = encode_request(7, "lh.example.org", 4242);
        assert_eq!(
            decode_request(&msg),
            Some((7, "lh.example.org".into(), 4242))
        );
        assert_eq!(decode_request(&msg[..5]), None);
        assert_eq!(decode_request(&encode_request(7, "", 4242)), None);
        assert_eq!(decode_request(&encode_request(7, "a b", 4242)), None);
    }

    #[test]
    fn replies_round_trip() {
        let addrs: Vec<SocketAddr> = vec![
            "192.0.2.1:4242".parse().unwrap(),
            "[2001:db8::1]:4242".parse().unwrap(),
            SocketAddrV6::new("fe80::1".parse().unwrap(), 4242, 0, 3).into(),
        ];
        for result in [Ok(addrs), Err("Name or service not known".to_string())] {
            let reply = Resolved { id: 9, result };
            assert_eq!(decode_reply(&encode_reply(&reply)), Some(reply));
        }
        // too many addresses are cut off when encoding
        let many: Vec<SocketAddr> = (1..=20)
            .map(|i| SocketAddr::new([192, 0, 2, i].into(), 1))
            .collect();
        let reply = decode_reply(&encode_reply(&Resolved {
            id: 1,
            result: Ok(many),
        }))
        .unwrap();
        assert_eq!(reply.result.unwrap().len(), MAX_ADDRS);
        // a long error message is cut off at a character boundary
        let long = "ä".repeat(150);
        let reply = decode_reply(&encode_reply(&Resolved {
            id: 1,
            result: Err(long),
        }))
        .unwrap();
        assert_eq!(reply.result.unwrap_err(), "ä".repeat(100));
    }

    #[test]
    fn malformed_replies() {
        let ok = encode_reply(&Resolved {
            id: 1,
            result: Ok(vec!["192.0.2.1:1".parse().unwrap()]),
        });
        assert!(decode_reply(&ok).is_some());
        // too short, a partial address, no address, unknown status
        assert_eq!(decode_reply(&ok[..4]), None);
        assert_eq!(decode_reply(&ok[..ok.len() - 1]), None);
        assert_eq!(decode_reply(&ok[..5]), None);
        let mut unknown = ok.clone();
        unknown[4] = 2;
        assert_eq!(decode_reply(&unknown), None);
        // more than MAX_ADDRS
        let mut many = ok[..5].to_vec();
        for _ in 0..=MAX_ADDRS {
            many.extend_from_slice(&ok[5..]);
        }
        assert_eq!(decode_reply(&many), None);
        // an error that isn't UTF-8, or too long
        assert_eq!(decode_reply(&[0, 0, 0, 1, FAILED, 0xff]), None);
        let mut long = vec![0, 0, 0, 1, FAILED];
        long.extend_from_slice(&[b'x'; MAX_ERROR_LEN + 1]);
        assert_eq!(decode_reply(&long), None);
    }

    const HELPER: &str = "WEFT_RESOLVER_TEST_SECRET";
    /// A name to resolve in addition (one that needs DNS).
    const NAME: &str = "WEFT_RESOLVER_TEST_NAME";
    const TRACE: &str = "WEFT_RESOLVER_TEST_TRACE";
    /// Run `helper_main` itself.
    const REAL: &str = "WEFT_RESOLVER_TEST_REAL";

    fn helper_command() -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "node::resolver::tests::helper_child",
                "--nocapture",
            ])
            .env_clear();
        command
    }

    #[test]
    fn helper_refuses_without_root() {
        if Uid::effective().is_root() {
            eprintln!("skipped: needs a user other than root");
            return;
        }
        let mut command = helper_command();
        command.env(REAL, "1").stderr(Stdio::null());
        let Err(e) = spawn_command(command) else {
            panic!("the helper started");
        };
        assert!(e.to_string().contains("can't switch to user nobody"), "{e}");
    }

    /// The helper, run by `helper_resolves_unprivileged` as a child process
    /// (it switches users and sandboxes itself, which would break the other
    /// tests). Like `helper_main`, with checks after setting up, and a
    /// forbidden system call at the end, which must kill it.
    #[test]
    fn helper_child() {
        if std::env::var_os(REAL).is_some() {
            let _ = helper_main(true);
            std::process::exit(1);
        }
        let Some(secret) = std::env::var_os(HELPER) else {
            return;
        };
        let socket = stdin_socket().unwrap();
        if std::env::var_os(TRACE).is_some() {
            // for collecting the system calls with strace: no seccomp
            become_nobody().unwrap();
            landlock().unwrap();
        } else {
            setup(true).unwrap();
        }
        // root's files are out of reach (in a user namespace, /etc/shadow
        // belongs to an unmapped user, so it's unreadable anyway)
        assert!(fs::read(&secret).is_err());
        assert!(fs::read("/etc/shadow").is_err());
        // and so is everything outside the system's configuration
        assert!(fs::read_dir(std::env::temp_dir()).is_err());
        assert!(fs::read_to_string("/etc/hosts").is_ok());
        socket.send(&[OK]).unwrap();
        serve(socket).unwrap();
        eprintln!("served");
        // opening a file for writing is outside the allowlist: killed
        let _ = fs::write(std::env::temp_dir().join("weft-resolver-new"), "no");
        std::process::exit(0);
    }

    /// Needs root, in a user namespace with a mapping for user 65534:
    /// `unshare --map-auto --map-root-user cargo test resolver`.
    #[test]
    fn helper_resolves_unprivileged() {
        if !Uid::effective().is_root() {
            eprintln!("skipped: needs root (see the comment)");
            return;
        }
        let dir = std::env::temp_dir().join(format!("weft-resolver-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let secret = dir.join("secret");
        fs::write(&secret, "root only").unwrap();
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();

        let mut command = helper_command();
        command
            .env(HELPER, &secret)
            .envs(std::env::vars_os().filter(|(k, _)| k == TRACE))
            .stderr(Stdio::piped());
        let resolver = spawn_command(command);
        fs::remove_dir_all(&dir).unwrap();
        let (requests, replies) = resolver.unwrap().split();

        // several at once, answered by ID
        requests.send(1, "localhost", 4242).unwrap();
        requests.send(2, "does-not-exist.invalid", 4242).unwrap();
        requests.send(3, "localhost", 53).unwrap();
        assert!(requests.send(4, "not a name", 1).is_err());
        let mut got = BTreeMap::new();
        for _ in 0..3 {
            let reply = replies.recv().unwrap().unwrap();
            got.insert(reply.id, reply.result);
        }
        let local: Vec<SocketAddr> = vec![
            "127.0.0.1:4242".parse().unwrap(),
            "[::1]:4242".parse().unwrap(),
        ];
        let addrs = got[&1].as_ref().unwrap();
        assert!(addrs.iter().any(|a| local.contains(a)), "{addrs:?}");
        assert!(got[&2].is_err(), "{:?}", got[&2]);
        assert!(got[&3].as_ref().unwrap().iter().all(|a| a.port() == 53));
        if let Ok(name) = std::env::var(NAME) {
            requests.send(5, &name, 4242).unwrap();
            let reply = replies.recv().unwrap().unwrap();
            assert!(reply.result.is_ok(), "{name}: {reply:?}");
        }

        // closing our end ends the helper, which then makes a forbidden call
        drop(requests);
        let Replies { socket, mut child } = replies;
        drop(socket);
        let status = child.wait().unwrap();
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert!(stderr.contains("served"), "{stderr}");
        assert_eq!(status.signal(), Some(libc::SIGSYS), "{stderr}");
    }
}
