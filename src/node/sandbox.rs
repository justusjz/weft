//! The sandbox the node enters (see `privsep`) once it has its TUN device
//! and sockets from the privileged parent, before it starts any thread
//! (capabilities, Landlock and seccomp are per thread, and only inherited
//! by threads created afterwards).
//!
//! The node stays root, but without capabilities, so it can't change the
//! system anymore. Root still owns many files and processes, though, which
//! file permissions and signals don't protect against root without
//! capabilities: Landlock forbids all file access (the parent reads the
//! configuration and its files for the node), and seccomp limits the
//! system calls to those the node makes while running, killing the process
//! on any other. With `sandbox = "log"`, seccomp logs such calls and
//! carries them out instead (see `notify`), to try the allowlist in
//! production.
//!
//! The allowlist comes from tracing all e2e scenarios with `strace -f`, for
//! glibc and musl builds (they differ, e.g. `clone` vs `clone3`, `open` vs
//! `openat`, `sendmsg` vs `sendmmsg`), plus rare but legitimate calls.

use std::{collections::BTreeMap, io};

use caps::{CapSet, Capability, CapsHashSet};
use landlock::{
    ABI, Access, AccessFs, AccessNet, NetPort, Ruleset, RulesetAttr, RulesetCreatedAttr,
    RulesetError, RulesetStatus, Scope,
};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};

mod notify;

fn error(what: &str, e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!(
        "can't enter the sandbox ({what}: {e}). Only to debug, set sandbox = false"
    ))
}

/// Enter the sandbox. With `keep_ipc_lock`, CAP_IPC_LOCK stays: memory is
/// locked with MCL_FUTURE, so every later allocation is locked, which
/// without the capability counts against the memlock limit (seccomp
/// blocks all explicit locking, so it grants nothing else). With
/// `log_only`, seccomp logs system calls outside its allowlist instead of
/// killing the process. The node may connect over TCP to the ports in
/// `connect` (an enrolled node's enrollment server's, WebSocket URLs' or
/// their proxy's), and with `accept`, accept TCP connections on a listener
/// it got (WebSocket connections, as a lighthouse or relay).
pub fn enter(keep_ipc_lock: bool, log_only: bool, connect: &[u16], accept: bool) -> io::Result<()> {
    landlock(connect)?;
    drop_capabilities(keep_ipc_lock)?;
    let tcp = match (connect.is_empty(), accept) {
        (false, _) => Tcp::Connect,
        (true, true) => Tcp::Accept,
        (true, false) => Tcp::None,
    };
    seccomp(log_only, tcp)
}

/// What the node does with TCP, for seccomp.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tcp {
    None,
    /// Only accepting, on a listener bound before: no new sockets.
    Accept,
    /// Connecting (and maybe accepting).
    Connect,
}

fn landlock(connect: &[u16]) -> io::Result<()> {
    // all file system rights of the newest ABI this crate knows (older
    // kernels enforce what they can), and none granted: the node reads no
    // files, so new rights can only forbid what we don't do. Network rights and
    // scopes are listed explicitly instead: newer ABIs add some that would
    // forbid what we need (ABI 10's ConnectSendUdp covers every datagram
    // sent to an explicit address). No new UDP binds: our sockets are bound
    // already, and sending on them needs no bind. No TCP, except connecting
    // to the ports in `connect` (Linux 6.7 and later enforce that); the
    // WebSocket listener is bound already, too.
    let abi = ABI::V10;
    let status = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .and_then(|r| {
            r.handle_access(AccessNet::BindTcp | AccessNet::ConnectTcp | AccessNet::BindUdp)
        })
        .and_then(|r| r.scope(Scope::Signal | Scope::AbstractUnixSocket))
        .and_then(|r| r.create())
        .and_then(|r| {
            r.add_rules(
                connect
                    .iter()
                    .map(|&port| Ok::<_, RulesetError>(NetPort::new(port, AccessNet::ConnectTcp))),
            )
        })
        .and_then(|r| r.restrict_self())
        .map_err(|e| error("Landlock", e))?;
    if status.ruleset == RulesetStatus::NotEnforced {
        return Err(error(
            "Landlock",
            "not supported by this kernel (needs Linux 5.13)",
        ));
    }
    Ok(())
}

fn drop_capabilities(keep_ipc_lock: bool) -> io::Result<()> {
    let keep: CapsHashSet = if keep_ipc_lock {
        [Capability::CAP_IPC_LOCK].into()
    } else {
        CapsHashSet::new()
    };
    keep_only(&keep)
}

/// Limit the privileged parent (see `privsep`) to the capabilities it
/// still needs once the node runs: `CAP_NET_ADMIN`, to change the TUN
/// device's MTU and routes on reload, and with `keep_ipc_lock`
/// `CAP_IPC_LOCK` (see `enter`). Only those it has: it may have been
/// started with fewer.
pub fn limit_parent(keep_ipc_lock: bool) -> io::Result<()> {
    let mut keep: CapsHashSet = [Capability::CAP_NET_ADMIN].into();
    if keep_ipc_lock {
        keep.insert(Capability::CAP_IPC_LOCK);
    }
    let permitted = caps::read(None, CapSet::Permitted).map_err(|e| error("capabilities", e))?;
    keep_only(&keep.intersection(&permitted).copied().collect())
}

/// Drop all capabilities but `keep`, in every set.
fn keep_only(keep: &CapsHashSet) -> io::Result<()> {
    drop_bounding(keep)?;
    caps::clear(None, CapSet::Ambient).map_err(|e| error("capabilities", e))?;
    caps::clear(None, CapSet::Inheritable).map_err(|e| error("capabilities", e))?;
    caps::set(None, CapSet::Effective, keep).map_err(|e| error("capabilities", e))?;
    caps::set(None, CapSet::Permitted, keep).map_err(|e| error("capabilities", e))?;
    let permitted = caps::read(None, CapSet::Permitted).map_err(|e| error("capabilities", e))?;
    if !permitted.is_subset(keep) {
        return Err(error("capabilities", format!("still have {permitted:?}")));
    }
    Ok(())
}

/// Drop all capabilities but `keep` from the bounding set. That needs
/// CAP_SETPCAP, so it goes first. Without it (e.g. started with only the
/// capabilities it needs), the bounding set stays, which is fine: it only
/// limits what executing a privileged program grants, and no_new_privs and
/// seccomp forbid that.
fn drop_bounding(keep: &CapsHashSet) -> io::Result<()> {
    let setpcap = caps::has_cap(None, CapSet::Effective, Capability::CAP_SETPCAP)
        .map_err(|e| error("capabilities", e))?;
    if setpcap {
        for cap in caps::all() {
            if !keep.contains(&cap) && caps::has_cap(None, CapSet::Bounding, cap).unwrap_or(false) {
                caps::drop(None, CapSet::Bounding, cap).map_err(|e| error("capabilities", e))?;
            }
        }
    }
    Ok(())
}

/// A condition on argument `index`: `(arg & mask) == value`.
fn masked(index: u8, mask: u64, value: u64) -> SeccompCondition {
    SeccompCondition::new(
        index,
        SeccompCmpArgLen::Qword,
        SeccompCmpOp::MaskedEq(mask),
        value,
    )
    .expect("valid condition")
}

/// A condition on the 32-bit argument `index`: `arg == value`.
fn int_eq(index: u8, value: u64) -> SeccompCondition {
    SeccompCondition::new(index, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, value)
        .expect("valid condition")
}

fn rule(conditions: Vec<SeccompCondition>) -> SeccompRule {
    SeccompRule::new(conditions).expect("valid rule")
}

/// System calls allowed without conditions.
const ALLOWED: &[libc::c_long] = &[
    // I/O on descriptors we have
    libc::SYS_read,
    libc::SYS_write,
    // writing to a TUN device without virtio-net headers
    libc::SYS_writev,
    libc::SYS_close,
    libc::SYS_lseek,
    libc::SYS_recvmmsg,
    libc::SYS_sendmmsg,
    libc::SYS_sendmsg,
    // the channel to the parent (`privsep`)
    libc::SYS_recvmsg,
    libc::SYS_shutdown,
    // the local API's connections (getsockopt below)
    libc::SYS_accept4,
    // signal-hook's self-pipe
    libc::SYS_recvfrom,
    libc::SYS_sendto,
    // reading files on reload (Landlock decides which)
    libc::SYS_newfstatat,
    libc::SYS_statx,
    libc::SYS_fstat,
    libc::SYS_readlinkat,
    libc::SYS_getcwd,
    // memory (mmap and mprotect below, without PROT_EXEC)
    libc::SYS_brk,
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
    // time (usually in the vDSO, but not everywhere) and sleeping
    libc::SYS_clock_gettime,
    libc::SYS_gettimeofday,
    libc::SYS_clock_nanosleep,
    libc::SYS_nanosleep,
    libc::SYS_getrandom,
    // the polling variant musl and glibc use on this architecture
    #[cfg(target_arch = "x86_64")]
    libc::SYS_poll,
    libc::SYS_ppoll,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_stat,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_lstat,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_readlink,
];

fn seccomp(log_only: bool, tcp: Tcp) -> io::Result<()> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> =
        ALLOWED.iter().map(|&nr| (nr, Vec::new())).collect();
    let prot_exec = libc::PROT_EXEC as u64;
    // no new executable memory
    rules.insert(libc::SYS_mmap, vec![rule(vec![masked(2, prot_exec, 0)])]);
    rules.insert(
        libc::SYS_mprotect,
        vec![rule(vec![masked(2, prot_exec, 0)])],
    );
    // only naming threads
    rules.insert(
        libc::SYS_prctl,
        vec![rule(vec![masked(0, u64::MAX, libc::PR_SET_NAME as u64)])],
    );
    // only threads, no processes
    let thread = libc::CLONE_THREAD as u64;
    rules.insert(libc::SYS_clone, vec![rule(vec![masked(0, thread, thread)])]);
    // clone3 takes its flags in memory, out of the filter's reach: it fails
    // with ENOSYS (second filter), and the C library falls back to clone
    rules.insert(libc::SYS_clone3, Vec::new());
    // papaya's memory reclamation (seize) queries and registers private
    // expedited barriers when a map is created, and issues one whenever a
    // batch of retired entries fills up, i.e. only under load. They only
    // affect this process's threads.
    rules.insert(
        libc::SYS_membarrier,
        [
            libc::MEMBARRIER_CMD_QUERY,
            libc::MEMBARRIER_CMD_PRIVATE_EXPEDITED,
            libc::MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED,
        ]
        .into_iter()
        .map(|cmd| rule(vec![int_eq(0, cmd as u64), int_eq(1, 0)]))
        .collect(),
    );
    // descriptor flags, duplicating, non-blocking mode. Not F_SETOWN,
    // F_SETSIG and O_ASYNC, which would let the node have the kernel signal
    // any process (as root, every permission check passes; Landlock's
    // signal scope covers that only from Linux 6.12), nor leases and
    // directory notifications, which signal too
    let o_async = libc::O_ASYNC as u64;
    rules.insert(
        libc::SYS_fcntl,
        [
            libc::F_GETFD,
            libc::F_SETFD,
            libc::F_GETFL,
            libc::F_DUPFD_CLOEXEC,
        ]
        .into_iter()
        .map(|cmd| rule(vec![int_eq(1, cmd as u64)]))
        .chain([rule(vec![
            int_eq(1, libc::F_SETFL as u64),
            masked(2, o_async, 0),
        ])])
        .collect(),
    );
    // abort() signals its own process, nothing else
    let pid = std::process::id() as u64;
    rules.insert(libc::SYS_tgkill, vec![rule(vec![masked(0, u64::MAX, pid)])]);
    // the local API's clients: who they are
    let sockopt = |level: libc::c_int, name: libc::c_int| {
        rule(vec![int_eq(1, level as u64), int_eq(2, name as u64)])
    };
    rules.insert(
        libc::SYS_getsockopt,
        vec![sockopt(libc::SOL_SOCKET, libc::SO_PEERCRED)],
    );
    if tcp != Tcp::None {
        tcp_rules(&mut rules, sockopt, tcp == Tcp::Connect);
    }
    // opening files only for reading
    let write = (libc::O_ACCMODE | libc::O_CREAT | libc::O_TRUNC) as u64;
    rules.insert(libc::SYS_openat, vec![rule(vec![masked(2, write, 0)])]);
    #[cfg(target_arch = "x86_64")]
    rules.insert(libc::SYS_open, vec![rule(vec![masked(1, write, 0)])]);

    let arch = std::env::consts::ARCH
        .try_into()
        .map_err(|e| error("seccomp", e))?;
    // seccompiler has no action for notifications: in log mode, build the
    // filter with Trap (used nowhere else) and replace it afterwards. A
    // foreign architecture's system call still kills.
    let mismatch = if log_only {
        SeccompAction::Trap
    } else {
        SeccompAction::KillProcess
    };
    let mut allowlist: BpfProgram = SeccompFilter::new(rules, mismatch, SeccompAction::Allow, arch)
        .and_then(|f| f.try_into())
        .map_err(|e| error("seccomp", e))?;
    if log_only {
        notify_instead_of_trap(&mut allowlist);
    }
    let no_clone3: BpfProgram = SeccompFilter::new(
        [(libc::SYS_clone3, Vec::new())].into(),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        arch,
    )
    .and_then(|f| f.try_into())
    .map_err(|e| error("seccomp", e))?;
    // the kernel applies the strictest result of all filters. The allowlist
    // goes last: installing a filter calls prctl(PR_SET_NO_NEW_PRIVS) and
    // seccomp(), which it doesn't allow.
    seccompiler::apply_filter(&no_clone3).map_err(|e| error("seccomp", e))?;
    if log_only {
        notify::install_and_watch(&allowlist).map_err(|e| error("seccomp", e))?;
    } else {
        seccompiler::apply_filter(&allowlist).map_err(|e| error("seccomp", e))?;
    }
    Ok(())
}

/// TCP: an enrolled node's connections to its enrollment server, and
/// WebSocket connections (Landlock limits both to their ports): with
/// `connect`, TCP sockets and connecting with a timeout (non-blocking, then
/// waiting, then the result); the socket options the HTTP client and the
/// WebSocket thread set. Accepting needs nothing more (`accept4` is allowed
/// for the local API anyway).
///
/// Sockets only with protocol 0 or IPPROTO_TCP: Landlock's TCP rules
/// don't cover other stream protocols (MPTCP, SMC and SCTP sockets connect
/// to any port).
fn tcp_rules(
    rules: &mut BTreeMap<i64, Vec<SeccompRule>>,
    sockopt: impl Fn(libc::c_int, libc::c_int) -> SeccompRule,
    connect: bool,
) {
    if connect {
        let stream = libc::SOCK_STREAM as u64;
        let families = [libc::AF_INET, libc::AF_INET6];
        let protocols = [0, libc::IPPROTO_TCP];
        rules.insert(
            libc::SYS_socket,
            families
                .into_iter()
                .flat_map(|family| protocols.map(|protocol| (family, protocol)))
                .map(|(family, protocol)| {
                    rule(vec![
                        int_eq(0, family as u64),
                        masked(1, 0xf, stream),
                        int_eq(2, protocol as u64),
                    ])
                })
                .collect(),
        );
        rules.insert(libc::SYS_connect, Vec::new());
    }
    rules.insert(libc::SYS_getsockname, Vec::new());
    rules.insert(libc::SYS_getpeername, Vec::new());
    // FIONBIO's type differs between the C libraries
    #[allow(clippy::unnecessary_cast)]
    let fionbio = libc::FIONBIO as u64;
    rules.insert(libc::SYS_ioctl, vec![rule(vec![int_eq(1, fionbio)])]);
    rules
        .get_mut(&libc::SYS_getsockopt)
        .expect("inserted")
        .push(sockopt(libc::SOL_SOCKET, libc::SO_ERROR));
    rules.insert(
        libc::SYS_setsockopt,
        vec![
            sockopt(libc::SOL_SOCKET, libc::SO_RCVTIMEO),
            sockopt(libc::SOL_SOCKET, libc::SO_SNDTIMEO),
            sockopt(libc::IPPROTO_TCP, libc::TCP_NODELAY),
            sockopt(libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT),
        ],
    );
}

/// Turn every "return Trap" of `program` into "return notification".
fn notify_instead_of_trap(program: &mut BpfProgram) {
    const BPF_RET_K: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
    let mut replaced = 0;
    for instruction in program.iter_mut() {
        if instruction.code == BPF_RET_K && instruction.k == libc::SECCOMP_RET_TRAP {
            instruction.k = libc::SECCOMP_RET_USER_NOTIF;
            replaced += 1;
        }
    }
    assert!(replaced > 0, "no mismatch action in the seccomp filter");
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::process::ExitStatusExt, path::PathBuf, process::Command};

    use super::*;

    const CHILD: &str = "WEFT_SANDBOX_TEST_DIR";

    /// Runs in a child process (the sandbox applies to the whole process,
    /// and would break the other tests): enters the sandbox step by step
    /// (`enter`'s steps, with checks in between that the finished sandbox
    /// wouldn't allow), checks what it allows, then makes a forbidden system
    /// call, which must kill it.
    #[test]
    fn sandbox_child() {
        let Some(dir) = std::env::var_os(CHILD) else {
            return;
        };
        let dir = PathBuf::from(dir);
        assert_eq!(fs::read_to_string(dir.join("readable")).unwrap(), "yes");
        // the channel to the parent exists before the sandbox, too
        let (a, b) = crate::sys::channel::Channel::test_pair();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        landlock(&[]).unwrap();
        drop_capabilities(false).unwrap();
        assert!(caps::read(None, CapSet::Effective).unwrap().is_empty());
        assert!(caps::read(None, CapSet::Permitted).unwrap().is_empty());
        seccomp(false, Tcp::None).unwrap();
        // no file can be read anymore
        let e = fs::read_to_string(dir.join("readable")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(fs::read_to_string("/etc/hostname").is_err());
        // and still works
        a.send(b"hello", &[]).unwrap();
        assert_eq!(&b.recv(10).unwrap().unwrap().0[..], b"hello");
        a.close().unwrap();
        // the descriptor flags the node changes
        fcntl_allowed(&socket);
        // papaya's barriers: creating a map queries and registers them,
        // retiring enough entries issues one
        let map = papaya::HashMap::new();
        for i in 0..10_000u32 {
            map.pin().insert(i % 16, i);
        }
        eprintln!("checks passed");
        // opening a file for writing is outside the allowlist: killed
        let _ = fs::write(dir.join("new"), "no");
        // not reached
        std::process::exit(0);
    }

    /// The fcntl commands the node uses (the C libraries' and ours).
    fn fcntl_allowed(socket: &std::net::UdpSocket) {
        use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl};
        let flags = OFlag::from_bits_retain(fcntl(socket, FcntlArg::F_GETFL).unwrap());
        fcntl(socket, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK)).unwrap();
        let fd = FdFlag::from_bits_retain(fcntl(socket, FcntlArg::F_GETFD).unwrap());
        fcntl(socket, FcntlArg::F_SETFD(fd | FdFlag::FD_CLOEXEC)).unwrap();
        socket.try_clone().unwrap();
    }

    const CALL: &str = "WEFT_SANDBOX_TEST_CALL";

    /// Runs in a child process: makes the fcntl call named by `CALL`,
    /// which must kill it.
    #[test]
    fn sandbox_fcntl_child() {
        use nix::fcntl::{FcntlArg, OFlag, fcntl};
        let Some(call) = std::env::var_os(CALL) else {
            return;
        };
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        enter(false, false, &[], false).unwrap();
        eprintln!("entered");
        let _ = match call.to_str().unwrap() {
            // signal-driven I/O: with F_SETOWN/F_SETSIG, the kernel would
            // signal any process for us
            "async" => fcntl(&socket, FcntlArg::F_SETFL(OFlag::O_ASYNC)),
            // a command outside the list
            "dupfd" => fcntl(&socket, FcntlArg::F_DUPFD(100)),
            other => panic!("unknown call {other}"),
        };
        // not reached
        std::process::exit(0);
    }

    #[test]
    fn sandbox_kills_on_forbidden_fcntl() {
        for call in ["async", "dupfd"] {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "node::sandbox::tests::sandbox_fcntl_child",
                    "--nocapture",
                ])
                .env(CALL, call)
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("entered"), "{call}: {stderr}");
            assert_eq!(
                output.status.signal(),
                Some(libc::SIGSYS),
                "{call}: {stderr}"
            );
        }
    }

    /// Runs in a child process: opens the socket named by `CALL`, which
    /// must kill it. "mptcp": an MPTCP socket, which Landlock's TCP rules
    /// wouldn't cover, with a port to connect to; "accept-only": a TCP
    /// socket where the node only accepts connections.
    #[test]
    fn sandbox_socket_child() {
        use socket2::{Domain, Protocol, Socket, Type};
        let Some(call) = std::env::var_os(CALL) else {
            return;
        };
        let call = call.to_str().unwrap();
        let protocol = match call {
            "mptcp" => {
                enter(false, false, &[4242], false).unwrap();
                // a plain TCP socket is fine
                Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
                Socket::new(Domain::IPV6, Type::STREAM, None).unwrap();
                Protocol::from(libc::IPPROTO_MPTCP)
            }
            "accept-only" => {
                enter(false, false, &[], true).unwrap();
                Protocol::TCP
            }
            other => panic!("unknown call {other}"),
        };
        eprintln!("entered");
        let _ = Socket::new(Domain::IPV4, Type::STREAM, Some(protocol));
        // not reached
        std::process::exit(0);
    }

    #[test]
    fn sandbox_kills_on_forbidden_sockets() {
        for call in ["mptcp", "accept-only"] {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "node::sandbox::tests::sandbox_socket_child",
                    "--nocapture",
                ])
                .env(CALL, call)
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("entered"), "{call}: {stderr}");
            assert_eq!(
                output.status.signal(),
                Some(libc::SIGSYS),
                "{call}: {stderr}"
            );
        }
    }

    /// Runs in a child process: an enrolled node's sandbox, which allows
    /// connecting to its enrollment server's port, but no other, and no
    /// other sockets.
    #[test]
    fn sandbox_tcp_child() {
        use std::net::{TcpListener, TcpStream};
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let other = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        enter(false, false, &[port], false).unwrap();
        // what the HTTP client does
        let timeout = std::time::Duration::from_secs(5);
        let stream = TcpStream::connect_timeout(&server.local_addr().unwrap(), timeout).unwrap();
        stream.set_read_timeout(Some(timeout)).unwrap();
        stream.set_write_timeout(Some(timeout)).unwrap();
        stream.set_nodelay(true).unwrap();
        stream.peer_addr().unwrap();
        stream.local_addr().unwrap();
        // Landlock refuses other ports (from Linux 6.7)
        match TcpStream::connect_timeout(&other.local_addr().unwrap(), timeout) {
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::PermissionDenied),
            Ok(_) => eprintln!("Landlock doesn't restrict TCP on this kernel"),
        }
        eprintln!("checks passed");
        // a UDP socket is outside the allowlist: killed
        let _ = std::net::UdpSocket::bind("127.0.0.1:0");
        std::process::exit(0);
    }

    #[test]
    fn sandbox_allows_tcp_to_the_enrollment_server() {
        let (status, stderr) = run_child("sandbox_tcp_child");
        assert!(stderr.contains("checks passed"), "{stderr}");
        assert_eq!(status.signal(), Some(libc::SIGSYS), "{stderr}");
    }

    /// Runs in a child process: a lighthouse's sandbox with WebSocket
    /// connections, which opens them as the WebSocket thread does (to the
    /// allowed port) and accepts them on a listener bound before.
    #[test]
    fn sandbox_websocket_child() {
        use std::net::{TcpListener, TcpStream};

        use socket2::{Domain, Protocol, Socket, Type};

        use crate::{dataplane::stream::Doorbell, sys::stream as sys_stream};
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let doorbell = Doorbell::new().unwrap();
        // from outside: Landlock allows connecting only to `server`
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        enter(false, false, &[addr.port()], true).unwrap();
        let timeout = std::time::Duration::from_secs(5);
        // opening one
        let socket =
            Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP)).unwrap();
        socket.set_nonblocking(true).unwrap();
        socket.set_tcp_nodelay(true).unwrap();
        match socket.connect(&addr.into()) {
            Ok(()) => {}
            Err(e) => assert_eq!(e.raw_os_error(), Some(libc::EINPROGRESS), "{e}"),
        }
        let stream = TcpStream::from(socket);
        sys_stream::limit_unsent(&stream, 16 << 10).unwrap();
        let mut entries = [sys_stream::entry(&stream, false, true)];
        sys_stream::wait(&mut entries, timeout).unwrap();
        assert!(sys_stream::writable(&entries[0]));
        assert!(matches!(stream.take_error(), Ok(None)));
        stream.peer_addr().unwrap();
        // accepting one
        listener.set_nonblocking(true).unwrap();
        let mut entries = [sys_stream::entry(&listener, true, false)];
        sys_stream::wait(&mut entries, timeout).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        accepted.set_nonblocking(true).unwrap();
        accepted.set_nodelay(true).unwrap();
        sys_stream::limit_unsent(&accepted, 16 << 10).unwrap();
        // the doorbell, made before
        doorbell.sleep();
        doorbell.ring();
        let mut entries = [sys_stream::entry(doorbell.socket(), true, false)];
        sys_stream::wait(&mut entries, timeout).unwrap();
        assert!(sys_stream::readable(&entries[0]));
        doorbell.awake();
        eprintln!("checks passed");
        // a UDP socket is outside the allowlist: killed
        let _ = std::net::UdpSocket::bind("127.0.0.1:0");
        std::process::exit(0);
    }

    #[test]
    fn sandbox_allows_websocket_connections() {
        let (status, stderr) = run_child("sandbox_websocket_child");
        assert!(stderr.contains("checks passed"), "{stderr}");
        assert_eq!(status.signal(), Some(libc::SIGSYS), "{stderr}");
    }

    /// Like `sandbox_child`, in log mode: a forbidden system call is
    /// logged (once per system call) and carried out.
    #[test]
    fn sandbox_log_child() {
        let Some(dir) = std::env::var_os(CHILD) else {
            return;
        };
        let dir = PathBuf::from(dir);
        crate::node::logging::init();
        enter(false, true, &[], false).unwrap();
        assert!(fs::read_to_string(dir.join("readable")).is_err());
        // outside the allowlist, so logged and carried out, and then
        // Landlock refuses it
        for _ in 0..3 {
            let e = fs::write(dir.join("new"), "no").unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        }
        eprintln!("survived");
        std::process::exit(0);
    }

    /// Run test `name` in a child process, with a directory containing a
    /// file "readable" (until the sandbox).
    fn run_child(name: &str) -> (std::process::ExitStatus, String) {
        let dir = std::env::temp_dir().join(format!("weft-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("readable"), "yes").unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("node::sandbox::tests::{name}"),
                "--nocapture",
            ])
            .env(CHILD, dir.canonicalize().unwrap())
            .output()
            .unwrap();
        fs::remove_dir_all(&dir).unwrap();
        (
            output.status,
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }

    #[test]
    fn sandbox_forbids_files_and_kills_on_forbidden_calls() {
        let (status, stderr) = run_child("sandbox_child");
        // the checks passed, then seccomp killed it (SIGSYS) when writing
        assert!(stderr.contains("checks passed"), "{stderr}");
        assert_eq!(status.signal(), Some(libc::SIGSYS), "{stderr}");
    }

    #[test]
    fn sandbox_log_mode_logs_forbidden_calls_once() {
        let (status, stderr) = run_child("sandbox_log_child");
        assert!(status.success(), "{status:?}: {stderr}");
        assert!(stderr.contains("survived"), "{stderr}");
        let logged: Vec<&str> = stderr
            .lines()
            .filter(|l| l.contains("outside the seccomp allowlist"))
            .collect();
        assert_eq!(logged.len(), 1, "{stderr}");
        let syscall = format!("syscall={}", libc::SYS_openat);
        assert!(logged[0].contains(&syscall), "{stderr}");
    }
}
