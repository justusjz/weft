//! The sandbox Weft enters once its TUN device and sockets exist, before it
//! starts any thread (capabilities, Landlock and seccomp are per thread, and
//! only inherited by threads created afterwards).
//!
//! Weft stays root, but without capabilities, so it can't change the system
//! anymore. Root still owns many files and processes, though, which file
//! permissions and signals don't protect against root without capabilities:
//! Landlock limits file access to reading the configuration's directory,
//! and seccomp limits the system calls to those Weft makes while running,
//! killing the process on any other. With `sandbox = "log"`, seccomp logs
//! such calls and carries them out instead (see `notify`), to try the
//! allowlist in production.
//!
//! The allowlist comes from tracing all e2e scenarios with `strace -f`, for
//! glibc and musl builds (they differ, e.g. `clone` vs `clone3`, `open` vs
//! `openat`, `sendmsg` vs `sendmmsg`), plus rare but legitimate calls.

use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
};

use caps::{CapSet, Capability, CapsHashSet};
use landlock::{
    ABI, Access, AccessFs, AccessNet, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
    Scope, path_beneath_rules,
};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};

use crate::node::config::Config;

mod notify;

fn error(what: &str, e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!(
        "can't enter the sandbox ({what}: {e}). Only to debug, set sandbox = false"
    ))
}

/// The directory Landlock lets us read: the configuration file's.
pub fn config_dir(config_path: &Path) -> io::Result<PathBuf> {
    let path = config_path.canonicalize()?;
    Ok(path.parent().unwrap_or(Path::new("/")).to_path_buf())
}

/// Check that all files the configuration refers to (not inline values) lie beneath `dir`
/// (after resolving symlinks): the sandbox can't read anything else, so a
/// reload would fail later.
pub fn check_files(config: &Config, dir: &Path) -> io::Result<()> {
    for file in files(config) {
        let resolved = file
            .canonicalize()
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", file.display())))?;
        if !resolved.starts_with(dir) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{} is outside {}: with the sandbox, Weft can only read files in the \
                     configuration file's directory",
                    file.display(),
                    dir.display()
                ),
            ));
        }
    }
    Ok(())
}

/// The files the configuration refers to (not inline values).
fn files(config: &Config) -> impl Iterator<Item = &Path> {
    [&config.certificate, &config.key]
        .into_iter()
        .chain(&config.ca)
        .chain(&config.psk)
        .chain(&config.accepted_psks)
        .filter_map(|source| source.path())
}

/// Check, once in the sandbox, that the configuration file and the files it
/// refers to can still be opened, as a reload will. Without capabilities,
/// root is subject to file permissions like any user: e.g. a key with mode
/// 600 owned by another user (typical for files mounted into a container)
/// was readable at startup, but a reload would fail. Opening is enough:
/// that's where permissions and Landlock are checked.
pub fn check_readable(config_path: &Path, config: &Config) -> io::Result<()> {
    for file in std::iter::once(config_path).chain(files(config)) {
        if let Err(e) = std::fs::File::open(file) {
            let hint = if e.kind() == io::ErrorKind::PermissionDenied {
                ". In the sandbox, Weft has no capabilities, so file permissions apply to it even \
                 as root: make the user Weft runs as own the file (e.g. chown root)"
            } else {
                ""
            };
            return Err(io::Error::new(
                e.kind(),
                format!("{}: {e}{hint}", file.display()),
            ));
        }
    }
    Ok(())
}

/// Enter the sandbox. With `keep_ipc_lock`, CAP_IPC_LOCK stays: memory is
/// locked with MCL_FUTURE, so every later allocation is locked, which
/// without the capability counts against the memlock limit (seccomp
/// blocks all explicit locking, so it grants nothing else). With
/// `log_only`, seccomp logs system calls outside its allowlist instead of
/// killing the process.
pub fn enter(config_dir: &Path, keep_ipc_lock: bool, log_only: bool) -> io::Result<()> {
    landlock(config_dir)?;
    drop_capabilities(keep_ipc_lock)?;
    seccomp(log_only)
}

fn landlock(dir: &Path) -> io::Result<()> {
    // all file system rights of the newest ABI this crate knows (older
    // kernels enforce what they can): we only read in the config directory,
    // so new rights can only forbid what we don't do. Network rights and
    // scopes are listed explicitly instead: newer ABIs add some that would
    // forbid what we need (ABI 10's ConnectSendUdp covers every datagram
    // sent to an explicit address). No TCP at all, and no new UDP binds:
    // our sockets are bound already, and sending on them needs no bind.
    let abi = ABI::V10;
    let status = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .and_then(|r| {
            r.handle_access(AccessNet::BindTcp | AccessNet::ConnectTcp | AccessNet::BindUdp)
        })
        .and_then(|r| r.scope(Scope::Signal | Scope::AbstractUnixSocket))
        .and_then(|r| r.create())
        .and_then(|r| {
            r.add_rules(path_beneath_rules(
                [dir],
                AccessFs::ReadFile | AccessFs::ReadDir,
            ))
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
    drop_bounding(&keep)?;
    caps::clear(None, CapSet::Ambient).map_err(|e| error("capabilities", e))?;
    caps::clear(None, CapSet::Inheritable).map_err(|e| error("capabilities", e))?;
    caps::set(None, CapSet::Effective, &keep).map_err(|e| error("capabilities", e))?;
    caps::set(None, CapSet::Permitted, &keep).map_err(|e| error("capabilities", e))?;
    let permitted = caps::read(None, CapSet::Permitted).map_err(|e| error("capabilities", e))?;
    if !permitted.is_subset(&keep) {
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
    libc::SYS_fcntl,
    libc::SYS_recvmmsg,
    libc::SYS_sendmmsg,
    libc::SYS_sendmsg,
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

fn seccomp(log_only: bool) -> io::Result<()> {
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
    // abort() signals its own process, nothing else
    let pid = std::process::id() as u64;
    rules.insert(libc::SYS_tgkill, vec![rule(vec![masked(0, u64::MAX, pid)])]);
    // the local API's clients: who they are
    rules.insert(
        libc::SYS_getsockopt,
        vec![rule(vec![
            int_eq(1, libc::SOL_SOCKET as u64),
            int_eq(2, libc::SO_PEERCRED as u64),
        ])],
    );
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
    use std::{fs, os::unix::process::ExitStatusExt, process::Command};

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
        landlock(&dir).unwrap();
        drop_capabilities(false).unwrap();
        assert!(caps::read(None, CapSet::Effective).unwrap().is_empty());
        assert!(caps::read(None, CapSet::Permitted).unwrap().is_empty());
        seccomp(false).unwrap();
        // reading in the directory works, elsewhere it doesn't
        assert_eq!(fs::read_to_string(dir.join("allowed")).unwrap(), "yes");
        assert!(fs::read_to_string("/etc/hostname").is_err());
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

    /// Like `sandbox_child`, in log mode: a forbidden system call is
    /// logged (once per system call) and carried out.
    #[test]
    fn sandbox_log_child() {
        let Some(dir) = std::env::var_os(CHILD) else {
            return;
        };
        let dir = PathBuf::from(dir);
        crate::node::logging::init();
        enter(&dir, false, true).unwrap();
        assert_eq!(fs::read_to_string(dir.join("allowed")).unwrap(), "yes");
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
    /// file "allowed".
    fn run_child(name: &str) -> (std::process::ExitStatus, String) {
        let dir = std::env::temp_dir().join(format!("weft-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("allowed"), "yes").unwrap();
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
    fn sandbox_restricts_files_and_kills_on_forbidden_calls() {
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
