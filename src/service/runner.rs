//! How networks run: as `weft@<name>` with systemd, so that they're the
//! same ones as on the command line, survive the service, and keep their
//! own sandboxing; elsewhere as processes of the service's (`weft run`),
//! started again when they fail, and stopped with it.

use std::{collections::HashMap, io};

use super::api::State;

/// A network's node, as far as whoever runs it knows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Run {
    /// `Connected`: the node runs. Whether it's ready, its local API says.
    pub state: State,
    pub autostart: bool,
    pub error: Option<String>,
}

pub enum Runner {
    #[cfg(target_os = "linux")]
    Systemd,
    Processes(processes::Processes),
}

impl Runner {
    pub fn new() -> io::Result<Runner> {
        // as sd_booted(3)
        #[cfg(target_os = "linux")]
        if std::path::Path::new("/run/systemd/system").is_dir() {
            return Ok(Runner::Systemd);
        }
        Ok(Runner::Processes(processes::Processes::new()?))
    }

    pub fn states(&self, networks: &[String]) -> io::Result<HashMap<String, Run>> {
        match self {
            #[cfg(target_os = "linux")]
            Runner::Systemd => systemd::states(networks),
            Runner::Processes(processes) => {
                let _ = networks;
                Ok(processes.states())
            }
        }
    }

    /// Now, and when the computer starts.
    pub fn connect(&self, network: &str) -> io::Result<()> {
        match self {
            #[cfg(target_os = "linux")]
            Runner::Systemd => systemd::connect(network),
            Runner::Processes(processes) => processes.connect(network),
        }
    }

    /// Returns when the node has stopped.
    pub fn disconnect(&self, network: &str) -> io::Result<()> {
        match self {
            #[cfg(target_os = "linux")]
            Runner::Systemd => systemd::disconnect(network),
            Runner::Processes(processes) => processes.disconnect(network),
        }
    }

    /// The end of the network's log.
    pub fn log(&self, network: &str) -> io::Result<String> {
        match self {
            #[cfg(target_os = "linux")]
            Runner::Systemd => systemd::log(network, 300),
            Runner::Processes(processes) => Ok(processes.log(network)),
        }
    }

    /// The service ends: processes of its own stop, too.
    pub fn stop(&self) {
        match self {
            #[cfg(target_os = "linux")]
            Runner::Systemd => {}
            Runner::Processes(processes) => processes.stop(),
        }
    }
}

/// Why a node ended, from the last lines of its log: what `weft` printed
/// (`error: ...`), else the last error it logged.
fn last_error<'a>(lines: impl DoubleEndedIterator<Item = &'a str>) -> Option<String> {
    let mut logged = None;
    for line in lines.rev() {
        // from the journal, with a time and a level
        let text = line.split_once(" INFO ").map_or(line, |(_, text)| text);
        if let Some(error) = text.strip_prefix("error: ") {
            return Some(error.to_owned());
        }
        if logged.is_none()
            && let Some((_, error)) = line.split_once(" ERROR ")
        {
            logged = Some(error.to_owned());
        }
        // an earlier run's
        if line.contains(" INFO started ") {
            break;
        }
    }
    logged
}

#[cfg(target_os = "linux")]
mod systemd {
    use std::{
        collections::HashMap,
        io,
        process::{Command, Stdio},
        time::{Duration, UNIX_EPOCH},
    };

    use super::{Run, State, last_error};
    use crate::node::logging::timestamp;

    fn unit(network: &str) -> String {
        // a valid name (see `networks::valid_name`) needs no escaping
        format!("weft@{network}.service")
    }

    fn run(program: &str, args: &[&str]) -> io::Result<String> {
        let output = Command::new(program)
            .args(args)
            .env("LC_ALL", "C")
            .env("SYSTEMD_COLORS", "0")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| io::Error::new(e.kind(), format!("{program}: {e}")))?;
        if output.status.success() {
            return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
        }
        let error = String::from_utf8_lossy(&output.stderr);
        Err(io::Error::other(format!("{program}: {}", error.trim())))
    }

    pub fn states(networks: &[String]) -> io::Result<HashMap<String, Run>> {
        if networks.is_empty() {
            return Ok(HashMap::new());
        }
        let units: Vec<String> = networks.iter().map(|n| unit(n)).collect();
        let mut args = vec![
            "show",
            "--property=Id,ActiveState,SubState,UnitFileState",
            "--",
        ];
        args.extend(units.iter().map(String::as_str));
        let mut states = parse(&run("systemctl", &args)?);
        for (network, run) in &mut states {
            if run.state == State::Failed {
                run.error = log(network, 20).ok().and_then(|l| last_error(l.lines()));
            }
        }
        Ok(states)
    }

    /// What `systemctl show` says: a paragraph per unit.
    pub(super) fn parse(output: &str) -> HashMap<String, Run> {
        let unit = |paragraph: &str| {
            let get = |name: &str| {
                paragraph
                    .lines()
                    .find_map(|l| l.strip_prefix(name)?.strip_prefix('='))
                    .unwrap_or_default()
            };
            let name = get("Id").strip_prefix("weft@")?.strip_suffix(".service")?;
            let state = match (get("ActiveState"), get("SubState")) {
                ("active" | "reloading", _) => State::Connected,
                // it ended with an error, and starts again soon
                ("activating", "auto-restart" | "auto-restart-queued") => State::Failed,
                ("activating", _) => State::Connecting,
                ("failed", _) => State::Failed,
                _ => State::Stopped,
            };
            let run = Run {
                state,
                autostart: get("UnitFileState").starts_with("enabled"),
                error: None,
            };
            Some((name.to_owned(), run))
        };
        output.split("\n\n").filter_map(unit).collect()
    }

    pub fn connect(network: &str) -> io::Result<()> {
        let unit = unit(network);
        // may fail where /etc can't be written: connected until the
        // computer restarts then
        if let Err(e) = run("systemctl", &["enable", "--quiet", "--", &unit]) {
            log::warn!(network = network, error:% = e; "it won't connect when the computer starts");
        }
        // too many failures before don't count
        let _ = run("systemctl", &["reset-failed", "--", &unit]);
        run("systemctl", &["start", "--", &unit]).map(|_| ())
    }

    pub fn disconnect(network: &str) -> io::Result<()> {
        let unit = unit(network);
        let stopped = run("systemctl", &["stop", "--", &unit]);
        run("systemctl", &["disable", "--quiet", "--", &unit])?;
        let _ = run("systemctl", &["reset-failed", "--", &unit]);
        stopped.map(|_| ())
    }

    /// The unit's last messages in the journal, as a node outside of systemd
    /// writes them (see `node::logging`).
    pub fn log(network: &str, lines: u32) -> io::Result<String> {
        let output = run(
            "journalctl",
            &[
                "--no-pager",
                "--output=json",
                "--output-fields=PRIORITY,MESSAGE",
                "--unit",
                &unit(network),
                "--lines",
                &lines.to_string(),
            ],
        )?;
        let lines: Vec<String> = output.lines().filter_map(message).collect();
        Ok(lines.join("\n"))
    }

    #[derive(serde::Deserialize)]
    struct Entry {
        #[serde(rename = "__REALTIME_TIMESTAMP")]
        microseconds: String,
        #[serde(rename = "PRIORITY")]
        priority: Option<String>,
        #[serde(rename = "MESSAGE")]
        message: Option<String>,
    }

    /// One entry; `None` without a text (or one that isn't UTF-8).
    pub(super) fn message(entry: &str) -> Option<String> {
        let entry: Entry = serde_json::from_str(entry).ok()?;
        let since = Duration::from_micros(entry.microseconds.parse().ok()?);
        let level = match entry.priority.as_deref() {
            Some("0" | "1" | "2" | "3") => "ERROR",
            Some("4") => "WARN",
            Some("7") => "DEBUG",
            _ => "INFO",
        };
        Some(format!(
            "{} {level} {}",
            timestamp(UNIX_EPOCH.checked_add(since)?),
            entry.message?
        ))
    }
}

pub mod processes {
    use std::{
        collections::{HashMap, VecDeque},
        io::{self, BufRead, BufReader},
        process::{Command, Stdio},
        sync::{Arc, Mutex, MutexGuard},
        thread::{self, JoinHandle},
        time::Duration,
    };

    use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, bounded};

    use super::{super::store, Run, State, last_error};

    /// Before starting a node that failed again, as the systemd unit.
    const RESTART: Duration = Duration::from_secs(5);
    /// How long a node gets to stop, telling its peers.
    const STOP: Duration = Duration::from_secs(10);
    /// Lines of a node's log that are kept.
    const LINES: usize = 500;

    pub struct Processes {
        running: Mutex<HashMap<String, Process>>,
    }

    struct Process {
        /// Dropped to stop it.
        stop: Sender<()>,
        thread: JoinHandle<()>,
        shared: Arc<Mutex<Shared>>,
    }

    #[derive(Default)]
    struct Shared {
        state: State,
        error: Option<String>,
        log: VecDeque<String>,
    }

    fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex.lock().unwrap_or_else(|e| e.into_inner())
    }

    impl Processes {
        /// Starts the networks that were connected before.
        pub fn new() -> io::Result<Processes> {
            let processes = Processes {
                running: Mutex::default(),
            };
            // a list we can't trust (e.g. not ours, see `store`) connects
            // nothing; the service still starts, so that it can be put right
            let connected = store::connected().unwrap_or_else(|e| {
                log::error!(error:% = e; "can't tell which networks were connected");
                Vec::new()
            });
            for network in connected {
                if crate::node::networks::exists(&network)
                    && let Err(e) = processes.start(&network)
                {
                    log::error!(network = network.as_str(), error:% = e; "can't start");
                }
            }
            Ok(processes)
        }

        fn start(&self, network: &str) -> io::Result<()> {
            let mut running = lock(&self.running);
            if let Some(process) = running.get(network) {
                if !process.thread.is_finished() {
                    return Ok(());
                }
                running.remove(network);
            }
            let (stop, stopped) = bounded(0);
            let shared = Arc::new(Mutex::new(Shared::default()));
            let thread = thread::Builder::new().name("network".into()).spawn({
                let (network, shared) = (network.to_owned(), shared.clone());
                move || run(&network, &shared, &stopped)
            })?;
            let process = Process {
                stop,
                thread,
                shared,
            };
            running.insert(network.to_owned(), process);
            Ok(())
        }

        pub fn connect(&self, network: &str) -> io::Result<()> {
            self.start(network)?;
            self.remember()
        }

        pub fn disconnect(&self, network: &str) -> io::Result<()> {
            let process = lock(&self.running).remove(network);
            if let Some(process) = process {
                drop(process.stop);
                let _ = process.thread.join();
            }
            self.remember()
        }

        fn remember(&self) -> io::Result<()> {
            let mut connected: Vec<String> = lock(&self.running).keys().cloned().collect();
            connected.sort();
            store::set_connected(&connected)
        }

        pub fn states(&self) -> HashMap<String, Run> {
            let state = |(network, process): (&String, &Process)| {
                let shared = lock(&process.shared);
                let run = Run {
                    state: shared.state,
                    autostart: true,
                    error: shared.error.clone(),
                };
                (network.clone(), run)
            };
            lock(&self.running).iter().map(state).collect()
        }

        pub fn log(&self, network: &str) -> String {
            let running = lock(&self.running);
            let Some(process) = running.get(network) else {
                return String::new();
            };
            let shared = lock(&process.shared);
            let lines: Vec<&str> = shared.log.iter().map(String::as_str).collect();
            lines.join("\n")
        }

        /// All of them, at the same time.
        pub fn stop(&self) {
            let processes: Vec<Process> = lock(&self.running).drain().map(|(_, p)| p).collect();
            let threads: Vec<_> = processes.into_iter().map(|p| p.thread).collect();
            for thread in threads {
                let _ = thread.join();
            }
        }
    }

    /// Runs the network's node until `stopped` is closed.
    fn run(network: &str, shared: &Arc<Mutex<Shared>>, stopped: &Receiver<()>) {
        loop {
            let end = run_once(network, shared, stopped);
            let mut shared = lock(shared);
            match end {
                Ok(true) => {
                    shared.state = State::Stopped;
                    return;
                }
                Ok(false) => {
                    shared.error = last_error(shared.log.iter().map(String::as_str))
                        .or_else(|| Some("Weft stopped unexpectedly".into()));
                }
                Err(e) => shared.error = Some(e.to_string()),
            }
            shared.state = State::Failed;
            drop(shared);
            if stopped.recv_timeout(RESTART) != Err(RecvTimeoutError::Timeout) {
                return;
            }
        }
    }

    /// One process; whether it ended as we wanted.
    fn run_once(
        network: &str,
        shared: &Arc<Mutex<Shared>>,
        stopped: &Receiver<()>,
    ) -> io::Result<bool> {
        let mut command = Command::new(std::env::current_exe()?);
        command
            .args(["run", "--stop-with-stdin", "--network", network])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = command.spawn()?;
        {
            let mut shared = lock(shared);
            shared.state = State::Connected;
            shared.error = None;
        }
        let stdin = child.stdin.take();
        let stderr = child.stderr.take().expect("piped");
        let (ended, end) = bounded::<()>(0);
        let reader = thread::Builder::new().name("log".into()).spawn({
            let shared = shared.clone();
            move || {
                // held until the process (and its node) closed its end
                let _ended = ended;
                for line in BufReader::new(stderr).split(b'\n').map_while(Result::ok) {
                    let mut shared = lock(&shared);
                    if shared.log.len() == LINES {
                        shared.log.pop_front();
                    }
                    let line = String::from_utf8_lossy(&line).trim_end().to_owned();
                    shared.log.push_back(line);
                }
            }
        });
        let reader = match reader {
            Ok(reader) => reader,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        };
        let asked = crossbeam_channel::select! {
            recv(stopped) -> _ => true,
            recv(end) -> _ => false,
        };
        if asked {
            // the end of its input tells it to stop
            drop(stdin);
            if end.recv_timeout(STOP) == Err(RecvTimeoutError::Timeout) {
                log::warn!(network = network; "it didn't stop in time");
                let _ = child.kill();
            }
        }
        let status = child.wait()?;
        if !asked && !status.success() {
            log::error!(network = network, status:% = status; "ended with an error");
        }
        let _ = reader.join();
        Ok(asked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn systemd_states() {
        let output = "\
Id=weft@home.service
ActiveState=active
SubState=running
UnitFileState=enabled

Id=weft@my-net_2.service
ActiveState=activating
SubState=auto-restart
UnitFileState=disabled

Id=weft@gone.service
ActiveState=inactive
SubState=dead
UnitFileState=
";
        let states = systemd::parse(output);
        let run = |state, autostart| Run {
            state,
            autostart,
            error: None,
        };
        assert_eq!(states["home"], run(State::Connected, true));
        assert_eq!(states["my-net_2"], run(State::Failed, false));
        assert_eq!(states["gone"], run(State::Stopped, false));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn journal_entries() {
        let entry = r#"{"__REALTIME_TIMESTAMP":"1798078533328000","PRIORITY":"3","MESSAGE":"it broke","_BOOT_ID":"x"}"#;
        assert_eq!(
            systemd::message(entry).unwrap(),
            "2026-12-24T02:15:33.328Z ERROR it broke"
        );
        // not UTF-8
        let entry = r#"{"__REALTIME_TIMESTAMP":"1","MESSAGE":[104,255]}"#;
        assert_eq!(systemd::message(entry), None);
    }

    #[test]
    fn errors_from_the_log() {
        let error = |log: &str| last_error(log.lines());
        assert_eq!(
            error("T ERROR a=1 first\nT INFO started name=x\nT WARN x\nerror: no key"),
            Some("no key".into())
        );
        assert_eq!(
            error("T INFO started name=x\nT ERROR it broke\nT INFO stopping"),
            Some("it broke".into())
        );
        assert_eq!(
            error("T INFO error: no key\nT INFO nothing to restore"),
            Some("no key".into())
        );
        assert_eq!(error("T ERROR before\nT INFO started name=x"), None);
    }
}
