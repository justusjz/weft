//! The service with launchd: a LaunchDaemon for `weft service run`.

use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    path::Path,
    process::{Command, Stdio},
};

const LABEL: &str = "dev.nefario.weft.service";
const PLIST: &str = "/Library/LaunchDaemons/dev.nefario.weft.service.plist";
const LOG: &str = "/var/log/weft-service.log";

fn launchctl(args: &[&str]) -> io::Result<()> {
    let output = Command::new("/bin/launchctl")
        .args(args)
        .stdin(Stdio::null())
        .output()?;
    if output.status.success() {
        return Ok(());
    }
    let error = String::from_utf8_lossy(&output.stderr);
    Err(io::Error::other(format!(
        "launchctl {}: {}",
        args.join(" "),
        error.trim()
    )))
}

/// Root runs `program` from now on: nobody else may be able to replace it.
/// Not in /Applications either: the group admin may write there, so every
/// program an administrator runs could, without their password.
fn check_program(program: &Path) -> io::Result<()> {
    for path in program.ancestors() {
        let meta = fs::metadata(path)?;
        // others may only add to a directory with the sticky bit
        let others = meta.mode() & 0o002 != 0 && meta.mode() & 0o1000 == 0;
        let group = meta.mode() & 0o020 != 0 && meta.gid() != 0;
        if meta.uid() != 0 || others || group {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} can be changed by users other than root, who would then control the \
                     service: put weft where only root can write, e.g. /Library/Application \
                     Support/Weft",
                    path.display()
                ),
            ));
        }
    }
    Ok(())
}

pub fn install() -> io::Result<()> {
    let program = std::env::current_exe()?.canonicalize()?;
    check_program(&program)?;
    let program = program
        .to_str()
        .filter(|p| !p.contains(['<', '>', '&']))
        .ok_or_else(|| io::Error::other("the path of weft has special characters"))?;
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array><string>{program}</string><string>service</string><string>run</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardErrorPath</key><string>{LOG}</string>
</dict>
</plist>
"#
    );
    // an earlier version's
    let _ = launchctl(&["bootout", &format!("system/{LABEL}")]);
    fs::write(PLIST, plist).map_err(|e| io::Error::new(e.kind(), format!("{PLIST}: {e}")))?;
    launchctl(&["enable", &format!("system/{LABEL}")])?;
    // it takes a moment until the old one is gone
    let mut result = Ok(());
    for _ in 0..20 {
        result = launchctl(&["bootstrap", "system", PLIST]);
        if result.is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    result
}

pub fn uninstall() -> io::Result<()> {
    let _ = launchctl(&["bootout", &format!("system/{LABEL}")]);
    match fs::remove_file(PLIST) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(io::Error::new(e.kind(), format!("{PLIST}: {e}")))
        }
        _ => Ok(()),
    }
}
