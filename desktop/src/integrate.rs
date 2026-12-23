//! Windows: what other systems' packages do with files, for the user who
//! starts the app: links with invites open it, the icon starts with the
//! session, and notifications come from "Weft".

use std::io;

use windows_registry::CURRENT_USER;

pub const APP_ID: &str = "dev.nefario.weft";
const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

pub fn set_up() -> io::Result<()> {
    let program = std::env::current_exe()?;
    // from the build directory, or a download: not to stay
    let installed = ["ProgramFiles", "ProgramW6432"]
        .iter()
        .filter_map(std::env::var_os)
        .any(|dir| program.starts_with(dir));
    if !installed {
        return Ok(());
    }
    let program = program.display();
    let class = CURRENT_USER.create(r"Software\Classes\weft")?;
    class.set_string("", "URL:Weft invite")?;
    class.set_string("URL Protocol", "")?;
    let open = class.create(r"shell\open\command")?;
    open.set_string("", format!("\"{program}\" \"%1\""))?;
    let id = CURRENT_USER.create(format!(r"Software\Classes\AppUserModelId\{APP_ID}"))?;
    id.set_string("DisplayName", "Weft")?;
    let run = CURRENT_USER.create(RUN)?;
    run.set_string("Weft", format!("\"{program}\" --tray"))?;
    Ok(())
}
