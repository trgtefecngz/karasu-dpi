//! "Start with Windows": one scheduled task that starts the app at logon with administrator
//! rights and without a prompt.
//!
//! The task never points at the exe the user downloaded. That file usually lies in a folder every
//! program of the user can write to, and whatever replaced it would get administrator rights at
//! the next logon. The task starts a copy in Program Files instead, where only administrators can
//! write. Switching it off deletes the task and the copy; nothing else is changed.
//!
//! Any user may create a task, so a task with our name is ours only when it starts our copy. A
//! new one always replaces an old one by delete and create: an update would keep the old
//! permissions, and only administrators may change a task that runs with their rights.

use super::{paths, secure};
use anyhow::{ensure, Context, Result};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

/// Name of the task, as the Task Scheduler shows it.
const TASK: &str = "Karasu DPI";
/// The argument the task passes: connect at once and stay in the tray.
pub const ARG: &str = "--autostart";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// The file this process was started from, held open so that nobody can swap it before it is
/// copied.
static SELF_EXE: Mutex<Option<File>> = Mutex::new(None);

/// Call early in `main`.
pub fn pin_exe() {
    let opened = std::env::current_exe().and_then(|p| {
        File::options()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(p)
    });
    if let Ok(f) = opened {
        *SELF_EXE.lock().unwrap_or_else(PoisonError::into_inner) = Some(f);
    }
}

fn copy_path() -> PathBuf {
    paths::program_dir().join("karasu-dpi.exe")
}

fn running_from(copy: &Path) -> bool {
    let full = |p: &Path| std::fs::canonicalize(p).ok();
    match (
        std::env::current_exe().ok().and_then(|p| full(&p)),
        full(copy),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Is there a task that starts our copy?
pub fn is_on() -> bool {
    schtasks(&["/Query", "/TN", TASK, "/XML"]).is_ok_and(|xml| xml.contains(&command(&copy_path())))
}

fn command(exe: &Path) -> String {
    format!("<Command>{}</Command>", escape(&exe.display().to_string()))
}

pub fn set(on: bool) -> Result<()> {
    if on {
        install_copy()?;
        let sid = secure::current_user_sid().context("read the user's id")?;
        let xml = task_xml(&copy_path(), &sid);
        // In the protected folder, so the text cannot change before it is read.
        let file = paths::bin_dir().join("autostart.xml");
        std::fs::write(&file, utf16_with_bom(&xml)).context("write the task file")?;
        // Whatever has the name goes first; usually there is nothing.
        let _ = schtasks(&["/Delete", "/TN", TASK, "/F"]);
        let made = schtasks(&["/Create", "/TN", TASK, "/XML", &file.display().to_string()]);
        let _ = std::fs::remove_file(&file);
        made.context("create the scheduled task")?;
        ensure!(
            is_on(),
            "the scheduled task is missing after it was created"
        );
    } else {
        if is_on() {
            schtasks(&["/Delete", "/TN", TASK, "/F"]).context("delete the scheduled task")?;
            ensure!(!is_on(), "the scheduled task is still there");
        }
        remove_copy();
    }
    tracing::info!("start with Windows: {}", if on { "on" } else { "off" });
    Ok(())
}

/// At the start of the app: returns whether it starts with Windows, and keeps the copy in step
/// with the exe the user started (an update, say), or removes one that is not needed any more.
pub fn sync() -> bool {
    let on = is_on();
    if on {
        if let Err(e) = install_copy() {
            tracing::warn!("cannot update the copy that starts with Windows: {e:#}");
        }
    } else {
        remove_copy();
    }
    on
}

/// A copy that runs right now cannot be deleted; the next start of another exe does it.
fn remove_copy() {
    let copy = copy_path();
    if copy.exists() && !running_from(&copy) {
        if let Err(e) = std::fs::remove_file(&copy) {
            tracing::warn!("cannot delete {}: {e}", copy.display());
        }
        let _ = std::fs::remove_dir(paths::program_dir()); // only when it is empty
    }
}

fn install_copy() -> Result<()> {
    let copy = copy_path();
    if running_from(&copy) {
        return Ok(());
    }
    let mut exe = Vec::new();
    {
        let mut pinned = SELF_EXE.lock().unwrap_or_else(PoisonError::into_inner);
        let f = pinned.as_mut().context("the app's own file is not open")?;
        f.seek(SeekFrom::Start(0))?;
        f.read_to_end(&mut exe).context("read the app's own file")?;
    }
    secure::secure_program_dir().context("prepare the program folder")?;
    if std::fs::read(&copy).is_ok_and(|old| old == exe) {
        return Ok(());
    }
    let new = copy.with_extension("exe.new");
    std::fs::write(&new, &exe).with_context(|| format!("write {}", new.display()))?;
    std::fs::rename(&new, &copy).with_context(|| format!("replace {}", copy.display()))
}

/// Run `schtasks.exe` from the system folder and return its output; an error carries its exit
/// code and message.
fn schtasks(args: &[&str]) -> Result<String> {
    let out = std::process::Command::new(paths::system_dir().join("schtasks.exe"))
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .context("run schtasks")?;
    ensure!(
        out.status.success(),
        "schtasks exit code {}: {}",
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).trim()
    );
    // The XML is UTF-16 on some systems; the parts we look for are plain ASCII.
    Ok(String::from_utf8_lossy(&out.stdout).replace('\0', ""))
}

/// `schtasks /Create` without XML would stop the app on battery power and after three days.
fn task_xml(exe: &Path, sid: &str) -> String {
    let command = command(exe);
    let sid = escape(sid);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <SecurityDescriptor>O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)</SecurityDescriptor>
    <Description>Starts Karasu DPI in the tray. Made by the app's "Start with Windows" switch.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{sid}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{sid}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      {command}
      <Arguments>{ARG}</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn utf16_with_bom(s: &str) -> Vec<u8> {
    std::iter::once(0xFEFF)
        .chain(s.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_task_runs_the_protected_copy_elevated_for_this_user() {
        let xml = task_xml(Path::new(r"C:\Data & Co\bin\karasu-dpi.exe"), "S-1-5-21-1");
        assert!(xml.contains(r"<Command>C:\Data &amp; Co\bin\karasu-dpi.exe</Command>"));
        assert!(xml.contains("<Arguments>--autostart</Arguments>"));
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert_eq!(xml.matches("<UserId>S-1-5-21-1</UserId>").count(), 2);
        assert!(copy_path().starts_with(paths::program_dir()));
        assert!(xml.contains("O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)"));
        assert!(xml.contains(&command(Path::new(r"C:\Data & Co\bin\karasu-dpi.exe"))));
        if let Ok(p) = std::env::var("KARASU_TASK_XML_OUT") {
            // For checking against the real Task Scheduler (validate only), see the README.
            let sid = secure::current_user_sid().unwrap();
            std::fs::write(p, utf16_with_bom(&task_xml(&copy_path(), &sid))).unwrap();
        }
    }

    #[test]
    fn schtasks_reports_a_missing_task() {
        let e = schtasks(&["/Query", "/TN", "Karasu DPI no such task"]).unwrap_err();
        assert!(e.to_string().contains("exit code 1"), "{e}");
    }
}
