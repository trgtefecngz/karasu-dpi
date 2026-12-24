//! "Start with Windows": one scheduled task that starts the installed app at logon with
//! administrator rights and without a prompt.
//!
//! The task only ever points at the exe the installer put into Program Files, where only
//! administrators can write. Elsewhere, say in the Downloads folder, any program of the user
//! could replace the exe and get administrator rights at the next logon. So switching on is
//! refused unless the running exe is the installed one. Switching off works from any copy, and
//! nothing else changes a task.
//!
//! Any user may create a task, so a task with our name is ours only when it starts the installed
//! app, or the copy in Program Files that earlier versions made (the installer turns such a task
//! into a new one). A new one always replaces an old one by delete and create: an update would
//! keep the old permissions, and only administrators may change a task that runs with their
//! rights.

use super::{paths, secure};
use anyhow::{ensure, Context, Result};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};

/// Name of the task, as the Task Scheduler shows it.
pub(crate) const TASK: &str = "Karasu DPI";
/// The argument the task passes: connect at once and stay in the tray.
pub const ARG: &str = "--autostart";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Switching on was refused: the app that runs is not the installed one.
#[derive(Debug)]
pub struct NotInstalled;

impl std::fmt::Display for NotInstalled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("this is not the installed app in a folder only administrators can write")
    }
}

impl std::error::Error for NotInstalled {}

/// What the switch works with. Only the tests use others than those of [`with_pc`].
struct Pc<'a> {
    schtasks: &'a dyn Fn(&[&str]) -> Result<String>,
    /// Is there a task with our name? Asked when schtasks does not show it.
    stored: &'a dyn Fn() -> Result<bool>,
    /// The exe of this process.
    running: Option<PathBuf>,
    installed: PathBuf,
    old_copy: PathBuf,
    /// May only administrators write this file or folder?
    protected: &'a dyn Fn(&Path) -> bool,
    task_file: PathBuf,
    user_sid: &'a dyn Fn() -> Result<String>,
}

impl Pc<'_> {
    /// The exe our task starts; `None` when there is no such task. Fails when that cannot be told.
    fn ours(&self) -> Result<Option<&Path>> {
        Ok(self.task()?.map(|(exe, _)| exe))
    }

    /// The same, and whether the task is switched on: the Task Scheduler has a switch of its own.
    fn task(&self) -> Result<Option<(&Path, bool)>> {
        let xml = match (self.schtasks)(&["/Query", "/TN", TASK, "/XML"]) {
            Ok(xml) => xml,
            // schtasks ends the same way for "no such task" and for "I could not look", and says
            // which in the language of Windows. So the task's file is looked for.
            Err(why) => {
                if (self.stored)().context("look for the scheduled task")? {
                    return Err(why.context("read the scheduled task"));
                }
                return Ok(None);
            }
        };
        Ok([&self.installed, &self.old_copy]
            .into_iter()
            .find(|exe| xml.contains(&command(exe)))
            .map(|exe| (exe.as_path(), !xml.contains("<Enabled>false</Enabled>"))))
    }

    /// Does Windows start the app at logon? Not when the exe of our task is gone, or the task is
    /// switched off.
    fn is_on(&self) -> Result<bool> {
        Ok(self.task()?.is_some_and(|(exe, enabled)| enabled && exe.is_file()))
    }

    fn is_installed_app(&self) -> bool {
        let full = |p: &Path| std::fs::canonicalize(p).ok();
        let same = self
            .running
            .as_deref()
            .and_then(full)
            .is_some_and(|running| full(&self.installed) == Some(running));
        // The exe and the two folders of the installer, `Karasu\Karasu DPI`.
        same && self.installed.ancestors().take(3).all(self.protected)
    }

    fn set(&self, on: bool) -> Result<()> {
        if !on {
            if self.ours()?.is_some() {
                (self.schtasks)(&["/Delete", "/TN", TASK, "/F"])
                    .context("delete the scheduled task")?;
                // Only seeing it counts: a task that is gone makes the question fail.
                ensure!(!matches!(self.ours(), Ok(Some(_))), "the scheduled task is still there");
            }
            return Ok(());
        }
        // Before anything is touched.
        if !self.is_installed_app() {
            return Err(NotInstalled.into());
        }
        let sid = (self.user_sid)().context("read the user's id")?;
        let xml = task_xml(&self.installed, &sid);
        // In the protected folder, so the text cannot change before it is read.
        std::fs::write(&self.task_file, utf16_with_bom(&xml)).context("write the task file")?;
        // Whatever has the name goes first; usually there is nothing.
        let _ = (self.schtasks)(&["/Delete", "/TN", TASK, "/F"]);
        let file = self.task_file.display().to_string();
        let made = (self.schtasks)(&["/Create", "/TN", TASK, "/XML", &file]);
        let _ = std::fs::remove_file(&self.task_file);
        made.context("create the scheduled task")?;
        ensure!(
            self.ours()? == Some(&self.installed),
            "the scheduled task is missing after it was created"
        );
        Ok(())
    }
}

fn with_pc<T>(f: impl FnOnce(&Pc) -> T) -> T {
    f(&Pc {
        schtasks: &schtasks,
        stored: &task_file_exists,
        running: std::env::current_exe().ok(),
        installed: paths::installed_exe(),
        old_copy: paths::old_copy_exe(),
        protected: &secure::only_admins_write,
        task_file: paths::autostart_xml_path(),
        user_sid: &secure::current_user_sid,
    })
}

/// Does the app start with Windows? Only asks; fails when Windows does not tell.
pub fn is_on() -> Result<bool> {
    with_pc(|pc| pc.is_on()).inspect_err(|e| tracing::warn!("cannot look for the start with Windows: {e:#}"))
}

/// Fails with [`NotInstalled`] when a copy that is not installed is asked to switch it on.
pub fn set(on: bool) -> Result<()> {
    with_pc(|pc| pc.set(on))?;
    tracing::info!("start with Windows: {}", if on { "on" } else { "off" });
    Ok(())
}

fn command(exe: &Path) -> String {
    format!("<Command>{}</Command>", escape(&exe.display().to_string()))
}

/// The Task Scheduler keeps a file under the task's name for every task.
fn task_file_exists() -> Result<bool> {
    Ok(paths::system_dir().join("Tasks").join(TASK).try_exists()?)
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
    use std::cell::RefCell;

    #[test]
    fn the_task_runs_the_given_exe_elevated_for_this_user() {
        let xml = task_xml(Path::new(r"C:\Data & Co\bin\karasu-dpi.exe"), "S-1-5-21-1");
        assert!(xml.contains(r"<Command>C:\Data &amp; Co\bin\karasu-dpi.exe</Command>"));
        assert!(xml.contains("<Arguments>--autostart</Arguments>"));
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert_eq!(xml.matches("<UserId>S-1-5-21-1</UserId>").count(), 2);
        assert!(xml.contains("O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)"));
        assert!(xml.contains(&command(Path::new(r"C:\Data & Co\bin\karasu-dpi.exe"))));
        if let Ok(p) = std::env::var("KARASU_TASK_XML_OUT") {
            // For checking against the real Task Scheduler (validate only), see the README.
            let sid = secure::current_user_sid().unwrap();
            let xml = task_xml(&paths::installed_exe(), &sid);
            std::fs::write(p, utf16_with_bom(&xml)).unwrap();
        }
    }

    #[test]
    fn a_task_switched_off_in_the_task_scheduler_is_off_until_it_is_switched_on_here() {
        let pc = Fake::new();
        pc.has_task_for(&pc.installed());
        assert!(pc.run(pc.installed(), true, |p| p.is_on()).unwrap());
        let on = pc.task.take().unwrap();
        *pc.task.borrow_mut() = Some(on.replace("<Settings>", "<Settings>\n    <Enabled>false</Enabled>"));
        assert!(!pc.run(pc.installed(), true, |p| p.is_on()).unwrap());
        pc.run(pc.installed(), true, |p| p.set(true)).unwrap();
        assert!(pc.run(pc.installed(), true, |p| p.is_on()).unwrap());
    }

    #[test]
    fn schtasks_reports_a_missing_task() {
        let e = schtasks(&["/Query", "/TN", "Karasu DPI no such task"]).unwrap_err();
        assert!(e.to_string().contains("exit code 1"), "{e}");
    }

    /// Stands for the Task Scheduler and the PC: the one task, and what was asked of it.
    struct Fake {
        dir: tempfile::TempDir,
        task: RefCell<Option<String>>,
        calls: RefCell<Vec<String>>,
        checked: RefCell<Vec<PathBuf>>,
        /// Asking schtasks for the task fails; so does looking for its file.
        query_fails: std::cell::Cell<bool>,
        look_fails: std::cell::Cell<bool>,
    }

    impl Fake {
        fn new() -> Fake {
            let fake = Fake {
                dir: tempfile::tempdir().unwrap(),
                task: RefCell::default(),
                calls: RefCell::default(),
                checked: RefCell::default(),
                query_fails: Default::default(),
                look_fails: Default::default(),
            };
            for exe in [fake.installed(), fake.old_copy(), fake.download()] {
                std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
                std::fs::write(exe, "x").unwrap();
            }
            fake
        }

        fn installed(&self) -> PathBuf {
            self.dir.path().join(r"Program Files\Karasu\Karasu DPI\karasu-dpi.exe")
        }

        fn old_copy(&self) -> PathBuf {
            self.dir.path().join(r"Program Files\KarasuDPI\karasu-dpi.exe")
        }

        fn download(&self) -> PathBuf {
            self.dir.path().join(r"Downloads\karasu-dpi.exe")
        }

        fn has_task_for(&self, exe: &Path) {
            *self.task.borrow_mut() = Some(task_xml(exe, "S-1-5-21-1"));
        }

        fn schtasks(&self, args: &[&str]) -> Result<String> {
            self.calls.borrow_mut().push(args[0].to_owned());
            let mut task = self.task.borrow_mut();
            match args[0] {
                "/Query" => {
                    ensure!(!self.query_fails.get(), "no answer");
                    task.clone().context("no task")
                }
                "/Delete" => task.take().map(|_| String::new()).context("no task"),
                "/Create" => {
                    ensure!(task.is_none(), "the task is there");
                    let bytes = std::fs::read(args[4])?;
                    let pairs = bytes.as_chunks::<2>().0.iter();
                    let units: Vec<u16> = pairs.map(|c| u16::from_le_bytes(*c)).collect();
                    *task = Some(String::from_utf16(&units[1..])?);
                    Ok(String::new())
                }
                other => panic!("{other}"),
            }
        }

        /// The switch as seen by the exe `running`, on a PC whose folders are protected or not.
        fn run<T>(&self, running: PathBuf, protected: bool, f: impl FnOnce(&Pc) -> T) -> T {
            f(&Pc {
                schtasks: &|args| self.schtasks(args),
                stored: &|| {
                    ensure!(!self.look_fails.get(), "no answer");
                    Ok(self.task.borrow().is_some())
                },
                running: Some(running),
                installed: self.installed(),
                old_copy: self.old_copy(),
                protected: &|p| {
                    self.checked.borrow_mut().push(p.to_owned());
                    protected
                },
                task_file: self.dir.path().join("autostart.xml"),
                user_sid: &|| Ok("S-1-5-21-1".to_owned()),
            })
        }

        /// Everything but questions.
        fn changes(&self) -> usize {
            self.calls.borrow().iter().filter(|c| *c != "/Query").count()
        }
    }

    #[test]
    fn the_installed_app_switches_on_and_replaces_what_was_there() {
        let fake = Fake::new();
        for before in [None, Some(fake.old_copy()), Some(fake.download())] {
            *fake.task.borrow_mut() = None;
            if let Some(exe) = &before {
                fake.has_task_for(exe);
            }
            fake.run(fake.installed(), true, |pc| pc.set(true)).unwrap();
            let task = fake.task.borrow().clone().unwrap();
            assert!(task.contains(&command(&fake.installed())), "{task}");
            assert!(task.contains("<Arguments>--autostart</Arguments>"));
            assert!(fake.run(fake.download(), true, |pc| pc.is_on().unwrap()));
            assert!(!fake.dir.path().join("autostart.xml").exists());
        }
        // The exe and both folders of the installer were looked at, and nothing above them.
        let exe = fake.installed();
        let want: Vec<PathBuf> = exe.ancestors().take(3).map(Path::to_owned).collect();
        assert_eq!(fake.checked.borrow()[..3], want);
        assert!(want[2].ends_with("Karasu"));
    }

    #[test]
    fn a_copy_that_is_not_installed_changes_nothing() {
        let fake = Fake::new();
        fake.has_task_for(&fake.old_copy());
        let before = fake.task.borrow().clone();
        // Another exe, the old copy, and the installed one in a folder others can write.
        for (running, protected) in [
            (fake.download(), true),
            (fake.old_copy(), true),
            (fake.installed(), false),
        ] {
            let e = fake.run(running, protected, |pc| pc.set(true)).unwrap_err();
            assert!(e.is::<NotInstalled>(), "{e:#}");
        }
        // Nor when there is no installed app at all.
        std::fs::remove_file(fake.installed()).unwrap();
        let e = fake.run(fake.installed(), true, |pc| pc.set(true)).unwrap_err();
        assert!(e.is::<NotInstalled>(), "{e:#}");
        assert!(fake.calls.borrow().is_empty(), "{:?}", fake.calls);
        assert!(!fake.dir.path().join("autostart.xml").exists());
        assert_eq!(*fake.task.borrow(), before);
    }

    #[test]
    fn what_is_shown_is_what_windows_does_and_asking_changes_nothing() {
        let fake = Fake::new();
        let on = || fake.run(fake.download(), false, |pc| pc.is_on().unwrap());
        assert!(!on());
        for exe in [fake.installed(), fake.old_copy()] {
            fake.has_task_for(&exe);
            assert!(on(), "{exe:?}");
            std::fs::remove_file(&exe).unwrap();
            assert!(!on(), "a task for a missing exe starts nothing: {exe:?}");
        }
        fake.has_task_for(&fake.download());
        assert!(!on(), "not our task");
        assert_eq!(fake.changes(), 0);
    }

    #[test]
    fn a_question_that_fails_is_not_taken_for_no_task() {
        let fake = Fake::new();
        let off = || fake.run(fake.installed(), true, |pc| pc.set(false));
        let on = || fake.run(fake.installed(), true, |pc| pc.is_on());
        // The task is there and only reading it fails.
        fake.has_task_for(&fake.installed());
        fake.query_fails.set(true);
        assert!(off().is_err() && on().is_err());
        // Neither can its file be looked for: nothing is known, with a task or without.
        fake.look_fails.set(true);
        assert!(off().is_err() && on().is_err());
        assert!(fake.task.borrow().is_some());
        *fake.task.borrow_mut() = None;
        assert!(off().is_err() && on().is_err());
        // The delete worked and nothing can say so: that is not a failure.
        fake.has_task_for(&fake.installed());
        fake.query_fails.set(false);
        off().unwrap();
        assert!(fake.task.borrow().is_none());
        fake.query_fails.set(true);
        // There is no file of it: there is no task.
        fake.look_fails.set(false);
        off().unwrap();
        assert!(!on().unwrap());
        assert_eq!(fake.changes(), 1);
    }

    #[test]
    fn switching_off_works_from_anywhere_and_leaves_other_tasks() {
        let fake = Fake::new();
        for exe in [fake.installed(), fake.old_copy()] {
            fake.has_task_for(&exe);
            fake.run(fake.download(), false, |pc| pc.set(false)).unwrap();
            assert_eq!(*fake.task.borrow(), None, "{exe:?}");
        }
        fake.run(fake.download(), false, |pc| pc.set(false)).unwrap();
        fake.has_task_for(&fake.download());
        fake.run(fake.installed(), true, |pc| pc.set(false)).unwrap();
        assert!(fake.task.borrow().is_some(), "not our task");
        assert_eq!(fake.changes(), 2);
    }
}
