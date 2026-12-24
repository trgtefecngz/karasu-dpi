//! Where the app keeps its things: the data folder `%ProgramData%\KarasuDPI`, and where the
//! installer puts the app.
//!
//! Every name the app gives a file or folder in the data folder is declared or made here. The
//! installer removes only what `packaging/karasu-dpi.toml` names, and a test holds the two
//! together, so a new file needs both.
//!
//! Never from environment variables: a program without administrator rights can change those for
//! the user's next processes (`HKCU\Environment`), and with them the folders we trust.

use std::path::{Path, PathBuf};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

const APP_DIR: &str = "KarasuDPI";

/// The installer puts the app into `Program Files\<VENDOR>\<APP_NAME>\<EXE_NAME>`.
pub const VENDOR: &str = "Karasu";
pub const APP_NAME: &str = "Karasu DPI";
pub const EXE_NAME: &str = "karasu-dpi.exe";

/// Declares the names in one place of the data folder, and lists them for the test of the
/// installer's definition.
macro_rules! names {
    ($list:ident: $($(#[$doc:meta])* $name:ident = $value:literal,)+) => {
        $($(#[$doc])* pub const $name: &str = $value;)+
        #[cfg(test)]
        pub(crate) const $list: &[&str] = &[$($name),+];
    };
}

names! { FOLDERS:
    BIN = "bin",
    LOGS = "logs",
    REPORTS = "reports",
    INSTANCE = "instance",
}

// In the data folder itself. Written with `secure::write_file`, which also needs `tmp_of`.
names! { ROOT_FILES:
    CONFIG = "config.toml",
    CACHE = "cache.toml",
    /// See [`crate::report_code`].
    REPORT_CODE = "report-code.txt",
}

names! { BIN_FILES:
    DRIVER_DLL = "WinDivert.dll",
    DRIVER_SYS = "WinDivert64.sys",
    /// The text of the scheduled task, for a moment while it is created.
    AUTOSTART_XML = "autostart.xml",
}

names! { INSTANCE_FILES:
    /// Locked for as long as the app runs.
    TRAY_LOCK = "tray.lock",
}

/// The log appender adds `.<year>-<month>-<day>`.
pub const LOG_PREFIX: &str = "karasu-dpi.log";
/// A diagnostics report is named between these, see [`report_name`].
pub const REPORT_PREFIX: &str = "karasu-diag-";
pub const REPORT_SUFFIX: &str = ".txt";

/// What `secure::write_file` writes before it takes the name of `path`.
pub fn tmp_of(path: &Path) -> PathBuf {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    tmp.into()
}

/// Where a settings file that cannot be used is kept.
pub fn unreadable_of(config: &Path) -> PathBuf {
    config.with_extension("unreadable.toml")
}

/// A driver file while process `pid` writes it.
pub fn driver_tmp(name: &str, pid: u32) -> String {
    format!("{name}.{pid}.tmp")
}

/// A driver file that was in use when process `pid` replaced it.
pub fn driver_old(name: &str, pid: u32) -> String {
    format!("{name}.old-{pid}")
}

/// The `n`th report with this time stamp, from 1.
pub fn report_name(stamp: &str, n: u32) -> String {
    if n == 1 {
        format!("{REPORT_PREFIX}{stamp}{REPORT_SUFFIX}")
    } else {
        format!("{REPORT_PREFIX}{stamp}-{n}{REPORT_SUFFIX}")
    }
}

/// The file a second start in Windows session `session` writes to.
pub fn show_name(session: u32) -> String {
    format!("show-{session}")
}

/// The Windows folder, usually `C:\Windows`.
pub fn windows_dir() -> PathBuf {
    let mut buf = [0u16; 260];
    // SAFETY: valid buffer and length.
    let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n > buf.len() {
        return PathBuf::from(r"C:\Windows");
    }
    PathBuf::from(String::from_utf16_lossy(&buf[..n]))
}

pub fn system_dir() -> PathBuf {
    windows_dir().join("System32")
}

/// The root of the drive Windows is on.
fn system_drive() -> PathBuf {
    windows_dir()
        .ancestors()
        .last()
        .map_or_else(|| PathBuf::from(r"C:\"), Path::to_path_buf)
}

/// The variables that tell where Windows is, with what is true. See `platform::harden`.
pub(super) fn windows_variables() -> [(&'static str, PathBuf); 11] {
    let drive = system_drive();
    let data = drive.join("ProgramData");
    let (programs, programs_32) = (program_files(), drive.join("Program Files (x86)"));
    let common = programs.join("Common Files");
    [
        ("SystemRoot", windows_dir()),
        ("windir", windows_dir()),
        // Without the backslash, as Windows sets it.
        ("SystemDrive", drive.to_string_lossy().trim_end_matches('\\').into()),
        ("ProgramData", data.clone()),
        ("ALLUSERSPROFILE", data),
        ("CommonProgramFiles", common.clone()),
        ("CommonProgramW6432", common),
        ("CommonProgramFiles(x86)", programs_32.join("Common Files")),
        ("ProgramFiles", programs.clone()),
        ("ProgramW6432", programs),
        ("ProgramFiles(x86)", programs_32),
    ]
}

/// Base of all app data. Only for `platform`: everything in it has a function or a name above.
pub(super) fn data_dir() -> PathBuf {
    data_dir_in(&system_drive().join("ProgramData"))
}

fn data_dir_in(base: &Path) -> PathBuf {
    base.join(APP_DIR)
}

fn program_files() -> PathBuf {
    system_drive().join("Program Files")
}

/// Where the installed app is.
pub fn installed_exe() -> PathBuf {
    program_files().join(VENDOR).join(APP_NAME).join(EXE_NAME)
}

/// What "Start with Windows" of earlier versions started. Only to know their task by.
pub fn old_copy_exe() -> PathBuf {
    program_files().join(APP_DIR).join(EXE_NAME)
}

pub fn logs_dir() -> PathBuf {
    data_dir().join(LOGS)
}

/// Diagnostics reports (`--diag`), protected like the logs.
pub fn reports_dir() -> PathBuf {
    data_dir().join(REPORTS)
}

pub fn bin_dir() -> PathBuf {
    data_dir().join(BIN)
}

pub fn autostart_xml_path() -> PathBuf {
    bin_dir().join(AUTOSTART_XML)
}

pub fn cache_path() -> PathBuf {
    data_dir().join(CACHE)
}

pub fn report_code_path() -> PathBuf {
    data_dir().join(REPORT_CODE)
}

pub fn config_path() -> PathBuf {
    data_dir().join(CONFIG)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_are_on_the_windows_drive() {
        assert!(system_dir().join("schtasks.exe").exists());
        assert!(data_dir().is_absolute() && data_dir().ends_with(APP_DIR));
        assert!(data_dir().parent().unwrap().is_dir());
        let drive = system_drive();
        for exe in [installed_exe(), old_copy_exe()] {
            assert!(exe.starts_with(drive.join("Program Files")), "{exe:?}");
        }
        assert!(installed_exe().ends_with(r"Karasu\Karasu DPI\karasu-dpi.exe"));
        assert!(old_copy_exe().ends_with(r"KarasuDPI\karasu-dpi.exe"));
    }

    #[test]
    fn data_dir_in_appends_app_dir() {
        let p = data_dir_in(Path::new("base"));
        assert_eq!(p, Path::new("base").join("KarasuDPI"));
    }
}
