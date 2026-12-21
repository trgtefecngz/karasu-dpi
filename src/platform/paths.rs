//! Application data locations under `%ProgramData%\KarasuDPI`.
//!
//! Never from environment variables: a program without administrator rights can change those for
//! the user's next processes (`HKCU\Environment`), and with them the folders we trust.

use std::path::{Path, PathBuf};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

const APP_DIR: &str = "KarasuDPI";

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

/// Base of all app data.
pub fn data_dir() -> PathBuf {
    data_dir_in(&system_drive().join("ProgramData"))
}

/// Home of the copy that starts with Windows. Users can create folders in `ProgramData` but not
/// here, so nobody can put a new one in its place after it was deleted.
pub fn program_dir() -> PathBuf {
    system_drive().join("Program Files").join(APP_DIR)
}

/// Same as [`data_dir`] but under an explicit base (used by tests).
pub fn data_dir_in(base: &Path) -> PathBuf {
    base.join(APP_DIR)
}

pub fn logs_dir() -> PathBuf {
    data_dir().join("logs")
}

/// Diagnostics reports (`--diag`), protected like the logs.
pub fn reports_dir() -> PathBuf {
    data_dir().join("reports")
}

pub fn bin_dir() -> PathBuf {
    data_dir().join("bin")
}

pub fn cache_path() -> PathBuf {
    data_dir().join("cache.toml")
}

pub fn config_path() -> PathBuf {
    data_dir().join("config.toml")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_are_on_the_windows_drive() {
        assert!(system_dir().join("schtasks.exe").exists());
        for dir in [data_dir(), program_dir()] {
            assert!(dir.is_absolute() && dir.ends_with(APP_DIR), "{dir:?}");
            assert!(dir.parent().unwrap().is_dir(), "{dir:?}");
        }
    }

    #[test]
    fn data_dir_in_appends_app_dir() {
        let p = data_dir_in(Path::new("base"));
        assert_eq!(p, Path::new("base").join("KarasuDPI"));
    }
}
