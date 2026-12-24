//! Embedded WinDivert 2.2.2 (DLL + signed driver): extraction, DLL search setup, load check.

use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use windivert::error::{WinDivertError, WinDivertOpenError};
use windivert::prelude::{CloseAction, WinDivertFlags};
use windivert::WinDivert;
use windows_sys::Win32::System::LibraryLoader::{
    LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
};

use super::{paths, secure};

const DLL_NAME: &str = paths::DRIVER_DLL;
const SYS_NAME: &str = paths::DRIVER_SYS;

static DLL_BYTES: &[u8] = include_bytes!("../../third_party/windivert/WinDivert.dll");
static SYS_BYTES: &[u8] = include_bytes!("../../third_party/windivert/WinDivert64.sys");

/// Extract the embedded files into `dir`, rewriting only missing or hash-mismatching files.
pub fn ensure_extracted_to(dir: &Path) -> Result<()> {
    secure::create_dirs(dir)?;
    remove_stale_old_files(dir);
    for (name, bytes) in [(DLL_NAME, DLL_BYTES), (SYS_NAME, SYS_BYTES)] {
        let path = dir.join(name);
        if file_matches(&path, bytes) {
            continue;
        }
        replace_file(dir, name, bytes)?;
        tracing::info!("extracted {}", path.display());
    }
    Ok(())
}

/// Write `bytes` to `dir/name` via a per-process temp file. If the destination is in use
/// (loaded DLL/driver, other instance) it is renamed aside to `<name>.old-<pid>` first.
fn replace_file(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let pid = std::process::id();
    let path = dir.join(name);
    let tmp = dir.join(paths::driver_tmp(name, pid));
    {
        let mut f =
            std::fs::File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(bytes)
            .and_then(|()| f.sync_all())
            .with_context(|| format!("write {}", tmp.display()))?;
    }
    if std::fs::rename(&tmp, &path).is_ok() {
        return Ok(());
    }
    let old = dir.join(paths::driver_old(name, pid));
    let _ = std::fs::remove_file(&old);
    let moved = !path.exists() || std::fs::rename(&path, &old).is_ok();
    if moved && std::fs::rename(&tmp, &path).is_ok() {
        return Ok(());
    }
    let _ = std::fs::remove_file(&tmp);
    anyhow::bail!(
        "WinDivert files in use; close other Karasu DPI / WinDivert apps ({} cannot be replaced)",
        path.display()
    )
}

/// Best effort: delete leftovers (`*.old-*`, `*.tmp`) from earlier runs.
fn remove_stale_old_files(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.contains(".old-") || n.ends_with(".tmp") {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

fn file_matches(path: &Path, expected: &[u8]) -> bool {
    match std::fs::read(path) {
        Ok(existing) => Sha256::digest(&existing) == Sha256::digest(expected),
        Err(_) => false,
    }
}

/// Secure the data dir, extract into [`paths::bin_dir`] and load `WinDivert.dll` from there.
///
/// The exe is delay-load linked against WinDivert.dll (see `build.rs`), so the process starts
/// without the DLL beside it. We load the DLL by full path with
/// `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32` (no process-wide search
/// path change, no PATH/CWD lookups) and keep the module loaded; the delay-load helper's later
/// `LoadLibrary("WinDivert.dll")` finds the already loaded module by name. The directory is
/// protected (admin/SYSTEM only), so the file cannot be swapped between hash check and load.
/// This MUST run before the first WinDivert call.
pub fn ensure_extracted() -> Result<PathBuf> {
    secure::secure_data_dir().context("secure data directory")?;
    let dir = paths::bin_dir();
    ensure_extracted_to(&dir)?;
    load_dll(&dir)?;
    Ok(dir)
}

fn wide(p: &Path) -> Vec<u16> {
    p.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(test)]
pub(super) fn extract_and_load(dir: &Path) -> Result<()> {
    ensure_extracted_to(dir)?;
    load_dll(dir)
}

fn load_dll(dir: &Path) -> Result<()> {
    let dll = dir.join(DLL_NAME);
    // SAFETY: NUL-terminated UTF-16 absolute path that outlives the call. The module is
    // intentionally never freed.
    let h = unsafe {
        LoadLibraryExW(
            wide(&dll).as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if h.is_null() {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("LoadLibraryExW {}", dll.display()));
    }
    Ok(())
}

/// Failure of the driver load check, with the Win32 error code when known.
#[derive(Debug)]
pub struct DriverError {
    pub code: Option<u32>,
    pub message: String,
}

impl std::fmt::Display for DriverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.code {
            Some(c) => write!(f, "{} (Win32 error {c})", self.message),
            None => write!(f, "{}", self.message),
        }
    }
}

impl std::error::Error for DriverError {}

fn open_error_code(e: &WinDivertOpenError) -> u32 {
    use WinDivertOpenError::*;
    match e {
        MissingSYS => 2,
        AccessDenied => 5,
        InvalidParameter => 87,
        InvalidImageHash => 577,
        IncompatibleVersion => 654,
        MissingInstall => 1060,
        DriverBlocked => 1257,
        BaseFilteringEngineDisabled => 1753,
    }
}

fn error_code(e: &WinDivertError) -> Option<u32> {
    match e {
        WinDivertError::Open(o) => Some(open_error_code(o)),
        WinDivertError::IOError(io) => io.raw_os_error().and_then(|c| u32::try_from(c).ok()),
        _ => None,
    }
}

/// Open a NETWORK-layer handle with filter `"false"` (captures nothing) and close it again.
/// Proves the DLL loads, the driver installs and we have the privileges. Call after
/// [`ensure_extracted`].
pub fn check_load() -> std::result::Result<(), DriverError> {
    let mut handle =
        WinDivert::network("false", 0, WinDivertFlags::new()).map_err(|e| DriverError {
            code: error_code(&e),
            message: format!("WinDivertOpen failed: {e}"),
        })?;
    handle.close(CloseAction::Nothing).map_err(|e| DriverError {
        code: u32::try_from(e.code().0 & 0xFFFF).ok(),
        message: format!("WinDivertClose failed: {e}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mtime(p: &Path) -> std::time::SystemTime {
        std::fs::metadata(p).unwrap().modified().unwrap()
    }

    #[test]
    fn extract_writes_both_files() {
        let dir = tempfile::tempdir().unwrap();
        ensure_extracted_to(dir.path()).unwrap();
        assert_eq!(std::fs::read(dir.path().join(DLL_NAME)).unwrap(), DLL_BYTES);
        assert_eq!(std::fs::read(dir.path().join(SYS_NAME)).unwrap(), SYS_BYTES);
    }

    #[test]
    fn extract_skips_when_hash_matches() {
        let dir = tempfile::tempdir().unwrap();
        ensure_extracted_to(dir.path()).unwrap();
        let before = (
            mtime(&dir.path().join(DLL_NAME)),
            mtime(&dir.path().join(SYS_NAME)),
        );
        std::thread::sleep(std::time::Duration::from_millis(60));
        ensure_extracted_to(dir.path()).unwrap();
        let after = (
            mtime(&dir.path().join(DLL_NAME)),
            mtime(&dir.path().join(SYS_NAME)),
        );
        assert_eq!(before, after);
    }

    #[test]
    fn tampered_file_is_rewritten() {
        let dir = tempfile::tempdir().unwrap();
        ensure_extracted_to(dir.path()).unwrap();
        let sys = dir.path().join(SYS_NAME);
        std::fs::write(&sys, b"tampered").unwrap();
        ensure_extracted_to(dir.path()).unwrap();
        assert_eq!(std::fs::read(&sys).unwrap(), SYS_BYTES);
    }
}

#[cfg(test)]
mod load_tests {
    use super::*;

    /// The test exe has no WinDivert.dll beside it and is delay-load linked. If the delay-load
    /// setup were wrong the process would die (or the call would crash) instead of returning.
    /// Without elevation, WinDivertOpen reports Win32 error 5 (access denied); elevated it
    /// succeeds. Either result proves the DLL was found in the extracted directory.
    #[test]
    fn dll_loads_from_extracted_dir_not_exe_dir() {
        let exe_dir = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        assert!(
            !exe_dir.join(DLL_NAME).exists(),
            "DLL must not sit beside the test exe"
        );
        let dir = tempfile::tempdir().unwrap();
        ensure_extracted_to(dir.path()).unwrap();
        load_dll(dir.path()).unwrap();
        match check_load() {
            Ok(()) => {}
            Err(e) => assert_eq!(e.code, Some(5), "unexpected driver error: {e}"),
        }
    }
}

#[cfg(test)]
mod replace_tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;

    #[test]
    fn locked_file_gives_clear_error() {
        let dir = tempfile::tempdir().unwrap();
        ensure_extracted_to(dir.path()).unwrap();
        let sys = dir.path().join(SYS_NAME);
        std::fs::write(&sys, b"tampered").unwrap();
        // Exclusive handle: no sharing, so neither read, rename nor delete can succeed.
        let _lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&sys)
            .unwrap();
        let err = ensure_extracted_to(dir.path()).unwrap_err();
        assert!(err.to_string().contains("in use"), "{err:#}");
    }

    #[test]
    fn stale_file_replaced_without_leftovers() {
        // A normally-writable stale file is replaced and leaves no tmp files behind.
        let dir = tempfile::tempdir().unwrap();
        ensure_extracted_to(dir.path()).unwrap();
        std::fs::write(dir.path().join(DLL_NAME), b"old").unwrap();
        ensure_extracted_to(dir.path()).unwrap();
        let leftovers = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftovers, 0);
    }
}
