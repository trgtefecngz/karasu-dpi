//! Protected data directory. `%ProgramData%` lets standard users create subfolders, so a
//! pre-created, user-owned `KarasuDPI\bin` could swap the DLL/driver we load as administrator.
//! We create the tree with a protected DACL and Administrators/SYSTEM ownership and check it on
//! every start.
//!
//! A folder that is not trustworthy is never repaired: handles its creator opened before would
//! survive a repair, and with them the right to change it again. It is moved aside, unopened, and
//! a new one takes its place. If that fails nothing has changed, so the next start distrusts the
//! folder again.

use std::fs::OpenOptions;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut, NonNull};

use anyhow::{bail, Context, Result};
use windows_sys::Win32::Foundation::{LocalFree, ERROR_ALREADY_EXISTS, HANDLE, LUID};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, AdjustTokenPrivileges, GetAce, GetAclInformation, GetTokenInformation,
    LookupPrivilegeValueW, TokenSessionId, TokenUser, ACCESS_ALLOWED_ACE, ACL,
    ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES,
    OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::paths;

/// Owner SYSTEM, Administrators + SYSTEM full control (inherited), Users read/execute only.
const SDDL: &str = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)";

const READ_CONTROL: u32 = 0x0002_0000;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
/// FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_DELETE_CHILD | DELETE | WRITE_DAC |
/// WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL
const WRITE_MASK: u32 =
    0x2 | 0x4 | 0x10 | 0x40 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x4000_0000 | 0x1000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerKind {
    /// SYSTEM or BUILTIN\Administrators.
    Trusted,
    Other,
}

/// A directory is trusted only if a trusted principal owns it, no non-admin principal has write
/// access through its DACL, and it is not a reparse point (symlink/junction).
pub fn is_trusted(owner: OwnerKind, non_admin_write: bool, is_reparse: bool) -> bool {
    owner == OwnerKind::Trusted && !non_admin_write && !is_reparse
}

fn is_trusted_sid(sid: &str) -> bool {
    // SYSTEM, Administrators, TrustedInstaller (S-1-5-80-*), CREATOR OWNER.
    sid == "S-1-5-18" || sid == "S-1-5-32-544" || sid.starts_with("S-1-5-80-") || sid == "S-1-3-0"
}

fn wide(p: &Path) -> Vec<u16> {
    p.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn wstr(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn win_err(code: u32, what: &str) -> anyhow::Error {
    anyhow::Error::new(std::io::Error::from_raw_os_error(code as i32)).context(what.to_string())
}

fn last_err(what: &str) -> anyhow::Error {
    anyhow::Error::new(std::io::Error::last_os_error()).context(what.to_string())
}

fn sid_to_string(sid: *mut core::ffi::c_void) -> Option<String> {
    if sid.is_null() {
        return None;
    }
    let mut p: *mut u16 = null_mut();
    // SAFETY: sid is a valid SID pointer from the OS; the returned buffer is freed below.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut p) == 0 || p.is_null() {
            return None;
        }
        let mut len = 0;
        while *p.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
        LocalFree(p as _);
        Some(s)
    }
}

/// The SID of the account this process runs as.
pub(crate) fn current_user_sid() -> Result<String> {
    // SAFETY: plain Win32 calls; the buffer is aligned for TOKEN_USER and outlives the SID in it.
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(last_err("OpenProcessToken"));
        }
        let mut buf = [0u64; 32];
        let mut len = 0;
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            std::mem::size_of_val(&buf) as u32,
            &mut len,
        );
        let err = last_err("GetTokenInformation");
        windows_sys::Win32::Foundation::CloseHandle(token);
        if ok == 0 {
            return Err(err);
        }
        sid_to_string((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid).context("read the user SID")
    }
}

/// Windows logon session of this process, used to show the tray panel only on the same desktop.
pub(crate) fn current_session_id() -> Result<u32> {
    // SAFETY: valid token handle, out buffer and length; the token is always closed.
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(last_err("OpenProcessToken"));
        }
        let mut session = 0u32;
        let mut len = 0;
        let ok = GetTokenInformation(
            token,
            TokenSessionId,
            (&mut session as *mut u32).cast(),
            size_of::<u32>() as u32,
            &mut len,
        );
        let err = last_err("GetTokenInformation(TokenSessionId)");
        windows_sys::Win32::Foundation::CloseHandle(token);
        if ok == 0 {
            return Err(err);
        }
        Ok(session)
    }
}

/// Best effort: enable privileges that let an elevated admin read/reset a hostile directory.
fn enable_privileges() {
    // SAFETY: plain Win32 calls with valid pointers; failures are ignored (best effort).
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token) == 0 {
            return;
        }
        for name in [
            "SeBackupPrivilege",
            "SeRestorePrivilege",
            "SeTakeOwnershipPrivilege",
        ] {
            let mut luid = LUID {
                LowPart: 0,
                HighPart: 0,
            };
            if LookupPrivilegeValueW(null(), wstr(name).as_ptr(), &mut luid) == 0 {
                continue;
            }
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            AdjustTokenPrivileges(token, 0, &tp, 0, null_mut(), null_mut());
        }
        windows_sys::Win32::Foundation::CloseHandle(token);
    }
}

/// Security descriptor parsed from SDDL text; freed on drop.
struct Sd {
    psd: *mut core::ffi::c_void,
}

impl Sd {
    fn new(sddl: &str) -> Result<Sd> {
        let mut psd = null_mut();
        // SAFETY: valid NUL-terminated SDDL; the out pointer is valid.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wstr(sddl).as_ptr(),
                SDDL_REVISION_1,
                &mut psd,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_err("parse security descriptor"));
        }
        Ok(Sd { psd })
    }
}

impl Drop for Sd {
    fn drop(&mut self) {
        // SAFETY: psd was allocated by ConvertStringSecurityDescriptor...
        unsafe {
            LocalFree(self.psd as _);
        }
    }
}

/// Read owner kind and whether any non-admin principal is granted a forbidden permission.
fn analyze(handle: HANDLE, forbidden: u32) -> Result<(OwnerKind, bool)> {
    let mut owner = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut psd = null_mut();
    // SAFETY: valid handle and out pointers; psd is freed below.
    let rc = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut psd,
        )
    };
    if rc != 0 {
        return Err(win_err(rc, "GetSecurityInfo"));
    }
    let owner_kind = match sid_to_string(owner) {
        Some(s) if s == "S-1-5-18" || s == "S-1-5-32-544" => OwnerKind::Trusted,
        _ => OwnerKind::Other,
    };
    // A NULL DACL grants everyone full access.
    let mut non_admin_write = dacl.is_null();
    if !dacl.is_null() {
        // SAFETY: dacl points into psd, which is alive; indices are bounded by AceCount.
        unsafe {
            let mut sz = ACL_SIZE_INFORMATION {
                AceCount: 0,
                AclBytesInUse: 0,
                AclBytesFree: 0,
            };
            if GetAclInformation(
                dacl,
                &mut sz as *mut _ as *mut _,
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            ) == 0
            {
                LocalFree(psd as _);
                return Err(last_err("GetAclInformation"));
            }
            for i in 0..sz.AceCount {
                let mut ace: *mut core::ffi::c_void = null_mut();
                if GetAce(dacl, i, &mut ace) == 0 {
                    non_admin_write = true; // cannot read it: do not trust
                    continue;
                }
                let Some(ace) = NonNull::new(ace) else {
                    non_admin_write = true;
                    continue;
                };
                let header = ace
                    .cast::<windows_sys::Win32::Security::ACE_HEADER>()
                    .as_ref();
                if header.AceType != 0 {
                    // The private instance directory accepts only ordinary allow/deny ACEs.
                    if forbidden == u32::MAX && header.AceType != 1 {
                        non_admin_write = true;
                    }
                    continue;
                }
                if usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>() {
                    non_admin_write = true;
                    continue;
                }
                let a = ace.cast::<ACCESS_ALLOWED_ACE>().as_ref();
                if a.Mask & forbidden == 0 {
                    continue;
                }
                let sid = &a.SidStart as *const u32 as *mut core::ffi::c_void;
                match sid_to_string(sid) {
                    Some(s) if is_trusted_sid(&s) => {}
                    _ => non_admin_write = true,
                }
            }
        }
    }
    // SAFETY: allocated by GetSecurityInfo.
    unsafe {
        LocalFree(psd as _);
    }
    Ok((owner_kind, non_admin_write))
}

/// Is there a directory at `path` that only administrators could have written to? False for
/// links and files. It cannot be renamed or deleted while it is being looked at.
fn check(path: &Path, rules: &Rules) -> Result<bool> {
    let f = OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let md = f.metadata()?;
    let is_reparse = md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    if !is_reparse && !md.is_dir() {
        return Ok(false);
    }
    let (owner, non_admin_write) = analyze(f.as_raw_handle() as HANDLE, rules.forbidden)?;
    let owner = if rules.any_owner {
        OwnerKind::Trusted
    } else {
        owner
    };
    Ok(is_trusted(owner, non_admin_write, is_reparse))
}

/// How a folder is created and judged. Only the tests use other rules than [`RULES`].
struct Rules {
    sddl: &'static str,
    any_owner: bool,
    forbidden: u32,
}

const RULES: Rules = Rules {
    sddl: SDDL,
    any_owner: false,
    forbidden: WRITE_MASK,
};

/// Create `path` with the protected DACL. Returns false when something is there already.
fn create(path: &Path, rules: &Rules) -> Result<bool> {
    let sd = Sd::new(rules.sddl)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.psd,
        bInheritHandle: 0,
    };
    // SAFETY: valid path and security attributes.
    if unsafe { CreateDirectoryW(wide(path).as_ptr(), &sa) } != 0 {
        return Ok(true);
    }
    let e = std::io::Error::last_os_error();
    if e.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) {
        return Ok(false);
    }
    Err(anyhow::Error::new(e).context(format!("create {}", path.display())))
}

/// Make sure `path` is a folder only administrators can have written to: create it, accept it, or
/// move what is there aside and create it. Returns true when something was moved aside.
fn secure_dir(path: &Path, rules: &Rules) -> Result<bool> {
    let mut moved = false;
    if !create(path, rules)? {
        if check(path, rules)? {
            return Ok(false);
        }
        move_aside(path)?;
        moved = true;
        // Someone who puts a new one there in between does not get it accepted.
        if !create(path, rules)? {
            bail!("{} came back while it was being replaced", path.display());
        }
    }
    if !check(path, rules)? {
        bail!("could not secure {}", path.display());
    }
    Ok(moved)
}

/// Rename an untrusted folder (or file, or link) without opening anything in it.
fn move_aside(path: &Path) -> Result<()> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let mut aside = path.as_os_str().to_owned();
    aside.push(format!(".untrusted-{stamp}"));
    std::fs::rename(path, &aside).with_context(|| {
        format!(
            "{} was not created by this app and could not be moved away (a program may be using it; restart Windows and try again)",
            path.display()
        )
    })
}

/// Create/verify `%ProgramData%\KarasuDPI` (+ `bin`, `logs`, `reports`). Returns true when an
/// untrusted folder was found and moved aside (`<name>.untrusted-<time>`, kept for the user).
pub fn secure_data_dir() -> Result<bool> {
    enable_privileges();
    let root = paths::data_dir();
    let mut moved = secure_dir(&root, &RULES)?;
    for sub in ["bin", "logs", "reports"] {
        moved |= secure_dir(&root.join(sub), &RULES)?;
    }
    Ok(moved)
}

/// Keep the tray lock and signal files readable and writable by elevated administrators and
/// SYSTEM only. Users with read access could otherwise prevent opening the lock file by denying
/// file sharing. The existing data folder must have been secured before calling this function.
pub(crate) fn secure_instance_dir() -> Result<std::path::PathBuf> {
    let dir = paths::data_dir().join("instance");
    let rules = Rules {
        sddl: "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
        any_owner: false,
        forbidden: u32::MAX,
    };
    secure_dir(&dir, &rules)?;
    Ok(dir)
}

/// The same for the folder of the copy that starts with Windows.
pub(crate) fn secure_program_dir() -> Result<()> {
    enable_privileges();
    secure_dir(&paths::program_dir(), &RULES).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    #[test]
    fn trust_table() {
        use OwnerKind::*;
        let cases = [
            (Trusted, false, false, true),
            (Trusted, true, false, false),
            (Trusted, false, true, false),
            (Other, false, false, false),
            (Other, true, true, false),
        ];
        for (o, w, r, want) in cases {
            assert_eq!(is_trusted(o, w, r), want, "{o:?} write={w} reparse={r}");
        }
    }

    #[test]
    fn trusted_sids() {
        assert!(is_trusted_sid("S-1-5-18"));
        assert!(is_trusted_sid("S-1-5-32-544"));
        assert!(!is_trusted_sid("S-1-5-32-545")); // BUILTIN\Users
        assert!(!is_trusted_sid("S-1-1-0")); // Everyone
    }

    /// The real DACL without the owner: a test without elevation cannot create a folder that
    /// belongs to Administrators.
    const TEST: Rules = Rules {
        sddl: "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)",
        any_owner: true,
        forbidden: WRITE_MASK,
    };

    #[test]
    fn private_instance_directory_rejects_an_existing_read_grant() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("instance");
        assert!(!secure_dir(&root, &TEST).unwrap());
        let strict = Rules {
            forbidden: u32::MAX,
            ..TEST
        };
        assert!(check(&root, &TEST).unwrap());
        assert!(!check(&root, &strict).unwrap());
    }

    fn asides(dir: &Path) -> Vec<std::path::PathBuf> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.to_str().unwrap().contains(".untrusted-"))
            .collect()
    }

    #[test]
    fn a_new_folder_is_protected_and_then_kept() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("App");
        assert!(!secure_dir(&root, &TEST).unwrap());
        assert!(
            std::fs::write(root.join("x"), "x").is_err(),
            "users cannot write"
        );
        assert!(!secure_dir(&root, &TEST).unwrap(), "trusted: left alone");
        assert!(asides(dir.path()).is_empty());
    }

    #[test]
    fn the_owner_counts() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("App");
        secure_dir(&root, &TEST).unwrap();
        // Right DACL, but it belongs to the user who runs the tests.
        assert!(!check(&root, &RULES).unwrap() || crate::platform::is_elevated());
    }

    #[test]
    fn a_planted_folder_is_replaced_even_with_an_old_handle() {
        const WRITE_DAC: u32 = 0x0004_0000;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("App");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("config.toml"), "planted").unwrap();
        // The planter keeps the right to change the folder's permissions later.
        let held = OpenOptions::new()
            .access_mode(WRITE_DAC | READ_CONTROL)
            .share_mode(7)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(&root)
            .unwrap();
        assert!(secure_dir(&root, &TEST).unwrap());
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0, "starts empty");
        let aside = asides(dir.path());
        assert_eq!(aside.len(), 1);
        assert_eq!(
            std::fs::read_to_string(aside[0].join("config.toml")).unwrap(),
            "planted",
            "nothing is deleted"
        );
        // The old handle belongs to the folder that was moved, not to the new one.
        let index = |f: &std::fs::File| {
            let mut i: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
            let ok = unsafe { GetFileInformationByHandle(f.as_raw_handle() as HANDLE, &mut i) };
            assert_ne!(ok, 0);
            (i.nFileIndexHigh, i.nFileIndexLow)
        };
        let open = |p: &Path| {
            OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(p)
                .unwrap()
        };
        assert_eq!(index(&held), index(&open(&aside[0])));
        assert_ne!(index(&held), index(&open(&root)));
        assert!(!secure_dir(&root, &TEST).unwrap());
    }

    #[test]
    fn a_planted_folder_that_cannot_move_stays_distrusted() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("App");
        std::fs::create_dir(&root).unwrap();
        let file = root.join("config.toml");
        std::fs::write(&file, "planted").unwrap();
        let held = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&file)
            .unwrap();
        assert!(secure_dir(&root, &TEST).is_err());
        assert!(secure_dir(&root, &TEST).is_err(), "and on the next start");
        assert!(!check(&root, &TEST).unwrap());
        drop(held);
        assert!(secure_dir(&root, &TEST).unwrap());
        assert!(!file.exists());
    }

    #[test]
    fn a_planted_link_or_file_is_moved_and_its_target_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("keep"), "keep").unwrap();
        let root = dir.path().join("App");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .args([&root, &target])
            .output()
            .unwrap();
        assert!(made.status.success());
        assert!(secure_dir(&root, &TEST).unwrap());
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        assert!(target.join("keep").exists());

        let file = dir.path().join("File");
        std::fs::write(&file, "x").unwrap();
        assert!(secure_dir(&file, &TEST).unwrap());
        assert!(file.is_dir());
    }
}
