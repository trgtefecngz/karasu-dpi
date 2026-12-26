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
    SetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, AdjustTokenPrivileges, GetAce, GetAclInformation,
    GetSecurityDescriptorDacl, GetTokenInformation,
    LookupPrivilegeValueW, TokenSessionId, TokenUser, ACCESS_ALLOWED_ACE, ACL,
    ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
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

/// The same without the Users, for a folder and for a file. Who may read a file may also hold it
/// open so that nobody else can: that would keep the driver from starting, or the settings from
/// being read.
const PRIVATE_DIR: &str = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const PRIVATE_FILE: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

const GENERIC_WRITE: u32 = 0x4000_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const DELETE: u32 = 0x0001_0000;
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
                    // A denial (1) gives nobody anything. Kinds we cannot read may.
                    non_admin_write |= header.AceType != 1;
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
    look(path, rules, false)
}

/// Is what is at `path`, a folder or a file, something only administrators could have written to?
/// False for links, and when it cannot be read.
pub(crate) fn only_admins_write(path: &Path) -> bool {
    look(path, &RULES, true).unwrap_or_else(|e| {
        tracing::warn!("cannot check who may write {}: {e:#}", path.display());
        false
    })
}

fn look(path: &Path, rules: &Rules, files_too: bool) -> Result<bool> {
    let f = OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let md = f.metadata()?;
    let is_reparse = md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    if !is_reparse && !md.is_dir() && !files_too {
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
    create_as(path, rules.sddl)
}

/// Create the folder `path` with what `sddl` says. Returns false when something is there already.
fn create_as(path: &Path, sddl: &str) -> Result<bool> {
    let sd = Sd::new(sddl)?;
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

/// Only an owner: the new folder takes who may do what from the one it is in.
const OWNER: &str = "O:BA";

/// `create_dir_all` for what lies in the data folder. As administrator, every folder made here
/// belongs to the Administrators like those of [`secure_data_dir`]: the installer removes no
/// others. It only makes what is missing and judges nothing that is there.
pub(crate) fn create_dirs(path: &Path) -> Result<()> {
    let elevated = super::is_elevated();
    create_dirs_with(path, &|dir| elevated.then(|| rights_of(dir)))
}

fn rights_of(dir: &Path) -> &'static str {
    let root = paths::data_dir();
    if dir == root {
        SDDL
    } else if dir == paths::bin_dir() || dir == root.join(paths::INSTANCE) {
        PRIVATE_DIR
    } else {
        OWNER
    }
}

fn create_dirs_with<'a>(path: &Path, sddl: &dyn Fn(&Path) -> Option<&'a str>) -> Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_dirs_with(parent, sddl)?;
    }
    match sddl(path) {
        Some(sddl) => {
            create_as(path, sddl)?;
        }
        None => match std::fs::create_dir(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e).with_context(|| format!("create {}", path.display())),
        },
    }
    anyhow::ensure!(path.is_dir(), "{} is not a folder", path.display());
    Ok(())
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

/// Give an open file or folder the permissions of `sddl` and nothing from its parent.
fn restrict(file: &std::fs::File, sddl: &str) -> Result<()> {
    let sd = Sd::new(sddl)?;
    let (mut present, mut defaulted) = (0, 0);
    let mut dacl: *mut ACL = null_mut();
    // SAFETY: a valid descriptor and out pointers; the list points into `sd`, which outlives its
    // use; the handle is live.
    unsafe {
        if GetSecurityDescriptorDacl(sd.psd, &mut present, &mut dacl, &mut defaulted) == 0
            || present == 0
            || dacl.is_null()
        {
            bail!("the permissions have no list");
        }
        let rc = SetSecurityInfo(
            file.as_raw_handle() as HANDLE,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            null(),
        );
        if rc != 0 {
            return Err(win_err(rc, "SetSecurityInfo"));
        }
    }
    Ok(())
}

/// Take the Users' right to read from something earlier versions made. Links are left alone.
fn make_private(path: &Path, sddl: &str) -> Result<()> {
    let file = match OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES)
        .share_mode(7)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("open {}", path.display())),
    };
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        bail!("{} is a link", path.display());
    }
    restrict(&file, sddl)
}

/// Give an open file another name in its folder, replacing what has it. The usual call opens the
/// folder for writing, and any program that may list the folder can hold it so that this fails.
/// Works while others have the old file open, if they allow deleting it, as virus scanners do.
fn rename_in_place(file: &std::fs::File, name: &std::ffi::OsStr) -> std::io::Result<()> {
    use windows_sys::Wdk::Storage::FileSystem::{
        FileRenameInformation, FileRenameInformationEx, NtSetInformationFile, FILE_RENAME_INFORMATION,
    };
    /// Replace the target | at once, even if it is open | even if it is read-only.
    const FLAGS: u32 = 0x1 | 0x2 | 0x40;
    use windows_sys::Win32::Foundation::RtlNtStatusToDosError;
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    let name: Vec<u16> = name.encode_wide().collect();
    let at = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
    let size = (at + name.len() * 2).max(size_of::<FILE_RENAME_INFORMATION>());
    // Of u64, because the structure needs that alignment.
    let mut buf = vec![0u64; size.div_ceil(8)];
    // SAFETY: the zeroed buffer is aligned and large enough for the structure and the name behind
    // it; a name without a folder means the folder the file is in; the handle is live.
    let status = unsafe {
        let info = buf.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
        (*info).Anonymous.Flags = FLAGS;
        (*info).FileNameLength = (name.len() * 2) as u32;
        let to = info.cast::<u8>().add(at).cast::<u16>();
        std::ptr::copy_nonoverlapping(name.as_ptr(), to, name.len());
        let handle = file.as_raw_handle() as HANDLE;
        let mut io: IO_STATUS_BLOCK = std::mem::zeroed();
        let mut status = NtSetInformationFile(handle, &mut io, info.cast(), size as u32, FileRenameInformationEx);
        if status < 0 {
            // Not every file system knows that one.
            (*info).Anonymous.Flags = 0;
            (*info).Anonymous.ReplaceIfExists = true;
            status = NtSetInformationFile(handle, &mut io, info.cast(), size as u32, FileRenameInformation);
        }
        status
    };
    if status >= 0 {
        return Ok(());
    }
    // SAFETY: a plain conversion.
    Err(std::io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32))
}

/// Replace a file so that a crash or a power cut leaves the old or the new content, never half of
/// it or nothing. As administrator, nobody but administrators can read the new file.
pub(crate) fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    write_file_as(path, bytes, super::is_elevated().then_some(PRIVATE_FILE))
}

fn write_file_as(path: &Path, bytes: &[u8], sddl: Option<&str>) -> Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        create_dirs(parent)?;
    }
    let tmp = paths::tmp_of(path);
    let written = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .access_mode(GENERIC_WRITE | READ_CONTROL | WRITE_DAC | DELETE)
            // Nobody gets in before the permissions are set.
            .share_mode(0)
            .open(&tmp)
            .with_context(|| format!("writing {}", tmp.display()))?;
        if let Some(sddl) = sddl {
            restrict(&f, sddl)?;
        }
        f.write_all(bytes)
            .and_then(|()| f.sync_all())
            .with_context(|| format!("writing {}", tmp.display()))?;
        Ok(f)
    })();
    let replaced = written.and_then(|f| {
        let name = path.file_name().context("a file name")?;
        let mut done = rename_in_place(&f, name);
        // A virus scanner may look at the old file for a moment.
        for _ in 0..5 {
            if done.is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(40));
            done = rename_in_place(&f, name);
        }
        done.with_context(|| format!("replacing {}", path.display()))
    });
    if replaced.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    replaced
}

/// Create/verify `%ProgramData%\KarasuDPI` (+ `bin`, `logs`, `reports`). Returns true when an
/// untrusted folder was found and moved aside (`<name>.untrusted-<time>`, kept for the user).
pub fn secure_data_dir() -> Result<bool> {
    enable_privileges();
    let root = paths::data_dir();
    let mut moved = secure_dir(&root, &RULES)?;
    for sub in [paths::LOGS, paths::REPORTS] {
        moved |= secure_dir(&root.join(sub), &RULES)?;
    }
    // Judged like the others, because earlier versions let the Users read it.
    let bin = root.join(paths::BIN);
    moved |= secure_dir(&bin, &Rules { sddl: PRIVATE_DIR, ..RULES })?;
    // The folder itself, the reports and the logs stay readable: the user opens them in Explorer.
    let driver = [paths::DRIVER_DLL, paths::DRIVER_SYS].map(|f| bin.join(f));
    let config = root.join(paths::CONFIG);
    let own = [
        paths::unreadable_of(&config),
        config,
        root.join(paths::CACHE),
        root.join(paths::REPORT_CODE),
    ];
    // Each with what a write that did not end leaves.
    let own = own.into_iter().flat_map(|p| [paths::tmp_of(&p), p]);
    let private = std::iter::once((bin, PRIVATE_DIR))
        .chain(driver.into_iter().chain(own).map(|p| (p, PRIVATE_FILE)));
    for (path, sddl) in private {
        if let Err(e) = make_private(&path, sddl) {
            tracing::warn!("cannot restrict who reads {}: {e:#}", path.display());
        }
    }
    Ok(moved)
}

/// Keep the tray lock and signal files readable and writable by elevated administrators and
/// SYSTEM only. Users with read access could otherwise prevent opening the lock file by denying
/// file sharing. The existing data folder must have been secured before calling this function.
pub(crate) fn secure_instance_dir() -> Result<std::path::PathBuf> {
    let dir = paths::data_dir().join(paths::INSTANCE);
    let rules = Rules {
        sddl: PRIVATE_DIR,
        any_owner: false,
        forbidden: u32::MAX,
    };
    secure_dir(&dir, &rules)?;
    Ok(dir)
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

    #[test]
    fn a_permission_of_an_unknown_kind_is_not_trusted() {
        let dir = tempfile::tempdir().unwrap();
        let trusted = |name: &str, sddl: &'static str| {
            let folder = dir.path().join(name);
            assert!(create_as(&folder, sddl).unwrap());
            check(&folder, &TEST).unwrap()
        };
        // Users may write when a condition holds: Windows keeps that as another kind of entry.
        assert!(!trusted("conditional", "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)(XA;OICI;FA;;;BU;(Member_of {SID(BU)}))"));
        // A denial gives nobody anything.
        assert!(trusted("denial", "D:PAI(D;OICI;GW;;;BG)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)"));
    }

    fn asides(dir: &Path) -> Vec<std::path::PathBuf> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.to_str().unwrap().contains(".untrusted-"))
            .collect()
    }

    #[test]
    fn a_private_file_cannot_be_opened_by_others() {
        if crate::platform::is_elevated() {
            return; // an administrator may read it
        }
        let dir = tempfile::tempdir().unwrap();
        let open = |p: &Path| std::fs::File::open(p).map_err(|e| e.kind());
        // What an earlier version wrote, even while somebody has it open.
        let old = dir.path().join("config.toml");
        std::fs::write(&old, "x").unwrap();
        let held = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&old).unwrap();
        make_private(&old, PRIVATE_FILE).unwrap();
        drop(held);
        assert_eq!(open(&old).unwrap_err(), std::io::ErrorKind::PermissionDenied);
        // What this version writes.
        let new = dir.path().join("cache.toml");
        // As administrator the file can still be renamed; here its owner needs the right to.
        write_file_as(&new, b"x", Some("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x130080;;;OW)")).unwrap();
        assert_eq!(open(&new).unwrap_err(), std::io::ErrorKind::PermissionDenied);
        assert!(!dir.path().join("cache.toml.tmp").exists());
        make_private(&dir.path().join("missing"), PRIVATE_FILE).unwrap();
    }

    #[test]
    fn a_failed_write_keeps_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_file(&path, b"old").unwrap();
        write_file(&path, b"older").unwrap();
        let held = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&path).unwrap();
        assert!(write_file(&path, b"new").is_err());
        drop(held);
        assert_eq!(std::fs::read(&path).unwrap(), b"older");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_held_folder_does_not_stop_a_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_file(&path, b"old").unwrap();
        // As any program can that may list the folder.
        let _held = OpenOptions::new()
            .access_mode(1) // FILE_LIST_DIRECTORY
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(dir.path())
            .unwrap();
        write_file(&path, b"new").unwrap();
        // Nor does a virus scanner that reads the old file.
        let _scanner = OpenOptions::new().read(true).share_mode(7).open(&path).unwrap();
        write_file(&path, b"newer").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"newer");
        assert!(!dir.path().join("config.toml.tmp").exists());
    }

    #[test]
    fn a_link_does_not_get_new_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let (target, link) = (dir.path().join("target"), dir.path().join("bin"));
        std::fs::create_dir(&target).unwrap();
        let made = std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).args([&link, &target]).output().unwrap();
        assert!(made.status.success());
        assert!(make_private(&link, PRIVATE_DIR).is_err());
        assert!(std::fs::read_dir(&target).is_ok());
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

    /// The owner of a folder, as a SID.
    fn owner_of(path: &Path) -> String {
        let f = OpenOptions::new()
            .access_mode(READ_CONTROL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .unwrap();
        let (mut owner, mut psd) = (null_mut(), null_mut());
        // SAFETY: a live handle and valid out pointers; the descriptor is freed after its use.
        unsafe {
            let rc = GetSecurityInfo(
                f.as_raw_handle() as HANDLE,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut psd,
            );
            assert_eq!(rc, 0);
            let sid = sid_to_string(owner).unwrap();
            LocalFree(psd as _);
            sid
        }
    }

    #[test]
    fn missing_folders_are_made_with_the_owner_asked_for() {
        let dir = tempfile::tempdir().unwrap();
        let deep = dir.path().join("a").join("b");
        let me = current_user_sid().unwrap();
        let mine = format!("O:{me}");
        create_dirs_with(&deep, &|_| Some(&mine)).unwrap();
        assert_eq!(owner_of(&deep), me);
        assert_eq!(owner_of(deep.parent().unwrap()), me);
        // Only the owner is set: the permissions come from above, so it can be written to.
        std::fs::write(deep.join("x"), "x").unwrap();
        create_dirs_with(&deep, &|_| Some("O:BA")).unwrap();
        if !crate::platform::is_elevated() {
            // The owner is applied: only an administrator may give a folder to the Administrators.
            assert!(create_dirs_with(&dir.path().join("c"), &|_| Some("O:BA")).is_err());
        }
        create_dirs(&dir.path().join("d").join("e")).unwrap();
        assert!(create_dirs(&deep.join("x")).is_err(), "a file is no folder");
    }

    #[test]
    fn the_data_folders_get_their_own_permissions() {
        let root = paths::data_dir();
        assert_eq!(rights_of(&root), SDDL);
        assert_eq!(rights_of(&paths::bin_dir()), PRIVATE_DIR);
        assert_eq!(rights_of(&root.join(paths::INSTANCE)), PRIVATE_DIR);
        assert_eq!(rights_of(&paths::logs_dir()), "O:BA");
        assert_eq!(rights_of(&paths::reports_dir()), "O:BA");
    }

    #[test]
    fn who_may_write_a_file_or_folder_counts_like_in_program_files() {
        let dir = tempfile::tempdir().unwrap();
        // What a folder in Program Files inherits, without the owner: see `TEST`.
        let like = Rules {
            sddl: "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICIIO;GA;;;CO)(A;OICI;0x1200a9;;;AC)",
            ..TEST
        };
        let folder = dir.path().join("Karasu");
        secure_dir(&folder, &like).unwrap();
        assert!(look(&folder, &like, true).unwrap());
        // The user of the test can write into the temporary folder, and owns the file.
        let file = dir.path().join("exe");
        std::fs::write(&file, "x").unwrap();
        assert!(!look(&file, &like, true).unwrap());
        assert!(!only_admins_write(&file));
        assert!(!only_admins_write(&dir.path().join("missing")));
        restrict(&OpenOptions::new().access_mode(WRITE_DAC | READ_CONTROL).open(&file).unwrap(), "D:P(A;;FA;;;BA)(A;;0x1200a9;;;BU)").unwrap();
        assert!(look(&file, &like, true).unwrap());
        assert!(!look(&file, &like, false).unwrap(), "a file is not a folder");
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
