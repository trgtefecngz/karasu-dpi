pub mod autostart;
pub mod driver;
pub mod paths;
pub mod secure;

/// The first thing every program of ours does. We run as administrator, but usually from a folder
/// any program can write to, and with environment variables any program can set.
pub fn harden() {
    use windows_sys::Win32::System::LibraryLoader::{
        SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    // The linker flag in build.rs covers only the DLLs the exe names itself. Those that Windows'
    // own DLLs ask for later would still be looked for beside the exe first.
    // SAFETY: a plain call with a documented flag.
    if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
        eprintln!("cannot restrict the DLL folders");
    }
    // Windows itself finds libraries through these, by full path, which the call above does not
    // cover: the one behind every socket is %SystemRoot%\system32\mswsock.dll.
    for (name, folder) in paths::windows_variables() {
        std::env::set_var(name, folder);
    }
    // The interface library reads these: a senseless scale ends the app at every start, and a
    // font path is opened with our rights.
    let ours: Vec<_> = std::env::vars_os()
        .map(|(name, _)| name)
        .filter(|name| {
            let name = name.to_string_lossy().to_ascii_uppercase();
            name.starts_with("SLINT_") || name.starts_with("WINIT_")
        })
        .collect();
    for name in ours {
        std::env::remove_var(name);
    }
}

/// True when the process token is elevated (running as administrator).
pub fn is_elevated() -> bool {
    use std::mem::size_of;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // SAFETY: plain Win32 calls with valid out-pointers; the token handle is closed.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// The file names of all running programs. Empty when Windows does not tell.
pub(crate) fn running_programs() -> Vec<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    let mut names = Vec::new();
    // SAFETY: all-zero is valid for this plain struct, its size is filled in as the API asks, the
    // pointers are valid for each call, and the handle is closed once.
    unsafe {
        let list = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if list == INVALID_HANDLE_VALUE {
            return names;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(list, &mut entry);
        while more != 0 {
            let name = &entry.szExeFile;
            let end = name.iter().position(|c| *c == 0).unwrap_or(name.len());
            names.push(String::from_utf16_lossy(&name[..end]));
            more = Process32NextW(list, &mut entry);
        }
        CloseHandle(list);
    }
    names
}

/// The name of the account this process runs as. From Windows itself, as are the two below: the
/// environment variables that carry these names can be missing, and any program can change them.
pub(crate) fn user_name() -> Option<String> {
    use windows_sys::Win32::System::WindowsProgramming::GetUserNameW;
    let mut buf = [0u16; 257];
    let mut len = buf.len() as u32;
    // SAFETY: a buffer with its length, which is set to what was written, the NUL included.
    let ok = unsafe { GetUserNameW(buf.as_mut_ptr(), &mut len) } != 0;
    ok.then(|| String::from_utf16_lossy(&buf[..(len as usize).saturating_sub(1)]))
}

/// What this PC is called: its NetBIOS name and its DNS host name, which can differ.
pub(crate) fn computer_names() -> Vec<String> {
    use windows_sys::Win32::System::SystemInformation::{
        ComputerNameDnsHostname, ComputerNameNetBIOS, GetComputerNameExW,
    };
    [ComputerNameNetBIOS, ComputerNameDnsHostname]
        .into_iter()
        .filter_map(|kind| {
            let mut buf = [0u16; 256];
            let mut len = buf.len() as u32;
            // SAFETY: a buffer with its length, which is set to what was written.
            let ok = unsafe { GetComputerNameExW(kind, buf.as_mut_ptr(), &mut len) } != 0;
            ok.then(|| String::from_utf16_lossy(&buf[..len as usize]))
        })
        .collect()
}

/// The name of this account's profile folder, which can differ from the user's name. From the
/// list Windows keeps by the SID of the process token.
pub(crate) fn profile_folder() -> Option<String> {
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
    };
    let sid = secure::current_user_sid().ok()?;
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(Some(0)).collect() };
    let key = wide(&format!(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"
    ));
    let value = wide("ProfileImagePath");
    let mut buf = [0u16; 512];
    let mut size = std::mem::size_of_val(&buf) as u32;
    // SAFETY: NUL-terminated names, and a buffer with its size in bytes. Nothing is expanded, so
    // no variable of the environment takes part.
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if r != 0 {
        return None;
    }
    let len = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    let path = String::from_utf16_lossy(&buf[..len]);
    let name = path.trim_end_matches('\\').rsplit('\\').next()?;
    (!name.is_empty()).then(|| name.to_owned())
}

/// A value of `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, which only administrators can
/// change. Numbers come back as text.
fn windows_info(name: &str) -> Option<String> {
    use windows_sys::core::w;
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, REG_DWORD, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
    };
    let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut buf = [0u16; 128];
    let mut size = std::mem::size_of_val(&buf) as u32;
    let mut kind = 0;
    // SAFETY: NUL-terminated names, and a buffer with its size in bytes.
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"),
            name.as_ptr(),
            RRF_RT_REG_SZ | RRF_RT_REG_DWORD,
            &mut kind,
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if r != 0 {
        return None;
    }
    if kind == REG_DWORD {
        return Some((u32::from(buf[0]) | u32::from(buf[1]) << 16).to_string());
    }
    let len = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

/// The Windows build number, 0 when it cannot be read.
pub fn windows_build() -> u32 {
    windows_info("CurrentBuildNumber")
        .and_then(|b| b.parse().ok())
        .unwrap_or(0)
}

/// For the diagnostics report, for example `Windows 11 25H2, build 26200.1234, Core`.
pub fn windows_version() -> String {
    let get = |name| windows_info(name).unwrap_or_else(|| "?".to_owned());
    let build = windows_build();
    format!(
        "Windows {} {}, build {build}.{}, {}",
        // Windows 11 still calls itself 10 in the registry.
        if build >= 22000 { "11" } else { "10" },
        get("DisplayVersion"),
        get("UBR"),
        get("EditionID"),
    )
}

#[cfg(test)]
mod tests {
    /// DLLs of Windows that are loaded late, by name. Copies of them lie beside the exe.
    const PLANTED: [&str; 7] =
        ["version.dll", "cryptbase.dll", "cryptsp.dll", "msasn1.dll", "profapi.dll", "uxtheme.dll", "dwmapi.dll"];

    /// Runs in a copy of this exe, see below. Prints every DLL that came from beside the exe.
    #[test]
    #[ignore = "started by a_dll_beside_the_exe_is_not_loaded"]
    fn planted_child() {
        use windows_sys::Win32::System::LibraryLoader::{GetModuleFileNameW, LoadLibraryA, LoadLibraryW};
        for name in PLANTED {
            let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
            // SAFETY: a NUL-terminated name.
            if !unsafe { windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(wide.as_ptr()) }.is_null() {
                println!("BEFORE MAIN {name}");
            }
        }
        let harden = std::env::var_os("KARASU_TEST_HARDEN").is_some();
        if harden {
            super::harden();
            assert!(std::env::var_os("SLINT_SCALE_FACTOR").is_none());
        }
        // What the app does with Windows' help: HTTPS, and its own driver library by full path.
        let _ = crate::dns::doh::DohClient::new(&crate::config::DnsChoice::Cloudflare).unwrap();
        let dir = tempfile::tempdir().unwrap();
        super::driver::extract_and_load(dir.path()).unwrap();
        // SAFETY: NUL-terminated names and a buffer with its length.
        unsafe {
            let ours = LoadLibraryA(c"WinDivert.dll".as_ptr().cast());
            assert!(!ours.is_null(), "the delay-loaded driver library is found by its name");
            for name in PLANTED {
                let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
                let module = LoadLibraryW(wide.as_ptr());
                assert!(!module.is_null(), "{name}");
                let mut path = [0u16; 1024];
                let n = GetModuleFileNameW(module, path.as_mut_ptr(), path.len() as u32) as usize;
                let path = std::path::PathBuf::from(String::from_utf16_lossy(&path[..n]));
                if path.parent() == std::env::current_exe().unwrap().parent() {
                    println!("PLANTED {name}");
                }
            }
        }
        // The folder of the library that is still loaded cannot be deleted.
        std::mem::forget(dir);
    }

    #[test]
    fn a_dll_beside_the_exe_is_not_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("app.exe");
        std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
        for name in PLANTED {
            std::fs::copy(super::paths::system_dir().join(name), dir.path().join(name)).unwrap();
        }
        let run = |harden: bool| {
            let temp = dir.path().join(if harden { "a" } else { "b" });
            std::fs::create_dir(&temp).unwrap();
            let mut c = std::process::Command::new(&exe);
            c.args(["--exact", "platform::tests::planted_child", "--ignored", "--nocapture"])
                .env("TEMP", &temp)
                .env("TMP", &temp)
                .env("SLINT_SCALE_FACTOR", "inf");
            if harden {
                c.env("KARASU_TEST_HARDEN", "1");
            }
            let out = c.output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            eprintln!("harden={harden}: {:?}", text.lines().filter(|l| l.contains("PLANTED") || l.contains("BEFORE")).collect::<Vec<_>>());
            assert!(out.status.success(), "{text}{}", String::from_utf8_lossy(&out.stderr));
            text.lines().filter_map(|l| l.split_once("PLANTED ")).map(|(_, n)| n.to_owned()).collect::<Vec<_>>()
        };
        // Without it they are taken, so the test does see them.
        assert!(!run(false).is_empty());
        assert_eq!(run(true), [""; 0]);
    }

    /// Runs in a copy of this exe, see below. Prints where Windows' network library came from.
    #[test]
    #[ignore = "started by a_false_windows_folder_is_not_believed"]
    fn false_folder_child() {
        use windows_sys::Win32::System::LibraryLoader::{GetModuleFileNameW, GetModuleHandleW};
        if std::env::var_os("KARASU_TEST_HARDEN").is_some() {
            super::harden();
        }
        // Windows finds the library behind a socket through %SystemRoot%.
        let _socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut path = [0u16; 1024];
        // SAFETY: a NUL-terminated name and a buffer with its length.
        let n = unsafe {
            let module = GetModuleHandleW(windows_sys::core::w!("mswsock.dll"));
            assert!(!module.is_null(), "a socket no longer loads mswsock.dll");
            GetModuleFileNameW(module, path.as_mut_ptr(), path.len() as u32) as usize
        };
        println!("LOADED {}", String::from_utf16_lossy(&path[..n]));
        for name in super::paths::windows_variables().map(|(name, _)| name) {
            println!("VAR {name}={}", std::env::var(name).unwrap_or_default());
        }
    }

    /// Any program can set these variables for the next start of ours, which has more rights.
    #[test]
    fn a_false_windows_folder_is_not_believed() {
        let dir = tempfile::tempdir().unwrap();
        let system = dir.path().join("system32");
        std::fs::create_dir(&system).unwrap();
        std::fs::copy(super::paths::system_dir().join("mswsock.dll"), system.join("mswsock.dll")).unwrap();
        let false_folder = dir.path().to_string_lossy().to_lowercase();
        let run = |harden: bool| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            c.args(["--exact", "platform::tests::false_folder_child", "--ignored", "--nocapture"]);
            for name in super::paths::windows_variables().map(|(name, _)| name) {
                c.env(name, dir.path());
            }
            if harden {
                c.env("KARASU_TEST_HARDEN", "1");
            }
            let out = c.output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            assert!(out.status.success(), "{text}{}", String::from_utf8_lossy(&out.stderr));
            assert!(text.contains("LOADED "), "{text}");
            text.to_lowercase()
        };
        // Without it the false one is taken, so the test does see it.
        let before = run(false);
        assert!(before.lines().any(|l| l.contains("loaded ") && l.contains(&false_folder)), "{before}");
        let after = run(true);
        assert!(!after.contains(&false_folder), "{after}");
    }

    #[test]
    fn the_names_of_this_pc_and_user_are_read() {
        assert!(super::user_name().is_some_and(|n| !n.is_empty() && !n.contains('\0')));
        let computers = super::computer_names();
        assert_eq!(computers.len(), 2);
        assert!(computers.iter().all(|n| !n.is_empty() && !n.contains('\0')), "{computers:?}");
        let folder = super::profile_folder().unwrap();
        assert!(!folder.contains(['\\', '%', '\0']), "{folder}");
    }

    #[test]
    fn windows_version_is_read() {
        let v = super::windows_version();
        assert!(super::windows_build() >= 10240, "{v}");
        assert!(!v.contains('?'), "{v}");
    }

    #[test]
    fn this_program_is_among_the_running_ones() {
        let me = std::env::current_exe().unwrap();
        let me = me.file_name().unwrap().to_string_lossy().into_owned();
        assert!(super::running_programs().contains(&me));
    }
}
