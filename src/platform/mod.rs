pub mod autostart;
pub mod driver;
pub mod paths;
pub mod secure;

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
    #[test]
    fn windows_version_is_read() {
        let v = super::windows_version();
        assert!(super::windows_build() >= 10240, "{v}");
        assert!(!v.contains('?'), "{v}");
    }
}
