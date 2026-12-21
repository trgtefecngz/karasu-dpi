pub mod breaker;
pub mod doh;
pub mod intercept;

/// Most names [`warm_names`] returns.
pub const WARM_MAX: usize = 16;

/// The host names worth resolving once through the DNS interceptor after it starts, so the
/// engine knows the target IPs before the first connection: plain dotted names from the target
/// list (no empty entries, no leading dot, no IP literals), without duplicates, at most
/// [`WARM_MAX`], in list order.
pub fn warm_names(targets: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in targets {
        let n = t.trim().trim_start_matches('.').to_ascii_lowercase();
        let ok = n.contains('.')
            && n.len() <= 253
            && n.parse::<std::net::IpAddr>().is_err()
            && n.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if ok && !out.contains(&n) {
            out.push(n);
            if out.len() == WARM_MAX {
                break;
            }
        }
    }
    out
}

/// Flush the Windows DNS client cache (`DnsFlushResolverCache` from dnsapi.dll), best effort:
/// a name that is cached never reaches the DNS interceptor, so its IP would stay unknown to the
/// engine until the cache entry expires. Loaded from System32 only. Returns whether it ran.
pub fn flush_resolver_cache() -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    let name: Vec<u16> = std::ffi::OsStr::new("dnsapi.dll")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: NUL-terminated UTF-16 name; the module stays loaded (dnsapi is always loaded by
    // the DNS client anyway). The looked-up function is `BOOL DnsFlushResolverCache(void)`.
    unsafe {
        let h = LoadLibraryExW(
            name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if h.is_null() {
            tracing::warn!("cannot load dnsapi.dll, DNS cache not flushed");
            return false;
        }
        let Some(f) = GetProcAddress(h, c"DnsFlushResolverCache".as_ptr().cast()) else {
            tracing::warn!("DnsFlushResolverCache not found, DNS cache not flushed");
            return false;
        };
        let f: unsafe extern "system" fn() -> i32 = std::mem::transmute(f);
        let ok = f() != 0;
        if ok {
            tracing::info!("flushed the Windows DNS cache");
        } else {
            tracing::warn!("DnsFlushResolverCache failed");
        }
        ok
    }
}

#[cfg(test)]
mod warm_tests {
    use super::*;

    #[test]
    fn warm_names_keeps_plain_names_only() {
        let t: Vec<String> = [
            "Discord.com",
            ".discord.gg",
            "discord.com",
            "1.2.3.4",
            "::1",
            "localhost",
            "",
            "bad name.com",
            "cdn.discordapp.com",
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            warm_names(&t),
            vec!["discord.com", "discord.gg", "cdn.discordapp.com"]
        );
        let many: Vec<String> = (0..50).map(|i| format!("h{i}.example.com")).collect();
        assert_eq!(warm_names(&many).len(), WARM_MAX);
    }

    #[test]
    fn flush_does_not_panic() {
        // Works or not depending on the machine; it must only never crash.
        let _ = flush_resolver_cache();
    }
}
