//! The DNS suffixes of the networks this PC is on: names under them may be known only there.

use crate::targets::is_public_suffix;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// A VPN can come up at any time; asking Windows takes about a millisecond.
const MAX_AGE: Duration = Duration::from_secs(15);

/// The suffixes in use, asked for again now and then.
#[derive(Default)]
pub struct Suffixes(Mutex<Option<(Instant, Arc<Vec<String>>)>>);

impl Suffixes {
    pub fn get(&self) -> Arc<Vec<String>> {
        let mut known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, list)) = known.as_ref().filter(|(at, _)| at.elapsed() < MAX_AGE) {
            return Arc::clone(list);
        }
        let list = Arc::new(usable(read()));
        *known = Some((Instant::now(), Arc::clone(&list)));
        list
    }
}

/// The network hands these out, so one like `com` or `com.tr` must not switch Secure DNS off for
/// half of the Internet.
fn usable(raw: Vec<String>) -> Vec<String> {
    let mut list: Vec<String> = raw
        .iter()
        .map(|s| s.trim().trim_matches('.').to_ascii_lowercase())
        .filter(|s| {
            let labels: Vec<&str> = s.split('.').collect();
            labels.len() >= 2 && labels.iter().all(|l| !l.is_empty()) && !is_public_suffix(&labels)
        })
        .collect();
    list.sort();
    list.dedup();
    list
}

/// From the adapters that are up. Empty when Windows does not tell.
fn read() -> Vec<String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
    const FLAGS: u32 = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut found = Vec::new();
    let mut size: u32 = 32 * 1024;
    for _ in 0..3 {
        // Of u64, because the list needs that alignment.
        let mut buf = vec![0u64; size as usize / 8 + 1];
        let first = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: the buffer holds at least `size` bytes.
        let rc = unsafe { GetAdaptersAddresses(u32::from(AF_UNSPEC), FLAGS, std::ptr::null(), first, &mut size) };
        if rc == windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if rc != 0 {
            break;
        }
        let mut next = first;
        while !next.is_null() {
            // SAFETY: Windows filled a linked list inside `buf`, which outlives this loop; the
            // names in it are NUL-terminated.
            unsafe {
                let a = &*next;
                if a.OperStatus == IfOperStatusUp {
                    found.extend(text(a.DnsSuffix));
                    let mut more = a.FirstDnsSuffix;
                    while !more.is_null() {
                        found.extend(text((&raw const (*more).String).cast()));
                        more = (*more).Next;
                    }
                }
                next = a.Next;
            }
        }
        break;
    }
    found
}

/// # Safety
/// `p` is null or points to a NUL-terminated string.
unsafe fn text(p: *const u16) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    (n > 0).then(|| String::from_utf16_lossy(std::slice::from_raw_parts(p, n)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_suffix_cannot_cover_half_of_the_internet() {
        let raw = ["com", "com.tr", "", ".", "a..b", "home", "Corp.Example.com.", "corp.example.com", "isp.net.tr"];
        assert_eq!(usable(raw.map(str::to_owned).to_vec()), ["corp.example.com", "isp.net.tr"]);
    }

    #[test]
    fn windows_can_be_asked() {
        for s in usable(read()) {
            assert!(s.contains('.') && !s.contains(char::is_whitespace));
        }
        let s = Suffixes::default();
        assert!(Arc::ptr_eq(&s.get(), &s.get()));
    }
}
