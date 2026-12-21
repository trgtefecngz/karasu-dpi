//! HTTP/1.x request helpers. All indexing is bounds-checked.

const METHODS: [&[u8]; 9] = [
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

/// Locates the `Host` header value in an HTTP/1.x request: returns `(offset, len)` of the
/// value bytes (leading spaces and trailing whitespace excluded). Returns `None` when the
/// payload is not a request or has no complete Host line.
pub fn find_host(payload: &[u8]) -> Option<(usize, usize)> {
    if !METHODS.iter().any(|m| payload.starts_with(m)) {
        return None;
    }
    let mut pos = 0usize;
    loop {
        let rest = payload.get(pos..)?;
        let nl = rest.iter().position(|&b| b == b'\n')?;
        let line_end = pos.checked_add(nl)?;
        let line = payload.get(pos..line_end)?;
        let next = line_end.checked_add(1)?;
        if pos != 0 {
            let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
            if trimmed.is_empty() {
                return None; // end of headers, no Host
            }
            if trimmed.len() >= 5 && trimmed.get(..5)?.eq_ignore_ascii_case(b"host:") {
                let mut start = 5usize;
                while matches!(trimmed.get(start), Some(b' ' | b'\t')) {
                    start = start.checked_add(1)?;
                }
                let mut end = trimmed.len();
                while end > start && matches!(trimmed.get(end.checked_sub(1)?), Some(b' ' | b'\t'))
                {
                    end -= 1;
                }
                if end == start {
                    return None;
                }
                let off = pos.checked_add(start)?;
                return Some((off, end - start));
            }
        }
        pos = next;
    }
}

/// Rewrites `Host:` to `hoSt:` and removes the whitespace after the colon.
/// The result is shorter than the input only by the removed spaces; headers stay valid.
pub fn mangle_host(payload: &[u8]) -> Option<Vec<u8>> {
    let (val_off, _) = find_host(payload)?;
    // Header name starts at the beginning of the line containing the value.
    let head = payload.get(..val_off)?;
    let line_start = head.iter().rposition(|&b| b == b'\n').map(|i| i + 1)?;
    let name = payload.get(line_start..line_start.checked_add(5)?)?;
    if !name.eq_ignore_ascii_case(b"host:") {
        return None;
    }
    let mut out = Vec::with_capacity(payload.len());
    out.extend_from_slice(payload.get(..line_start)?);
    out.extend_from_slice(b"hoSt:");
    out.extend_from_slice(payload.get(val_off..)?);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_host_mangled() {
        let req = b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let out = mangle_host(req).unwrap();
        assert_eq!(out, b"GET / HTTP/1.1\r\nhoSt:a.com\r\n\r\n");
    }

    #[test]
    fn http_find_host_range() {
        let req = b"GET / HTTP/1.1\r\nAccept: */*\r\nhost:   a.com  \r\n\r\n";
        let (o, l) = find_host(req).unwrap();
        assert_eq!(&req[o..o + l], b"a.com");
    }

    #[test]
    fn http_non_request_is_none() {
        assert!(find_host(b"\x16\x03\x01\x00\x05hello").is_none());
        assert!(mangle_host(b"GET / HTTP/1.1\r\n\r\n").is_none());
        assert!(find_host(b"GET / HTTP/1.1\r\nHost: a.com").is_none());
    }
}
