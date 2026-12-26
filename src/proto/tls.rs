//! TLS ClientHello parsing (SNI lookup), split-point selection and decoy hello construction.
//! Hand-rolled and bounds-checked: every read goes through `get()` / checked arithmetic.

/// Location of the SNI host name inside a payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniInfo {
    pub host: String,
    pub offset: usize,
    pub len: usize,
}

/// Where to cut a ClientHello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitAt {
    /// Cut after the first `n` bytes.
    First(usize),
    /// Cut inside the SNI host name, see [`name_cut`].
    MidSni,
    /// Cut right before the SNI host name.
    BeforeSni,
}

/// Bounds-checked big-endian cursor.
struct Cur<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cur<'a> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.buf.get(self.pos)?;
        self.pos = self.pos.checked_add(1)?;
        Some(v)
    }
    fn u16(&mut self) -> Option<usize> {
        let hi = usize::from(self.u8()?);
        let lo = usize::from(self.u8()?);
        Some(hi << 8 | lo)
    }
    fn u24(&mut self) -> Option<usize> {
        let hi = usize::from(self.u8()?);
        Some(hi << 16 | self.u16()?)
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        let end = self.pos.checked_add(n)?;
        if end > self.buf.len() {
            return None;
        }
        self.pos = end;
        Some(())
    }
}

/// Result of looking for the SNI in the first TCP segment of a (possibly multi-segment) hello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniLookup {
    /// The whole server_name entry lies inside the given bytes.
    Found(SniInfo),
    /// A ClientHello start whose bytes run out before the SNI is complete (it is in a later
    /// segment or straddles the boundary).
    NotInSegment,
    /// Not the start of a TLS ClientHello (or structurally invalid).
    NotHello,
}

/// Like [`find_sni`], but accepts a first segment whose TLS record is longer than the bytes
/// present: the ClientHello is walked as far as the bytes go.
pub fn find_sni_partial(payload: &[u8]) -> SniLookup {
    match walk_sni(payload) {
        Ok(info) => SniLookup::Found(info),
        Err(Fail::Short) => SniLookup::NotInSegment,
        Err(Fail::Bad) => SniLookup::NotHello,
    }
}

enum Fail {
    /// Ran out of bytes while the hello continues in a later segment.
    Short,
    /// Not a ClientHello / malformed.
    Bad,
}

fn walk_sni(payload: &[u8]) -> Result<SniInfo, Fail> {
    let bad = || Fail::Bad;
    let mut c = Cur {
        buf: payload,
        pos: 0,
    };
    if c.u8().ok_or_else(bad)? != 0x16 || c.u8().ok_or_else(bad)? != 0x03 {
        return Err(Fail::Bad);
    }
    c.u8().ok_or_else(bad)?; // minor version
    let rec_len = c.u16().ok_or_else(bad)?;
    let rec_end = c.pos.checked_add(rec_len).ok_or_else(bad)?;
    if c.u8().ok_or_else(bad)? != 0x01 {
        return Err(Fail::Bad);
    }
    let hs_len = c.u24().ok_or_else(bad)?;
    let hs_end = c.pos.checked_add(hs_len).ok_or_else(bad)?;
    if hs_end > rec_end {
        return Err(Fail::Bad);
    }
    // Only the bytes of the hello present in this payload can be read; running out of them is
    // `Short` when the hello continues in a later segment.
    let short = hs_end > payload.len();
    let oob = move || if short { Fail::Short } else { Fail::Bad };
    let mut c = Cur {
        buf: payload.get(..hs_end.min(payload.len())).ok_or_else(bad)?,
        pos: c.pos,
    };
    c.skip(2).ok_or_else(oob)?; // client version
    c.skip(32).ok_or_else(oob)?; // random
    let sid = usize::from(c.u8().ok_or_else(oob)?);
    c.skip(sid).ok_or_else(oob)?;
    let cs = c.u16().ok_or_else(oob)?;
    c.skip(cs).ok_or_else(oob)?;
    let comp = usize::from(c.u8().ok_or_else(oob)?);
    c.skip(comp).ok_or_else(oob)?;
    let ext_total = c.u16().ok_or_else(oob)?;
    let ext_end = c.pos.checked_add(ext_total).ok_or_else(bad)?;
    if ext_end > hs_end {
        return Err(Fail::Bad);
    }
    while c.pos < ext_end {
        let ty = c.u16().ok_or_else(oob)?;
        let len = c.u16().ok_or_else(oob)?;
        let body_end = c.pos.checked_add(len).ok_or_else(bad)?;
        if body_end > ext_end {
            return Err(Fail::Bad);
        }
        if ty == 0 {
            let list_len = c.u16().ok_or_else(oob)?;
            let list_end = c.pos.checked_add(list_len).ok_or_else(bad)?;
            if list_end > body_end {
                return Err(Fail::Bad);
            }
            while c.pos < list_end {
                let name_type = c.u8().ok_or_else(oob)?;
                let name_len = c.u16().ok_or_else(oob)?;
                let name_end = c.pos.checked_add(name_len).ok_or_else(bad)?;
                if name_end > list_end {
                    return Err(Fail::Bad);
                }
                if name_type == 0 {
                    let raw = c.buf.get(c.pos..name_end).ok_or_else(oob)?;
                    if raw.is_empty() {
                        return Err(Fail::Bad);
                    }
                    let host = std::str::from_utf8(raw).map_err(|_| Fail::Bad)?;
                    return Ok(SniInfo {
                        host: host.to_string(),
                        offset: c.pos,
                        len: name_len,
                    });
                }
                c.skip(name_len).ok_or_else(oob)?;
            }
            return Err(Fail::Bad);
        }
        c.skip(len).ok_or_else(oob)?;
    }
    Err(Fail::Bad)
}

/// Parses a complete TLS record carrying a ClientHello and returns the SNI host.
/// Returns `None` for anything incomplete, invalid or without a host_name SNI entry.
pub fn find_sni(payload: &[u8]) -> Option<SniInfo> {
    let rec_len = usize::from(*payload.get(3)?) << 8 | usize::from(*payload.get(4)?);
    let rec_end = rec_len.checked_add(5)?;
    match find_sni_partial(payload.get(..rec_end)?) {
        SniLookup::Found(s) => Some(s),
        _ => None,
    }
}

/// True when the payload starts with a TLS handshake record containing a ClientHello
/// (the record may be partial; only the first handshake bytes are inspected).
pub fn is_client_hello(payload: &[u8]) -> bool {
    matches!(
        (payload.first(), payload.get(1), payload.get(5)),
        (Some(0x16), Some(0x03), Some(0x01))
    )
}

/// True for a payload of 1 to 8 bytes that can be the start of a ClientHello record: too short for
/// [`is_client_hello`] (which needs 6 bytes) or for a parse (9 bytes). Every byte present must
/// fit a handshake record header (`16 03 minor len len`) and a ClientHello type (`01`).
pub fn is_hello_prefix(payload: &[u8]) -> bool {
    if payload.is_empty() || payload.len() >= 9 {
        return false;
    }
    const HEAD: [Option<u8>; 6] = [Some(0x16), Some(0x03), None, None, None, Some(0x01)];
    payload
        .iter()
        .zip(HEAD)
        .all(|(b, want)| want.is_none_or(|w| *b == w))
        && payload.get(2).is_none_or(|m| *m <= 0x04)
}

/// Where to cut the host name `host`: in the middle of its registered domain (`discord.gg` in
/// `gateway-us-east1-b.discord.gg`). The middle of the whole name would leave the domain, which is
/// what a DPI looks for, in one piece.
pub fn name_cut(host: &str) -> usize {
    let end = host.trim_end_matches('.').len();
    let name = &host[..end];
    let mut dots = name.rmatch_indices('.').map(|(i, _)| i + 1);
    let labels: Vec<&str> = name.rsplitn(3, '.').collect();
    let two = labels.len() >= 2
        && crate::targets::is_public_suffix(&[labels[1], labels[0]].map(str::to_ascii_lowercase).each_ref().map(String::as_str));
    let start = dots.nth(if two { 2 } else { 1 }).unwrap_or(0);
    start + (end - start) / 2
}

/// Sorted cut offsets, each strictly inside `1..payload.len()`.
pub fn split_points(payload: &[u8], sni: &SniInfo, mode: SplitAt) -> Vec<usize> {
    let total = payload.len();
    let cut = match mode {
        SplitAt::First(n) => Some(n),
        SplitAt::BeforeSni => Some(sni.offset),
        SplitAt::MidSni => {
            if sni.len >= 2 {
                sni.offset.checked_add(name_cut(&sni.host))
            } else {
                None
            }
        }
    };
    let mut v: Vec<usize> = cut.into_iter().filter(|&p| p >= 1 && p < total).collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// An allowed host name of exactly `len` characters; `None` for fewer than 4.
pub fn allowed_name(len: usize) -> Option<String> {
    const END: &str = ".www.w3.org";
    let fill = |n: usize| -> String {
        // Labels of at most 50 characters, none of them empty.
        (0..n).map(|i| if i % 50 == 49 && i + 1 < n { '.' } else { (b'a' + (i % 23) as u8) as char }).collect()
    };
    match len {
        0..=3 => None,
        4 => Some(format!("{}.de", fill(1))),
        10 => Some(END[1..].to_owned()),
        n if n > END.len() => Some(fill(n - END.len()) + END),
        n => Some(fill(n - 4) + ".org"),
    }
}

/// The client's own hello (`hello`, from its record header on; it may be cut off behind the name)
/// with an allowed name of the same length and other random, session and key share values. Same
/// length, same extensions in the same order. The same hello gives the same copy, so a repeat gets
/// the same decoy. `None` when there is no allowed name of that length.
pub fn copy_with_other_name(hello: &[u8], sni: &SniInfo) -> Option<Vec<u8>> {
    let name = allowed_name(sni.len)?;
    let mut out = hello.to_vec();
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    for b in hello.get(11..43)? {
        x = (x ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01B3).rotate_left(23);
    }
    let mut noise = |part: &mut [u8]| {
        for b in part {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x >> 24) as u8;
        }
    };
    noise(out.get_mut(11..43)?);
    let mut c = Cur { buf: hello, pos: 43 };
    // The parts that are there; a hello that goes on in a later segment ends the walk early.
    let mut walk = || -> Option<()> {
        let sid = usize::from(c.u8()?);
        noise(out.get_mut(c.pos..c.pos.checked_add(sid)?)?);
        c.skip(sid)?;
        let ciphers = c.u16()?;
        c.skip(ciphers)?;
        let compression = usize::from(c.u8()?);
        c.skip(compression)?;
        c.u16()?;
        loop {
            let (kind, len) = (c.u16()?, c.u16()?);
            let end = c.pos.checked_add(len)?;
            if kind == 0x0033 {
                c.u16()?;
                while c.pos < end {
                    c.u16()?; // group
                    let key = c.u16()?;
                    let to = c.pos.checked_add(key)?.min(end).min(hello.len());
                    noise(out.get_mut(c.pos..to)?);
                    c.skip(key)?;
                }
            }
            c.pos = end;
        }
    };
    let _ = walk();
    out.get_mut(sni.offset..sni.offset.checked_add(sni.len)?)?.copy_from_slice(name.as_bytes());
    Some(out)
}

fn put_u16(out: &mut Vec<u8>, v: usize) {
    out.extend_from_slice(&(v as u16).to_be_bytes());
}

fn ext(out: &mut Vec<u8>, ty: u16, body: &[u8]) {
    out.extend_from_slice(&ty.to_be_bytes());
    put_u16(out, body.len());
    out.extend_from_slice(body);
}

/// Builds a plausible TLS 1.3-capable ClientHello for `host` (deterministic bytes).
pub fn fake_client_hello(fake_host: &str) -> Vec<u8> {
    // Host names longer than the u16 fields allow are clipped; keeps the output well formed.
    let host = fake_host
        .as_bytes()
        .get(..fake_host.len().min(255))
        .unwrap_or(b"");
    let mut exts = Vec::new();
    // server_name
    let mut sn = Vec::new();
    put_u16(&mut sn, host.len() + 3);
    sn.push(0);
    put_u16(&mut sn, host.len());
    sn.extend_from_slice(host);
    ext(&mut exts, 0x0000, &sn);
    ext(&mut exts, 0x0017, &[]); // extended_master_secret
    ext(&mut exts, 0xff01, &[0]); // renegotiation_info
    ext(
        &mut exts,
        0x000a,
        &[0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19],
    ); // groups
    ext(&mut exts, 0x000b, &[0x01, 0x00]); // ec_point_formats
    ext(&mut exts, 0x0023, &[]); // session_ticket
    ext(&mut exts, 0x0010, b"\x00\x0c\x02h2\x08http/1.1"); // ALPN
    ext(
        &mut exts,
        0x000d,
        &[0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03],
    ); // signature_algorithms
    ext(&mut exts, 0x002b, &[0x04, 0x03, 0x04, 0x03, 0x03]); // supported_versions
    let mut ks = vec![0x00, 0x24, 0x00, 0x1d, 0x00, 0x20];
    ks.extend((0u8..32).map(|i| i.wrapping_mul(7).wrapping_add(11))); // key_share stub
    ext(&mut exts, 0x0033, &ks);

    let ciphers: [u16; 8] = [
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0x009c,
    ];
    let mut body = vec![0x03, 0x03];
    body.extend((0u8..32).map(|i| i.wrapping_mul(13).wrapping_add(5))); // random
    body.push(0); // empty session id
    put_u16(&mut body, ciphers.len() * 2);
    for c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // compression: null
    put_u16(&mut body, exts.len());
    body.extend_from_slice(&exts);

    let mut hs = vec![0x01, 0x00];
    put_u16(&mut hs, body.len());
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 0x03, 0x01];
    put_u16(&mut rec, hs.len());
    rec.extend_from_slice(&hs);
    rec
}

/// Size of the padding extension body in [`probe_client_hello`]. It sits before server_name so
/// the host name starts past the first 1460-byte TCP segment, as in a browser hello whose name
/// lies in the second segment.
const PROBE_PAD: usize = 1470;

/// A valid TLS 1.3 / 1.2 ClientHello of about 1.7 KB for `host`, for the large-hello probe.
/// The padding extension (RFC 7685) comes before server_name, so the name starts past byte
/// 1460. `random` and `session_id` are 32 bytes each and `x25519_pub` is a real X25519 public
/// key (the caller makes them), so an ordinary server answers with a ServerHello, a
/// HelloRetryRequest or an alert.
pub fn probe_client_hello(
    host: &str,
    random: &[u8; 32],
    session_id: &[u8; 32],
    x25519_pub: &[u8; 32],
) -> Vec<u8> {
    padded_hello(host, PROBE_PAD, random, session_id, x25519_pub)
}

/// The same without the padding: it fits one TCP segment, and the name begins behind byte 100.
pub fn short_client_hello(
    host: &str,
    random: &[u8; 32],
    session_id: &[u8; 32],
    x25519_pub: &[u8; 32],
) -> Vec<u8> {
    padded_hello(host, 0, random, session_id, x25519_pub)
}

fn padded_hello(host: &str, pad: usize, random: &[u8; 32], session_id: &[u8; 32], x25519_pub: &[u8; 32]) -> Vec<u8> {
    let host = host.as_bytes().get(..host.len().min(255)).unwrap_or(b"");
    let mut exts = Vec::new();
    if pad > 0 {
        ext(&mut exts, 0x0015, &vec![0u8; pad]); // padding, before the name
    }
    let mut sn = Vec::new();
    put_u16(&mut sn, host.len() + 3);
    sn.push(0);
    put_u16(&mut sn, host.len());
    sn.extend_from_slice(host);
    ext(&mut exts, 0x0000, &sn);
    ext(
        &mut exts,
        0x000a,
        &[0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18],
    ); // groups: x25519, secp256r1, secp384r1
    ext(&mut exts, 0x000b, &[0x01, 0x00]); // ec_point_formats
    ext(
        &mut exts,
        0x000d,
        &[
            0x00, 0x0a, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05,
        ],
    ); // signature_algorithms
    ext(&mut exts, 0x0010, b"\x00\x0c\x02h2\x08http/1.1"); // ALPN
    ext(&mut exts, 0x002b, &[0x04, 0x03, 0x04, 0x03, 0x03]); // supported_versions
    ext(&mut exts, 0x002d, &[0x01, 0x01]); // psk_key_exchange_modes
    let mut ks = vec![0x00, 0x24, 0x00, 0x1d, 0x00, 0x20];
    ks.extend_from_slice(x25519_pub);
    ext(&mut exts, 0x0033, &ks); // key_share: one X25519 share

    let ciphers: [u16; 8] = [
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0x009c,
    ];
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(random);
    body.push(32);
    body.extend_from_slice(session_id);
    put_u16(&mut body, ciphers.len() * 2);
    for c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // compression: null
    put_u16(&mut body, exts.len());
    body.extend_from_slice(&exts);

    let mut hs = vec![0x01, 0x00];
    put_u16(&mut hs, body.len());
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 0x03, 0x01];
    put_u16(&mut rec, hs.len());
    rec.extend_from_slice(&hs);
    rec
}

/// `hello` (one whole record) as two TLS records, cut in the middle of the domain. `None` when it
/// holds no name.
pub fn in_two_records(hello: &[u8]) -> Option<Vec<u8>> {
    let sni = find_sni(hello)?;
    let cut = sni.offset + name_cut(&sni.host);
    let (first, second) = (hello.get(5..cut)?, hello.get(cut..)?);
    let mut two = Vec::with_capacity(hello.len() + 5);
    for part in [first, second] {
        two.extend_from_slice(&hello[..3]);
        put_u16(&mut two, part.len());
        two.extend_from_slice(part);
    }
    Some(two)
}

/// Test helper: ~1.8 KB Chrome-like ClientHello with a 1216-byte X25519MLKEM768 key share.
/// `sni_first` puts server_name before the key_share, otherwise after it. `pre_pad` is the total
/// size of a padding extension placed right before the SNI (0 = none, otherwise >= 4).
#[cfg(test)]
pub(crate) fn big_hello(host: &str, sni_first: bool, pre_pad: usize) -> Vec<u8> {
    let mut sn = Vec::new();
    put_u16(&mut sn, host.len() + 3);
    sn.push(0);
    put_u16(&mut sn, host.len());
    sn.extend_from_slice(host.as_bytes());
    let mut sni = Vec::new();
    ext(&mut sni, 0x0000, &sn);

    let mut ks_list = Vec::new();
    ks_list.extend_from_slice(&[0x11, 0xec]);
    put_u16(&mut ks_list, 1216);
    ks_list.extend((0..1216usize).map(|i| (i * 7 + 3) as u8));
    ks_list.extend_from_slice(&[0x00, 0x1d, 0x00, 0x20]);
    ks_list.extend((0u8..32).map(|i| i.wrapping_mul(5)));
    let mut ks = Vec::new();
    put_u16(&mut ks, ks_list.len());
    ks.extend_from_slice(&ks_list);

    let mut x = Vec::new();
    ext(&mut x, 0x0a0a, &[0]);
    if sni_first {
        x.extend_from_slice(&sni);
    }
    ext(&mut x, 0x0033, &ks);
    if pre_pad >= 4 {
        ext(&mut x, 0x0015, &vec![0u8; pre_pad - 4]);
    }
    if !sni_first {
        x.extend_from_slice(&sni);
    }
    ext(&mut x, 0x002b, &[0x04, 0x03, 0x04, 0x03, 0x03]);
    ext(&mut x, 0x0015, &[0u8; 500]); // trailing padding

    let mut b = vec![0x03, 0x03];
    b.extend((0u8..32).map(|i| i ^ 0x33));
    b.push(32);
    b.extend((0u8..32).map(|i| i.wrapping_mul(3)));
    put_u16(&mut b, 4);
    b.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]);
    b.extend_from_slice(&[1, 0]);
    put_u16(&mut b, x.len());
    b.extend_from_slice(&x);
    let mut hs = vec![1, 0];
    put_u16(&mut hs, b.len());
    hs.extend_from_slice(&b);
    let mut r = vec![0x16, 0x03, 0x01];
    put_u16(&mut r, hs.len());
    r.extend_from_slice(&hs);
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::http::find_host;

    const FIXTURE_HEX: &str = include_str!("fixtures/discord_client_hello.hex");

    fn unhex(s: &str) -> Vec<u8> {
        let clean: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
        clean
            .chunks(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    /// Hand-built Chrome-like ClientHello for discord.com: GREASE, session id, many ciphers,
    /// SNI placed after several other extensions (not at a trivial offset).
    fn build_discord_hello() -> Vec<u8> {
        fn e(out: &mut Vec<u8>, ty: u16, body: &[u8]) {
            out.extend_from_slice(&ty.to_be_bytes());
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
            out.extend_from_slice(body);
        }
        let host = b"discord.com";
        let mut x = Vec::new();
        e(&mut x, 0x0a0a, &[0]); // GREASE
        e(&mut x, 0x0017, &[]);
        e(&mut x, 0x0023, &[]);
        e(&mut x, 0xff01, &[0]);
        e(&mut x, 0x000b, &[1, 0]);
        let mut sn = Vec::new();
        sn.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        sn.push(0);
        sn.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sn.extend_from_slice(host);
        e(&mut x, 0x0000, &sn);
        e(&mut x, 0x0010, b"\x00\x0c\x02h2\x08http/1.1");
        e(&mut x, 0x002b, &[0x06, 0x0a, 0x0a, 0x03, 0x04, 0x03, 0x03]);
        e(&mut x, 0x0015, &[0u8; 40]); // padding
        let mut b = vec![0x03, 0x03];
        b.extend((0u8..32).map(|i| i ^ 0x5a));
        b.push(32);
        b.extend((0u8..32).map(|i| i.wrapping_mul(3)));
        let ciphers: [u16; 6] = [0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f];
        b.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
        for c in ciphers {
            b.extend_from_slice(&c.to_be_bytes());
        }
        b.extend_from_slice(&[1, 0]);
        b.extend_from_slice(&(x.len() as u16).to_be_bytes());
        b.extend_from_slice(&x);
        let mut hs = vec![1, 0];
        hs.extend_from_slice(&(b.len() as u16).to_be_bytes());
        hs.extend_from_slice(&b);
        let mut r = vec![0x16, 0x03, 0x01];
        r.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        r.extend_from_slice(&hs);
        r
    }

    fn fixture() -> Vec<u8> {
        unhex(FIXTURE_HEX)
    }

    #[test]
    fn hello_prefix_accepts_only_a_possible_record_start() {
        let h = fixture();
        for n in 1..=8 {
            assert!(is_hello_prefix(&h[..n]), "{n}");
        }
        assert!(!is_hello_prefix(&[]));
        assert!(!is_hello_prefix(&h[..9]), "9 bytes can be parsed");
        assert!(!is_hello_prefix(&[0x17, 3, 3]));
        assert!(!is_hello_prefix(&[0x16, 0x02]));
        assert!(!is_hello_prefix(&[0x16, 3, 9]));
        assert!(!is_hello_prefix(&[0x16, 3, 1, 0, 5, 2]));
    }

    #[test]
    fn probe_hello_is_browser_sized_with_the_name_in_segment_two() {
        let (rnd, sid, key) = ([7u8; 32], [9u8; 32], [3u8; 32]);
        for host in ["discord.com", "gateway.discord.gg", "a.b"] {
            let p = probe_client_hello(host, &rnd, &sid, &key);
            assert!(
                (1650..=1800).contains(&p.len()),
                "{host}: {} bytes",
                p.len()
            );
            assert!(is_client_hello(&p));
            // Record and handshake lengths agree with the buffer.
            assert_eq!(p[0], 0x16);
            assert_eq!(usize::from(u16::from_be_bytes([p[3], p[4]])), p.len() - 5);
            assert_eq!(p[5], 1);
            let hl = usize::from(p[6]) << 16 | usize::from(u16::from_be_bytes([p[7], p[8]]));
            assert_eq!(hl, p.len() - 9);
            let s = find_sni(&p).expect("sni");
            assert_eq!(s.host, host);
            assert!(s.offset > 1460, "{host}: name at {}", s.offset);
            // Segment 1 (1460 bytes) alone does not contain the name.
            assert_eq!(find_sni_partial(&p[..1460]), SniLookup::NotInSegment);
            // The random, session id and key share are the caller's.
            assert_eq!(&p[11..43], &rnd);
            assert_eq!(&p[44..76], &sid);
            assert!(p.windows(32).any(|w| w == key));
        }
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    #[test]
    fn fixture_matches_builder() {
        assert_eq!(fixture(), build_discord_hello());
    }

    #[test]
    fn sni_found_discord() {
        let p = fixture();
        let s = find_sni(&p).unwrap();
        assert_eq!(s.host, "discord.com");
        assert!(s.offset > 50);
        assert_eq!(&p[s.offset..s.offset + s.len], b"discord.com");
        assert!(is_client_hello(&p));
    }

    #[test]
    fn parse_garbage_returns_none() {
        let mut r = Rng(0x1234_5678_9abc_def1);
        let g: Vec<u8> = (0..300).map(|_| r.next() as u8).collect();
        assert!(find_sni(&g).is_none());
    }

    #[test]
    fn sni_truncated_returns_none() {
        let p = fixture();
        assert!(find_sni(&p[..p.len() / 2]).is_none());
        assert!(find_sni(&[]).is_none());
    }

    #[test]
    fn split_mid_sni_inside_host() {
        let p = fixture();
        let s = find_sni(&p).unwrap();
        let v = split_points(&p, &s, SplitAt::MidSni);
        assert_eq!(v.len(), 1);
        assert!(v[0] > s.offset && v[0] < s.offset + s.len);
    }

    #[test]
    fn split_points_never_at_edges() {
        let p = fixture();
        let s = find_sni(&p).unwrap();
        for m in [
            SplitAt::First(0),
            SplitAt::First(1),
            SplitAt::First(p.len()),
            SplitAt::First(9999),
            SplitAt::MidSni,
            SplitAt::BeforeSni,
        ] {
            for c in split_points(&p, &s, m) {
                assert!(c != 0 && c < p.len());
            }
        }
        assert_eq!(split_points(&p, &s, SplitAt::First(2)), vec![2]);
    }

    #[test]
    fn fake_hello_parses() {
        let f = fake_client_hello("www.w3.org");
        let s = find_sni(&f).unwrap();
        assert_eq!(s.host, "www.w3.org");
        assert_eq!(&f[s.offset..s.offset + s.len], b"www.w3.org");
        assert!(is_client_hello(&f));
        assert_eq!(&f[..3], &[0x16, 0x03, 0x01]);
    }

    #[test]
    fn fuzz_no_panics() {
        let base = fixture();
        let fake = fake_client_hello("www.w3.org");
        let http = b"GET / HTTP/1.1\r\nHost: a.com\r\nAccept: */*\r\n\r\n".to_vec();
        let mut r = Rng(0xdead_beef_cafe_f00d);
        for i in 0..10_000u32 {
            let src = match i % 3 {
                0 => &base,
                1 => &fake,
                _ => &http,
            };
            let mut d: Vec<u8> = match r.next() % 4 {
                0 => (0..(r.next() % 400)).map(|_| r.next() as u8).collect(),
                1 => src[..(r.next() as usize % (src.len() + 1))].to_vec(),
                _ => src.clone(),
            };
            for _ in 0..(r.next() % 4) {
                if !d.is_empty() {
                    let at = r.next() as usize % d.len();
                    d[at] ^= 1 << (r.next() % 8);
                }
            }
            let _ = is_client_hello(&d);
            let _ = find_host(&d);
            if let Some(s) = find_sni(&d) {
                assert!(s.offset + s.len <= d.len());
                for m in [
                    SplitAt::MidSni,
                    SplitAt::BeforeSni,
                    SplitAt::First(r.next() as usize % 600),
                ] {
                    for c in split_points(&d, &s, m) {
                        assert!(c >= 1 && c < d.len());
                    }
                }
            }
        }
    }

    #[test]
    fn partial_sni_before_key_share_is_found_in_first_segment() {
        let h = big_hello("discord.com", true, 0);
        assert!(h.len() > 1700);
        let seg1 = &h[..1460];
        let SniLookup::Found(s) = find_sni_partial(seg1) else {
            panic!("expected Found");
        };
        assert_eq!(s.host, "discord.com");
        assert_eq!(&seg1[s.offset..s.offset + s.len], b"discord.com");
        // The strict parser still refuses the partial record.
        assert!(find_sni(seg1).is_none());
        assert_eq!(find_sni(&h).unwrap(), s);
    }

    #[test]
    fn partial_sni_after_key_share_is_not_in_segment() {
        let h = big_hello("discord.com", false, 200);
        let full = find_sni(&h).unwrap();
        assert!(full.offset > 1460);
        assert_eq!(find_sni_partial(&h[..1460]), SniLookup::NotInSegment);
    }

    #[test]
    fn partial_sni_straddling_boundary_is_not_in_segment() {
        let probe = big_hello("discord.com", false, 0);
        let o = find_sni(&probe).unwrap();
        let pad = 1460 - (o.offset + o.len / 2);
        let h = big_hello("discord.com", false, pad);
        let s = find_sni(&h).unwrap();
        assert!(s.offset < 1460 && s.offset + s.len > 1460);
        assert_eq!(find_sni_partial(&h[..1460]), SniLookup::NotInSegment);
        // One byte more segment and the whole name is present.
        assert!(matches!(
            find_sni_partial(&h[..s.offset + s.len]),
            SniLookup::Found(_)
        ));
        assert_eq!(
            find_sni_partial(&h[..s.offset + s.len - 1]),
            SniLookup::NotInSegment
        );
    }

    #[test]
    fn partial_rejects_non_hello() {
        let h = big_hello("discord.com", true, 0);
        assert_eq!(find_sni_partial(&h[1460..]), SniLookup::NotHello);
        assert_eq!(find_sni_partial(&[]), SniLookup::NotHello);
        assert_eq!(
            find_sni_partial(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"),
            SniLookup::NotHello
        );
        let mut srv = h.clone();
        srv[5] = 0x02; // ServerHello
        assert_eq!(find_sni_partial(&srv[..1460]), SniLookup::NotHello);
    }

    #[test]
    fn partial_fuzz_over_truncations_never_panics() {
        for (first, pad) in [(true, 0), (false, 0), (false, 200)] {
            let h = big_hello("discord.com", first, pad);
            for n in 0..=h.len() {
                let r = find_sni_partial(&h[..n]);
                if let SniLookup::Found(s) = r {
                    assert!(s.offset + s.len <= n);
                }
            }
        }
        let mut r = Rng(0x0bad_cafe_1234_5678);
        let h = big_hello("discord.com", false, 50);
        for _ in 0..5_000 {
            let n = r.next() as usize % (h.len() + 1);
            let mut d = h[..n].to_vec();
            for _ in 0..(r.next() % 4) {
                if !d.is_empty() {
                    let at = r.next() as usize % d.len();
                    d[at] ^= 1 << (r.next() % 8);
                }
            }
            if let SniLookup::Found(s) = find_sni_partial(&d) {
                assert!(s.offset + s.len <= d.len());
            }
        }
    }
}
