//! A DPI as the testers' reports show it, unlike the older modes that look at packets one by one:
//! it puts the stream together in order and judges the FIRST complete ClientHello of a connection.
//! What it believes on the way there is set by [`Rules`].

use crate::engine::inject::TcpView;
use crate::proto::tls::{find_sni_partial, SniLookup};

/// More than this of a connection without a readable name is not looked at.
const MAX_BYTES: usize = 16 * 1024;
/// A packet that leaves a PC with so few hops left was not made by its TCP (they begin with 64 or
/// more; the simulator stands before the first router).
const LOW_TTL: u8 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rules {
    /// A packet with a broken checksum is not looked at.
    pub checksum: bool,
    /// A packet that cannot get far is not looked at.
    pub ttl: bool,
    /// Bytes before the start of the stream are not looked at. Without it a complete hello is
    /// believed wherever it claims to stand.
    pub window: bool,
    /// The connection is given up when its first piece in order is shorter than this.
    pub short_first: usize,
    /// Reads the first TLS record only, and does not join a hello spread over several.
    pub first_record: bool,
}

/// What Türk Telekom does in the reports, apart from `split1`, which helps there now and then.
pub const PLAIN: Rules =
    Rules { checksum: false, ttl: false, window: false, short_first: 0, first_record: false };
/// What Superonline does in the reports. One byte is too short there and about 120 are not; the
/// limit itself is not known.
pub const SUPERONLINE: Rules = Rules { checksum: true, short_first: 60, ..PLAIN };
/// The day a provider stops believing packets that die on the way.
pub const NO_LOW_TTL: Rules = Rules { checksum: true, ttl: true, ..PLAIN };
/// Knows where the stream begins.
pub const WINDOW: Rules = Rules { checksum: true, window: true, ..PLAIN };
/// Falls for no decoy at all.
pub const NO_DECOYS: Rules = Rules { ttl: true, ..WINDOW };
/// The same, but it reads the first TLS record only: a name that is not whole in it is not seen.
pub const FIRST_RECORD: Rules = Rules { first_record: true, ..NO_DECOYS };

/// What it makes of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    /// No name yet, or nothing it cares about.
    Nothing,
    /// A listed name: this packet does not get through.
    Listed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Reading,
    /// An allowed name was believed, or this is no TLS, or it gave up.
    LetGo,
    Blocked,
}

/// One connection. The first copy of a byte counts.
#[derive(Debug, Clone)]
pub struct Flow {
    rules: Rules,
    /// Sequence number of the first byte.
    start: u32,
    state: State,
    /// In order, without a gap.
    stream: Vec<u8>,
    /// Pieces that came too early: offset and bytes, in order of arrival.
    early: Vec<(usize, Vec<u8>)>,
}

impl Flow {
    /// `start`: sequence number of the first byte the client sends.
    pub fn new(rules: Rules, start: u32) -> Flow {
        Flow { rules, start, state: State::Reading, stream: Vec::new(), early: Vec::new() }
    }

    /// An outbound packet with payload. `sum_ok`: its checksum is right.
    pub fn packet(&mut self, v: &TcpView<'_>, sum_ok: bool, listed: &dyn Fn(&str) -> bool) -> Seen {
        if self.state == State::Reading
            && (sum_ok || !self.rules.checksum)
            && (v.ttl >= LOW_TTL || !self.rules.ttl)
        {
            self.read(v.seq, v.payload, listed);
        }
        if self.state == State::Blocked {
            Seen::Listed
        } else {
            Seen::Nothing
        }
    }

    fn read(&mut self, seq: u32, data: &[u8], listed: &dyn Fn(&str) -> bool) {
        let at = seq.wrapping_sub(self.start) as i32;
        let next = self.stream.len();
        // Bytes that are old already: before the start, or a repeat.
        let old = usize::try_from(next as i64 - i64::from(at)).unwrap_or(0).min(data.len());
        if at < 0 && !self.rules.window {
            if let SniLookup::Found(sni) = find_sni_partial(data) {
                return self.judge(&sni.host, listed);
            }
        }
        let Some(fresh) = data.get(old..).filter(|d| !d.is_empty()) else {
            return;
        };
        let at = (i64::from(at) + old as i64) as usize;
        if at > next {
            if at < MAX_BYTES && self.early.len() < 64 {
                self.early.push((at, fresh.to_vec()));
            }
            return;
        }
        if next == 0 && fresh.len() < self.rules.short_first {
            self.state = State::LetGo;
            return;
        }
        self.append(at, fresh);
        match self.name() {
            SniLookup::Found(sni) => self.judge(&sni.host, listed),
            SniLookup::NotHello if self.stream.len() >= 9 => self.state = State::LetGo,
            _ if self.stream.len() > MAX_BYTES => self.state = State::LetGo,
            _ => {}
        }
    }

    /// Joins `fresh` (which begins right behind the stream) and what waited for it.
    fn append(&mut self, at: usize, fresh: &[u8]) {
        let mut arrived = std::mem::take(&mut self.early);
        arrived.push((at, fresh.to_vec()));
        // The piece that came first and holds the next byte gives it.
        while let Some((from, d)) =
            arrived.iter().find(|(f, d)| (*f..f + d.len()).contains(&self.stream.len()))
        {
            let here = self.stream.len() - from;
            // Not past the start of a piece that came earlier than this one.
            let end = arrived
                .iter()
                .take_while(|(f, o)| (f, o) != (from, d))
                .map(|(f, _)| *f)
                .filter(|f| *f > self.stream.len())
                .min()
                .map_or(d.len(), |f| (f - from).min(d.len()));
            self.stream.extend_from_slice(&d[here..end]);
        }
        let have = self.stream.len();
        arrived.retain(|(f, d)| f + d.len() > have);
        self.early = arrived;
    }

    fn name(&self) -> SniLookup {
        // The records of the hello. While too little of it is there to say more, it is one.
        let begins = self.stream.iter().zip([0x16, 3]).all(|(a, b)| *a == b);
        let end = match (self.rules.first_record, self.stream.get(3..5)) {
            (true, Some(len)) => 5 + usize::from(u16::from_be_bytes([len[0], len[1]])),
            _ => usize::MAX,
        };
        let known = &self.stream[..self.stream.len().min(end)];
        match joined(known) {
            None if begins && self.stream.len() < end => SniLookup::NotInSegment,
            None => SniLookup::NotHello,
            Some(hello) => match find_sni_partial(&hello) {
                // The first record is over, and it had no whole name.
                SniLookup::NotInSegment if self.stream.len() >= end => SniLookup::NotHello,
                found => found,
            },
        }
    }

    fn judge(&mut self, host: &str, listed: &dyn Fn(&str) -> bool) {
        self.state = if listed(host) { State::Blocked } else { State::LetGo };
    }
}

/// The handshake records at the start of `stream` as one record; `None` before the length of the
/// message is known.
pub(super) fn joined(stream: &[u8]) -> Option<Vec<u8>> {
    let size = |r: &[u8]| usize::from(u16::from_be_bytes([r[3], r[4]]));
    let (mut body, mut rest, mut whole) = (Vec::new(), stream, 0);
    while rest.len() >= 5 && rest[0] == 0x16 && rest[1] == 3 {
        let len = size(rest);
        whole += len;
        body.extend_from_slice(&rest[5..rest.len().min(5 + len)]);
        rest = rest.get(5 + len..).unwrap_or(&[]);
    }
    if body.len() < 4 {
        return None;
    }
    // The record a hello of this length would have had; more may still come.
    let hello = 4 + (usize::from(body[1]) << 16 | usize::from(body[2]) << 8 | usize::from(body[3]));
    let len = whole.max(hello).min(usize::from(u16::MAX));
    let mut one = vec![0x16, stream[1], stream[2], (len >> 8) as u8, len as u8];
    one.extend(body);
    Some(one)
}
