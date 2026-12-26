//! The far end, for tests: what a server's TCP makes of the packets that reach it.

use crate::engine::inject::TcpView;
use std::collections::BTreeMap;

/// Whose copy of a byte counts when two differ and neither has been read yet. Simplified: right for
/// a segment that closes the gap in front of one that came early, which is what the methods make;
/// Linux treats some overlaps of two early segments otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The one that came last (Linux, the BSDs, when it closes the gap).
    Unix,
    /// The one that came first.
    Windows,
}

pub struct Server {
    kind: Kind,
    /// How many routers stand before it.
    hops: u8,
    start: u32,
    /// Read by the program behind it.
    pub read: Vec<u8>,
    waiting: BTreeMap<usize, u8>,
}

impl Server {
    pub fn new(kind: Kind, hops: u8, start: u32) -> Server {
        Server { kind, hops, start, read: Vec::new(), waiting: BTreeMap::new() }
    }

    /// The gaps up to `end`, as its selective acknowledgements tell the client.
    pub fn lacks(&self, end: usize) -> Vec<(usize, usize)> {
        let mut gaps: Vec<(usize, usize)> = Vec::new();
        for at in (self.read.len()..end).filter(|at| !self.waiting.contains_key(at)) {
            match gaps.last_mut() {
                Some((_, to)) if *to == at => *to += 1,
                _ => gaps.push((at, at + 1)),
            }
        }
        gaps
    }

    pub fn packet(&mut self, v: &TcpView<'_>, sum_ok: bool) {
        if v.ttl <= self.hops || !sum_ok {
            return;
        }
        let at = i64::from(v.seq.wrapping_sub(self.start) as i32);
        for (i, b) in v.payload.iter().enumerate() {
            let Ok(place) = usize::try_from(at + i as i64) else {
                continue;
            };
            // Outside the window: old, or too far ahead.
            if place < self.read.len() || place > self.read.len() + 65_535 {
                continue;
            }
            match self.kind {
                Kind::Unix => drop(self.waiting.insert(place, *b)),
                Kind::Windows => drop(self.waiting.entry(place).or_insert(*b)),
            }
        }
        while let Some(b) = self.waiting.remove(&self.read.len()) {
            self.read.push(b);
        }
    }
}
