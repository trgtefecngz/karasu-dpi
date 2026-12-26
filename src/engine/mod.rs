pub mod filter;
pub mod inject;
pub mod plan;
pub mod runtime;
pub mod stats;
pub mod strategy;
pub mod targets;
pub mod udp;
#[cfg(test)]
pub(crate) mod wire_test;
#[cfg(test)]
mod weak_test;

pub use stats::StatsSnapshot;
pub use strategy::{Standing, StrategyId};

use crate::config::{DnsChoice, DnsProvider, Mode};

/// Everything the packet loop needs to know; swappable at runtime via `Engine::set_options`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineOptions {
    pub strategy: StrategyId,
    pub mode: Mode,
    /// Host suffixes acted on in Targeted mode (e.g. `discord.com`).
    pub targets: Vec<String>,
    /// SNI of the decoy ClientHello used by the fake strategies.
    pub fake_host: String,
    /// Drop outbound QUIC Initial packets (UDP 443) so browsers fall back to TCP. In Targeted
    /// mode only those to IPs in the target IP set; in General mode any destination.
    pub quic_block: bool,
    /// EXPERIMENTAL: one fake datagram before each new UDP flow to a target IP on the Discord
    /// voice port ranges. Needs the target IP set (DNS interception on). Off by default.
    pub udp_fake: bool,
    /// Encrypted DNS provider; `Off` leaves DNS alone. Fixed at engine start.
    pub dns: DnsChoice,
    /// A previously verified automatic provider for this network; always rechecked.
    pub dns_preferred: Option<DnsProvider>,
    /// Pass-through: every packet is re-injected unchanged (DNS interception keeps working).
    /// Used by auto-select to measure the network without a strategy.
    pub paused: bool,
    /// Keep resets from this server's port 443 to ourselves. Only for one question of
    /// [`crate::dpi`]: does the server's answer still come behind the reset?
    pub hold_resets_of: Option<std::net::IpAddr>,
}

impl Default for EngineOptions {
    fn default() -> Self {
        EngineOptions {
            strategy: StrategyId::SplitSni,
            mode: Mode::Targeted,
            targets: Vec::new(),
            fake_host: "www.w3.org".to_owned(),
            quic_block: true,
            udp_fake: false,
            dns: DnsChoice::Off,
            dns_preferred: None,
            paused: false,
            hold_resets_of: None,
        }
    }
}

pub use runtime::Engine;
