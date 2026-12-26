//! Karasu DPI library. The binaries are thin wrappers so that unit tests run in a
//! test executable that does not carry the `requireAdministrator` manifest.

pub mod app;
pub mod auto;
pub mod cli;
pub mod compare;
pub mod config;
#[cfg(test)]
mod definition_test;
pub mod diag;
pub mod dns;
pub mod dpi;
pub mod engine;
pub mod health;
pub mod logging;
pub mod method_scan;
pub mod net;
pub mod platform;
pub mod proto;
pub mod report_code;
pub mod scan;
#[cfg(feature = "sim")]
pub mod sim;
pub mod sites;
pub mod speed;
pub mod targets;
pub mod update;
