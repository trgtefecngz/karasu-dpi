//! File logging with daily rotation, keeping 7 days.

use std::path::Path;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::{RollingFileAppender, Rotation};

/// Initialise logging into the default logs dir. Keep the guard alive for the process lifetime.
pub fn init() -> WorkerGuard {
    init_in(&crate::platform::paths::logs_dir())
}

/// Initialise logging into `dir`. Falls back to stderr if the file appender cannot be created.
pub fn init_in(dir: &Path) -> WorkerGuard {
    let (writer, guard) = match appender(dir) {
        Ok(a) => tracing_appender::non_blocking(a),
        Err(e) => {
            eprintln!("cannot open log dir {}: {e:#}", dir.display());
            tracing_appender::non_blocking(std::io::stderr())
        }
    };

    // Ignore the error if a global subscriber is already set.
    let _ = tracing_subscriber::registry()
        .with(tracing_subscriber::filter::filter_fn(|m| wanted(m.target(), *m.level())))
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(writer)
                .with_ansi(false),
        )
        .try_init();
    guard
}

pub(crate) fn appender(dir: &Path) -> anyhow::Result<RollingFileAppender> {
    // Before the appender does it: the folder must belong to the Administrators.
    crate::platform::secure::create_dirs(dir)?;
    Ok(RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix(crate::platform::paths::LOG_PREFIX)
        .max_log_files(7)
        .build(dir)?)
}

/// The certificate checker writes an error of its own for every refused certificate, without
/// saying whose. We log those ourselves: the tests as one line (`cli::log_refused_certificates`),
/// Secure DNS with its provider.
fn wanted(target: &str, level: tracing::Level) -> bool {
    level <= tracing::Level::INFO && !target.starts_with("rustls_platform_verifier")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing::Level;

    #[test]
    fn only_the_certificate_checker_and_details_are_left_out() {
        assert!(!wanted("rustls_platform_verifier::verification::windows", Level::ERROR));
        assert!(wanted("karasu_dpi::cli", Level::INFO));
        assert!(wanted("reqwest", Level::WARN));
        assert!(!wanted("karasu_dpi::cli", Level::DEBUG));
    }
}
