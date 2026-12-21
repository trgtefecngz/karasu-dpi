//! File logging with daily rotation, keeping 7 days.

use std::path::Path;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::{RollingFileAppender, Rotation};

/// Initialise logging into the default logs dir. Keep the guard alive for the process lifetime.
pub fn init() -> WorkerGuard {
    init_in(&crate::platform::paths::logs_dir())
}

/// Initialise logging into `dir`. Falls back to stderr if the file appender cannot be created.
pub fn init_in(dir: &Path) -> WorkerGuard {
    let appender = RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix("karasu-dpi.log")
        .max_log_files(7)
        .build(dir);

    let (writer, guard) = match appender {
        Ok(a) => tracing_appender::non_blocking(a),
        Err(e) => {
            eprintln!("cannot open log dir {}: {e}", dir.display());
            tracing_appender::non_blocking(std::io::stderr())
        }
    };

    // Ignore the error if a global subscriber is already set.
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(writer)
        .with_ansi(false)
        .try_init();
    guard
}
