//! `tracing` subscriber set-up (`src/Design.md` §11).

use tracing_subscriber::EnvFilter;

use crate::config::{Config, LogFormat};

/// Installs the global subscriber: `RUST_LOG` filter, JSON or pretty lines per `LOG_FORMAT`.
///
/// Call once, before anything logs. [`Config`] has validated the filter already.
pub fn init(config: &Config) {
    let builder = tracing_subscriber::fmt().with_env_filter(EnvFilter::new(&config.rust_log));
    match config.log_format {
        LogFormat::Json => builder.json().init(),
        LogFormat::Pretty => builder.pretty().init(),
    }
}
