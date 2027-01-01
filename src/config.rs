//! Typed start-up configuration ([`Config`]), read once from the environment (`src/Design.md` §10).
//!
//! Every variable is validated at start-up and all problems are reported together. An error names
//! the variable and never echoes a value, and `Debug` redacts `DATABASE_URL` (it holds a password).

use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;

use axum::http::Uri;
use sqlx::postgres::PgConnectOptions;
use tracing_subscriber::EnvFilter;

const DEFAULT_BIND_ADDR: &str = "0.0.0.0:4591";
const DEFAULT_RUST_LOG: &str = "info";
/// `BACKUP_RETENTION_DAYS` is at most this (ADR-0068).
const MAX_BACKUP_RETENTION_DAYS: i64 = 30;
/// Default `SCHEDULER_TICK_SECS`.
const DEFAULT_SCHEDULER_TICK_SECS: u64 = 5;
/// `SCHEDULER_TICK_SECS` is at most this (**Proposed**).
const MAX_SCHEDULER_TICK_SECS: u64 = 3600;

/// Output format of the logs (`LOG_FORMAT`, Proposed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogFormat {
    /// One JSON object per line (default).
    Json,
    /// Human-readable lines for development.
    Pretty,
}

/// The validated configuration of one Core-API process.
#[derive(Clone)]
pub struct Config {
    database_url: String,
    pub(crate) wasm: Option<(std::path::PathBuf, String)>,
    pub(crate) dkg_ipfs_rpc: Option<Uri>,
    /// Whether the embedded migrations run at start-up (`RUN_MIGRATIONS`).
    pub run_migrations: bool,
    /// Listen address (`BIND_ADDR`).
    pub bind_addr: SocketAddr,
    /// `bytes32` ID of this deployment, `0x` and 64 lowercase hex digits (`CORE_INSTANCE_ID`).
    pub core_instance_id: String,
    /// How long DB backups are kept, 0 to 30 days (`BACKUP_RETENTION_DAYS`).
    pub backup_retention_days: u8,
    /// Seconds between two scheduler ticks, 1 to 3600, default 5 (`SCHEDULER_TICK_SECS`).
    pub scheduler_tick_secs: u64,
    /// `tracing` filter directives (`RUST_LOG`).
    pub rust_log: String,
    /// Log output format (`LOG_FORMAT`).
    pub log_format: LogFormat,
}

impl Config {
    /// Reads and validates the process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Reads and validates the variables `lookup` returns; [`Config::from_env`] without the global state.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let mut problems = Vec::new();
        let mut report = |name: &str, what: &str| problems.push(format!("{name}: {what}"));

        let database_url = lookup("DATABASE_URL").unwrap_or_default();
        match lookup("DATABASE_URL") {
            None => report("DATABASE_URL", "is required"),
            Some(url) if PgConnectOptions::from_str(&url).is_err() => {
                report("DATABASE_URL", "is not a valid PostgreSQL URL")
            }
            Some(_) => {}
        }

        let run_migrations = match lookup("RUN_MIGRATIONS").as_deref() {
            None | Some("false") => false,
            Some("true") => true,
            Some(_) => {
                report("RUN_MIGRATIONS", "must be `true` or `false`");
                false
            }
        };

        let bind_addr = lookup("BIND_ADDR")
            .unwrap_or_else(|| DEFAULT_BIND_ADDR.to_owned())
            .parse()
            .unwrap_or_else(|_| {
                report("BIND_ADDR", "must be an address like `0.0.0.0:4591`");
                ([0, 0, 0, 0], 0).into()
            });

        let core_instance_id = lookup("CORE_INSTANCE_ID").unwrap_or_default();
        match lookup("CORE_INSTANCE_ID") {
            None => report("CORE_INSTANCE_ID", "is required"),
            Some(id) if !is_bytes32(&id) => report(
                "CORE_INSTANCE_ID",
                "must be `0x` and 64 lowercase hex digits (bytes32)",
            ),
            Some(_) => {}
        }

        let backup_retention_days = match lookup("BACKUP_RETENTION_DAYS") {
            None => {
                report("BACKUP_RETENTION_DAYS", "is required");
                0
            }
            Some(days) => match days.parse::<i64>() {
                Ok(d) if (0..=MAX_BACKUP_RETENTION_DAYS).contains(&d) => d as u8,
                _ => {
                    report(
                        "BACKUP_RETENTION_DAYS",
                        "must be an integer from 0 to 30 (ADR-0068)",
                    );
                    0
                }
            },
        };

        let scheduler_tick_secs = match lookup("SCHEDULER_TICK_SECS") {
            None => DEFAULT_SCHEDULER_TICK_SECS,
            Some(secs) => match secs.parse::<u64>() {
                Ok(s) if (1..=MAX_SCHEDULER_TICK_SECS).contains(&s) => s,
                _ => {
                    report("SCHEDULER_TICK_SECS", "must be an integer from 1 to 3600");
                    DEFAULT_SCHEDULER_TICK_SECS
                }
            },
        };

        let rust_log = lookup("RUST_LOG").unwrap_or_else(|| DEFAULT_RUST_LOG.to_owned());
        if EnvFilter::try_new(&rust_log).is_err() {
            report("RUST_LOG", "is not a valid tracing filter");
        }

        let log_format = match lookup("LOG_FORMAT").as_deref() {
            None | Some("json") => LogFormat::Json,
            Some("pretty") => LogFormat::Pretty,
            Some(_) => {
                report("LOG_FORMAT", "must be `json` or `pretty`");
                LogFormat::Json
            }
        };

        let backend = lookup("DKG_BACKEND");
        let ipfs = lookup("DKG_IPFS_RPC");
        let dkg_ipfs_rpc = match (backend.as_deref(), ipfs) {
            (None, None) => None,
            (Some("insecure-dev/v1"), endpoint) if crate::elections::guards::INSECURE_DEV => {
                let uri = endpoint
                    .and_then(|endpoint| endpoint.parse::<Uri>().ok())
                    .filter(|uri| {
                        matches!(uri.scheme_str(), Some("http" | "https"))
                            && uri
                                .authority()
                                .is_some_and(|authority| !authority.as_str().contains('@'))
                            && uri.path() == "/"
                            && uri.query().is_none()
                    });
                if uri.is_none() {
                    report(
                        "DKG_IPFS_RPC",
                        "must be the HTTP(S) origin of a Kubo RPC server",
                    );
                }
                uri
            }
            (None, Some(_)) => {
                report("DKG_BACKEND", "is required with DKG_IPFS_RPC");
                None
            }
            (Some(_), _) => {
                report(
                    "DKG_BACKEND",
                    "requires insecure-dev/v1 and a native insecure-dev build",
                );
                None
            }
        };

        let wasm = match (lookup("WASM_DIST_DIR"), lookup("WASM_TRUST")) {
            (None, None) => None,
            (Some(dir), Some(trust)) if !dir.is_empty() && !trust.is_empty() => {
                Some((dir.into(), trust))
            }
            _ => {
                report("WASM_DIST_DIR", "configure together with WASM_TRUST");
                None
            }
        };
        if !problems.is_empty() {
            return Err(ConfigError { problems });
        }
        Ok(Self {
            database_url,
            wasm,
            dkg_ipfs_rpc,
            run_migrations,
            bind_addr,
            core_instance_id,
            backup_retention_days,
            scheduler_tick_secs,
            rust_log,
            log_format,
        })
    }

    /// The PostgreSQL URL, which contains a password: never log it.
    pub fn database_url(&self) -> &str {
        &self.database_url
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("database_url", &"<redacted>")
            .field("run_migrations", &self.run_migrations)
            .field("bind_addr", &self.bind_addr)
            .field("core_instance_id", &self.core_instance_id)
            .field("backup_retention_days", &self.backup_retention_days)
            .field("scheduler_tick_secs", &self.scheduler_tick_secs)
            .field("rust_log", &self.rust_log)
            .field("log_format", &self.log_format)
            .finish()
    }
}

/// `0x` and 64 lowercase hex digits.
fn is_bytes32(s: &str) -> bool {
    s.strip_prefix("0x").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// Every problem found in the environment, one `VARIABLE: reason` per line; no value is echoed.
#[derive(Debug)]
pub struct ConfigError {
    problems: Vec<String>,
}

impl ConfigError {
    /// The error of `problems`, each `VARIABLE: reason` (for the other start-up readers).
    pub(crate) fn new(problems: Vec<String>) -> Self {
        Self { problems }
    }

    /// The problems, each `VARIABLE: reason`.
    pub fn problems(&self) -> &[String] {
        &self.problems
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid configuration:")?;
        self.problems
            .iter()
            .try_for_each(|p| write!(f, "\n  - {p}"))
    }
}

impl std::error::Error for ConfigError {}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0x0000000000000000000000000000000000000000000000000000000000000001";
    const URL: &str = "postgresql://core:hunter2-secret@db.internal:5432/crypto_db";

    fn load(extra: &[(&str, &str)]) -> Result<Config, ConfigError> {
        let mut vars = vec![
            ("DATABASE_URL", URL),
            ("CORE_INSTANCE_ID", ID),
            ("BACKUP_RETENTION_DAYS", "7"),
        ];
        for (k, v) in extra {
            vars.retain(|(name, _)| name != k);
            vars.push((k, v));
        }
        Config::from_lookup(|name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_owned())
        })
    }

    fn without(missing: &[&str]) -> Result<Config, ConfigError> {
        let all = [
            ("DATABASE_URL", URL),
            ("CORE_INSTANCE_ID", ID),
            ("BACKUP_RETENTION_DAYS", "7"),
        ];
        Config::from_lookup(|name| {
            all.iter()
                .find(|(k, _)| *k == name && !missing.contains(k))
                .map(|(_, v)| (*v).to_owned())
        })
    }

    fn problems(extra: &[(&str, &str)]) -> Vec<String> {
        load(extra).unwrap_err().problems
    }

    #[test]
    fn defaults() {
        let c = load(&[]).unwrap();
        assert!(!c.run_migrations);
        assert_eq!(c.bind_addr, "0.0.0.0:4591".parse().unwrap());
        assert_eq!(c.rust_log, "info");
        assert_eq!(c.log_format, LogFormat::Json);
        assert_eq!(c.backup_retention_days, 7);
        assert_eq!(c.scheduler_tick_secs, 5);
        assert_eq!(c.core_instance_id, ID);
        assert_eq!(c.database_url(), URL);
    }

    #[test]
    fn dkg_requires_native_feature_and_explicit_configuration() {
        let endpoint = "http://127.0.0.1:5001";
        assert!(load(&[]).unwrap().dkg_ipfs_rpc.is_none());
        assert!(load(&[("DKG_IPFS_RPC", endpoint)]).is_err());
        assert!(load(&[("DKG_BACKEND", "insecure-dev/v1")]).is_err());
        let configured = load(&[
            ("DKG_BACKEND", "insecure-dev/v1"),
            ("DKG_IPFS_RPC", endpoint),
        ]);
        assert_eq!(configured.is_ok(), crate::elections::guards::INSECURE_DEV);
        assert!(
            load(&[
                ("DKG_BACKEND", "insecure-dev/v1"),
                ("DKG_IPFS_RPC", "http://host/not-an-origin")
            ])
            .is_err()
        );
    }

    #[test]
    fn optional_variables_are_read() {
        let c = load(&[
            ("RUN_MIGRATIONS", "true"),
            ("BIND_ADDR", "127.0.0.1:9000"),
            ("RUST_LOG", "debug,sqlx=warn"),
            ("LOG_FORMAT", "pretty"),
            ("BACKUP_RETENTION_DAYS", "0"),
        ])
        .unwrap();
        assert!(c.run_migrations);
        assert_eq!(c.bind_addr, "127.0.0.1:9000".parse().unwrap());
        assert_eq!(c.log_format, LogFormat::Pretty);
        assert_eq!(c.backup_retention_days, 0);
    }

    #[test]
    fn each_required_variable_is_reported_when_missing() {
        for name in ["DATABASE_URL", "CORE_INSTANCE_ID", "BACKUP_RETENTION_DAYS"] {
            let p = without(&[name]).unwrap_err().problems;
            assert_eq!(p, vec![format!("{name}: is required")]);
        }
    }

    #[test]
    fn core_instance_id_must_be_lowercase_prefixed_bytes32() {
        let upper = ID.replace("01", "AB");
        let no_prefix = &ID[2..];
        let short = &ID[..ID.len() - 2];
        let long = format!("{ID}00");
        for bad in [upper.as_str(), no_prefix, short, long.as_str(), "0xzz"] {
            let p = problems(&[("CORE_INSTANCE_ID", bad)]);
            assert!(p[0].starts_with("CORE_INSTANCE_ID:"), "{bad}: {p:?}");
        }
    }

    #[test]
    fn backup_retention_days_is_0_to_30() {
        for bad in ["31", "-1", "abc", "", "1.5"] {
            let p = problems(&[("BACKUP_RETENTION_DAYS", bad)]);
            assert!(p[0].starts_with("BACKUP_RETENTION_DAYS:"), "{bad}: {p:?}");
        }
        assert_eq!(
            load(&[("BACKUP_RETENTION_DAYS", "30")])
                .unwrap()
                .backup_retention_days,
            30
        );
    }

    #[test]
    fn scheduler_tick_secs_is_1_to_3600() {
        for bad in ["0", "3601", "-1", "abc", ""] {
            let p = problems(&[("SCHEDULER_TICK_SECS", bad)]);
            assert!(p[0].starts_with("SCHEDULER_TICK_SECS:"), "{bad}: {p:?}");
        }
        for good in [1, 3600] {
            let secs = good.to_string();
            let c = load(&[("SCHEDULER_TICK_SECS", secs.as_str())]).unwrap();
            assert_eq!(c.scheduler_tick_secs, good);
        }
    }

    #[test]
    fn several_problems_are_reported_at_once() {
        let err = load(&[
            ("RUN_MIGRATIONS", "yes"),
            ("BIND_ADDR", "nope"),
            ("LOG_FORMAT", "xml"),
            ("BACKUP_RETENTION_DAYS", "99"),
            ("DATABASE_URL", "not a url"),
        ])
        .unwrap_err();
        let names: Vec<_> = err
            .problems()
            .iter()
            .map(|p| p.split(':').next().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "DATABASE_URL",
                "RUN_MIGRATIONS",
                "BIND_ADDR",
                "BACKUP_RETENTION_DAYS",
                "LOG_FORMAT"
            ]
        );
    }

    #[test]
    fn debug_and_errors_never_contain_the_password() {
        let c = load(&[]).unwrap();
        assert!(!format!("{c:?}").contains("hunter2"));
        // A wrong value elsewhere must not make the error echo the URL either.
        let err = load(&[("BACKUP_RETENTION_DAYS", "99")]).unwrap_err();
        assert!(!format!("{err} {err:?}").contains("hunter2"));
        // Nor does an invalid URL (a password-bearing one that does not parse).
        let err = load(&[(
            "DATABASE_URL",
            "postgresql://core:hunter2-secret@db:notaport/x",
        )])
        .unwrap_err();
        assert!(!format!("{err} {err:?}").contains("hunter2"));
    }
}
