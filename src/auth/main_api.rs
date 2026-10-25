//! Main API Bearer authentication (`src/Design.md` §2, §4, §8): the token set, its rotation and
//! the middleware of the Main API sub-router.
//!
//! **Proposed** (until `src/Design.md` §8 states them, #33):
//! - **Tokens** come from exactly one of `MAIN_API_TOKENS` (comma-separated `label:token`) and
//!   `MAIN_API_TOKENS_FILE` (one `label:token` per line; lines starting with `#` and blank lines
//!   are skipped). A label is `[a-z0-9_-]{1,32}` and unique. A token is 32 to 256 bytes in
//!   0x21–0x7E except `,` and `:`, and unique. An empty set refuses start-up.
//! - **Middleware:** a layer on the Main API sub-router under `/v1`. `/v1/health`, `/v1/ready` and
//!   `/docs` stay open: operations endpoints are restricted at the deployment level (§4). The
//!   scheme `Bearer` is matched case-insensitively. Every failure (no header, another scheme, an
//!   empty or unknown token, several `Authorization` headers) is a 401 with one fixed body and
//!   `WWW-Authenticate: Bearer`.
//! - **Rotation:** several tokens are valid at once. [`MainApiAuth::reload`] re-reads the file
//!   source; a failed reload keeps the current set.
//! - The caller's label reaches handlers as the request extension [`MainApiCaller`], for audit
//!   records. The token never does, and no error, `Debug` output or log line contains one.

use std::fmt;

use axum::Router;

use crate::config::ConfigError;

/// The authenticated Main API caller, a request extension set by the middleware of
/// [`MainApiAuth::protect`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MainApiCaller {
    /// The label configured with the caller's token, e.g. `interface`.
    pub label: String,
}

/// The accepted Main API tokens and the middleware that checks them.
///
/// Clones share one token set: a [`reload`](Self::reload) through any clone applies to every
/// router protected by another. `Debug` shows the labels only.
#[derive(Clone)]
pub struct MainApiAuth {
    _todo: (),
}

impl MainApiAuth {
    /// Reads and validates the token source from `MAIN_API_TOKENS` or `MAIN_API_TOKENS_FILE`
    /// (reading the file), as [`Config::from_lookup`](crate::config::Config::from_lookup) reads
    /// the rest. Errors name the variable and never contain a token.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let _ = lookup;
        todo!("#33")
    }

    /// Re-reads `MAIN_API_TOKENS_FILE` and swaps in the new set (on SIGHUP). On an error the
    /// current set stays in force.
    pub fn reload(&self) -> Result<(), ConfigError> {
        todo!("#33")
    }

    /// Layers `router` (the Main API sub-router) with the Bearer check, which inserts the
    /// [`MainApiCaller`] of an accepted request and answers every other with the same 401.
    pub fn protect<S: Clone + Send + Sync + 'static>(&self, router: Router<S>) -> Router<S> {
        let _ = router;
        todo!("#33")
    }
}

impl fmt::Debug for MainApiAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _ = f;
        todo!("#33")
    }
}
