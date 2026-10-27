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

use std::collections::HashSet;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::config::ConfigError;
use crate::error::ApiError;

const INLINE_VAR: &str = "MAIN_API_TOKENS";
const FILE_VAR: &str = "MAIN_API_TOKENS_FILE";
const TOKEN_LEN: std::ops::RangeInclusive<usize> = 32..=256;
const MAX_LABEL_LEN: usize = 32;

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
    /// `MAIN_API_TOKENS_FILE`, if the tokens come from a file.
    file: Option<PathBuf>,
    tokens: Arc<RwLock<Arc<[Entry]>>>,
}

/// A configured token: its label and the SHA-256 digest of its text (the text is not kept).
struct Entry {
    label: String,
    digest: [u8; 32],
}

impl MainApiAuth {
    /// Reads and validates the token source from `MAIN_API_TOKENS` or `MAIN_API_TOKENS_FILE`
    /// (reading the file), as [`Config::from_lookup`](crate::config::Config::from_lookup) reads
    /// the rest. Errors name the variable and never contain a token.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let inline = lookup(INLINE_VAR).map(Zeroizing::new);
        let file = lookup(FILE_VAR).map(PathBuf::from);
        let entries = match (&inline, &file) {
            (Some(text), None) => {
                // An empty variable is an empty set, not one empty entry.
                let entries = text.split(',').filter(|_| !text.is_empty());
                parse(
                    INLINE_VAR,
                    entries.enumerate().map(|(i, e)| (i + 1, e)),
                    "entry",
                )?
            }
            (None, Some(path)) => read_file(path)?,
            (None, None) => return Err(problem(INLINE_VAR, "set it or MAIN_API_TOKENS_FILE")),
            (Some(_), Some(_)) => {
                return Err(problem(
                    INLINE_VAR,
                    "set only one of it and MAIN_API_TOKENS_FILE",
                ));
            }
        };
        Ok(Self {
            file,
            tokens: Arc::new(RwLock::new(entries)),
        })
    }

    /// Re-reads `MAIN_API_TOKENS_FILE` and swaps in the new set (on SIGHUP). On an error the
    /// current set stays in force. Logs the outcome, never a token.
    pub fn reload(&self) -> Result<(), ConfigError> {
        let result = match &self.file {
            Some(path) => read_file(path),
            None => Err(problem(
                FILE_VAR,
                "is not set: tokens from MAIN_API_TOKENS cannot be reloaded",
            )),
        };
        match result {
            Ok(entries) => {
                let count = entries.len();
                *self.tokens.write().unwrap_or_else(|e| e.into_inner()) = entries;
                tracing::info!(tokens = count, "Main API tokens reloaded");
                Ok(())
            }
            Err(e) => {
                tracing::warn!(error = %e, "Main API token reload failed: the current set stays");
                Err(e)
            }
        }
    }

    /// Layers `router` (the Main API sub-router) with the Bearer check, which inserts the
    /// [`MainApiCaller`] of an accepted request and answers every other with the same 401.
    pub fn protect<S: Clone + Send + Sync + 'static>(&self, router: Router<S>) -> Router<S> {
        router.layer(middleware::from_fn_with_state(self.clone(), check))
    }

    /// The label of `token`, if it is configured.
    ///
    /// The presented token's digest is compared with every configured digest in constant time,
    /// without an early exit, so the time taken shows neither whether nor which token matched.
    fn label_of(&self, token: &[u8]) -> Option<String> {
        let digest: [u8; 32] = Sha256::digest(token).into();
        let entries = self
            .tokens
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut found = subtle::Choice::from(0);
        let mut index = 0u32;
        for (i, entry) in entries.iter().enumerate() {
            let eq = entry.digest.ct_eq(&digest);
            index.conditional_assign(&(i as u32), eq);
            found |= eq;
        }
        bool::from(found).then(|| entries[index as usize].label.clone())
    }
}

/// The Bearer check: exactly one `Authorization` header, scheme `Bearer` (any case), one space,
/// a configured token.
async fn check(State(auth): State<MainApiAuth>, mut req: Request, next: Next) -> Response {
    let mut values = req.headers().get_all(header::AUTHORIZATION).iter();
    let label = match (values.next(), values.next()) {
        (Some(value), None) => bearer_token(value.as_bytes()).and_then(|t| auth.label_of(t)),
        _ => None,
    };
    let Some(label) = label else {
        return unauthorized();
    };
    tracing::debug!(caller = %label, "Main API caller authenticated");
    req.extensions_mut().insert(MainApiCaller { label });
    next.run(req).await
}

/// The token of `Bearer <token>`, the scheme matched case-insensitively.
fn bearer_token(value: &[u8]) -> Option<&[u8]> {
    let (scheme, token) = value.split_at_checked(7)?;
    (scheme[..6].eq_ignore_ascii_case(b"bearer") && scheme[6] == b' ' && !token.is_empty())
        .then_some(token)
}

/// The one answer to every refused request.
fn unauthorized() -> Response {
    let mut res = ApiError::Unauthorized("missing or invalid Bearer token".into()).into_response();
    res.headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    res
}

fn problem(var: &str, what: &str) -> ConfigError {
    ConfigError::new(vec![format!("{var}: {what}")])
}

/// Reads the token file: one `label:token` per line, `#` comments and blank lines skipped.
fn read_file(path: &std::path::Path) -> Result<Arc<[Entry]>, ConfigError> {
    let text = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| problem(FILE_VAR, &format!("cannot be read ({})", e.kind())))?,
    );
    let lines = text
        .lines()
        .enumerate()
        .map(|(i, line)| (i + 1, line))
        .filter(|(_, line)| !line.trim().is_empty() && !line.starts_with('#'));
    parse(FILE_VAR, lines, "line")
}

/// Validates `label:token` entries, numbered for the errors, which quote neither part.
fn parse<'a>(
    var: &str,
    entries: impl Iterator<Item = (usize, &'a str)>,
    unit: &str,
) -> Result<Arc<[Entry]>, ConfigError> {
    let mut problems = Vec::new();
    let mut parsed = Vec::new();
    let mut labels = HashSet::new();
    let mut digests = HashSet::new();
    for (n, entry) in entries {
        let mut report = |what: &str| problems.push(format!("{var}: {unit} {n}: {what}"));
        let Some((label, token)) = entry.split_once(':') else {
            report("must be `label:token`");
            continue;
        };
        let label_ok = (1..=MAX_LABEL_LEN).contains(&label.len())
            && label
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'));
        if !label_ok {
            report("the label must be 1 to 32 of `a-z 0-9 _ -`");
        } else if !labels.insert(label) {
            report("the label is used twice");
        }
        if !TOKEN_LEN.contains(&token.len()) {
            report("the token must be 32 to 256 bytes");
        } else if !token
            .bytes()
            .all(|b| matches!(b, 0x21..=0x7e) && b != b',' && b != b':')
        {
            report("the token must be visible ASCII without `,` or `:`");
        } else {
            let digest: [u8; 32] = Sha256::digest(token).into();
            if !digests.insert(digest) {
                report("the token is used twice");
            }
            parsed.push(Entry {
                label: label.to_owned(),
                digest,
            });
        }
    }
    if parsed.is_empty() && problems.is_empty() {
        problems.push(format!("{var}: holds no token"));
    }
    if problems.is_empty() {
        Ok(parsed.into())
    } else {
        Err(ConfigError::new(problems))
    }
}

impl fmt::Debug for MainApiAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let entries = self
            .tokens
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let labels: Vec<&str> = entries.iter().map(|e| e.label.as_str()).collect();
        f.debug_struct("MainApiAuth")
            .field(
                "source",
                &if self.file.is_some() {
                    FILE_VAR
                } else {
                    INLINE_VAR
                },
            )
            .field("labels", &labels)
            .finish()
    }
}
