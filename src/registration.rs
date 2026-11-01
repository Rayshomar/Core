//! One-time registration tokens and credential registration in Ready (eligibility §1–2, BA-08,
//! BA-18 point 2, `db/Design.md` §4.5, §4.18). The conformance tests are
//! `tests/registration_conformance.rs`; #140 implements this module and its endpoints.
//!
//! **Proposed** (until `src/Design.md` §4 and eligibility §2 state them):
//! - **Tokens** (Main API, `POST /v1/elections/{election_id}/registration-tokens`, body
//!   [`IssueToken`]): issued for one participant while the current attempt is in `ready` (409
//!   otherwise), never for a participant that already has a credential (409; replacement is #59).
//!   32 bytes from the OS RNG, written `0x` and 64 lowercase hex digits, returned once in
//!   [`IssuedToken`] with `expires_at`. Only SHA-256 of the 32 bytes is stored. `ttl_secs`
//!   defaults to [`DEFAULT_TOKEN_TTL_SECS`] and is 1 to [`MAX_TOKEN_TTL_SECS`] (422 otherwise).
//! - **Main API registration** (`POST /v1/elections/{election_id}/registrations`, body
//!   [`InterfaceRegistration`]): voters only; an authority is a 403 and nothing is stored ([EL-03],
//!   [SM-14]). Stored with `registered_via = 'interface'`.
//! - **Token registration**, outside the Main API Bearer layer; the token travels in the JSON body,
//!   never in a path or a query string. `POST /v1/registration/context` (body [`TokenRequest`])
//!   returns [`TokenContext`], all a client needs to build `reg_msg`, without consuming the token.
//!   `POST /v1/registration` (body [`TokenRegistration`]) names no election or external ID: a
//!   token registers only its own participant. Stored with `registered_via = 'token'`. An
//!   unknown, expired, used or removed participant's token is one identical 401.
//! - **Checks**, in this order, while the current attempt is in `ready` (409 otherwise): an
//!   authority with kind `eoa` is a 422 ([EL-02]); the credential is parsed with
//!   [`protocol::credential::Credential`] (422); the PoP is verified against `reg_msg` of the
//!   **current** `attempt_no` before anything is stored (422, [EL-04], [EL-05], [SM-31]); a
//!   credential value already registered in the election, by any participant or role, is a 409
//!   ([EL-01]); a participant that already has a credential is a 409 (D-07).
//! - One transaction: the token is consumed only by a successful registration, so a refused one
//!   leaves it unused. Stored: `credential_kind`, `credential`, `pop`, `pop_attempt_no`,
//!   `registered_via`, `registered_at`. 201 on success.
//! - **Progress** (Main API, `GET /v1/elections/{election_id}/registration-progress`):
//!   `{"voters": {"listed", "registered"}, "authorities": {"listed", "registered"}}`.
//! - `kind` is `p256`, `secp256k1` or `eoa` (the codes 1, 2 and 3 of eligibility §1);
//!   `credential` and `pop` are `0x` and lowercase hex ([DF-19]).
//! - No error body, log line or `Debug` output holds a token or an external ID.

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// **Proposed:** a token's lifetime when `ttl_secs` is left out: 7 days.
pub const DEFAULT_TOKEN_TTL_SECS: i64 = 7 * 86_400;
/// **Proposed:** the longest `ttl_secs`: 30 days.
pub const MAX_TOKEN_TTL_SECS: i64 = 30 * 86_400;

/// A one-time registration token, `0x` and 64 lowercase hex digits. `Debug` never shows it.
#[derive(Clone, Deserialize, Serialize)]
#[serde(transparent)]
pub struct RegistrationToken(String);

impl fmt::Debug for RegistrationToken {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!("pending #36: redacted Debug (#140)")
    }
}

/// Body of `POST /v1/elections/{election_id}/registration-tokens`. `Debug` never shows the
/// external ID.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueToken {
    /// The participant's external ID ([DF-18]).
    pub external_id: String,
    /// `voter` or `authority`.
    pub role: String,
    /// Lifetime in seconds, 1 to [`MAX_TOKEN_TTL_SECS`]; [`DEFAULT_TOKEN_TTL_SECS`] by default.
    pub ttl_secs: Option<i64>,
}

impl fmt::Debug for IssueToken {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!("pending #36: redacted Debug (#140)")
    }
}

/// Response of `POST /v1/elections/{election_id}/registration-tokens`: the token, shown only
/// here. `Debug` never shows it.
#[derive(Serialize)]
pub struct IssuedToken {
    /// The token.
    pub token: RegistrationToken,
    /// Expiry, Unix seconds.
    pub expires_at: i64,
}

impl fmt::Debug for IssuedToken {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!("pending #36: redacted Debug (#140)")
    }
}

/// Body of `POST /v1/elections/{election_id}/registrations`. `Debug` never shows the external ID.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceRegistration {
    /// The participant's external ID ([DF-18]).
    pub external_id: String,
    /// `voter`; `authority` is a 403 ([EL-03]).
    pub role: String,
    /// `p256`, `secp256k1` or `eoa`.
    pub kind: String,
    /// The credential value, `0x` and lowercase hex.
    pub credential: String,
    /// The PoP over `reg_msg`, `0x` and lowercase hex.
    pub pop: String,
}

impl fmt::Debug for InterfaceRegistration {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!("pending #36: redacted Debug (#140)")
    }
}

/// Body of `POST /v1/registration/context`. `Debug` never shows the token.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenRequest {
    /// The token.
    pub token: RegistrationToken,
}

/// Response of `POST /v1/registration/context`: the fields of `reg_msg` but the credential.
/// `Debug` never shows the external ID.
#[derive(Serialize)]
pub struct TokenContext {
    /// `CORE_INSTANCE_ID`, `0x` and 64 lowercase hex digits.
    pub core_instance_id: String,
    /// The election's UUID v7.
    pub election_id: Uuid,
    /// The current attempt's number.
    pub attempt_no: u32,
    /// The participant's external ID.
    pub external_id: String,
    /// `voter` or `authority`.
    pub role: String,
}

impl fmt::Debug for TokenContext {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!("pending #36: redacted Debug (#140)")
    }
}

/// Body of `POST /v1/registration`: no election and no external ID, the token names both.
/// `Debug` never shows the token.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenRegistration {
    /// The token.
    pub token: RegistrationToken,
    /// `p256`, `secp256k1` or `eoa`; authorities `p256` or `secp256k1` ([EL-02]).
    pub kind: String,
    /// The credential value, `0x` and lowercase hex.
    pub credential: String,
    /// The PoP over `reg_msg`, `0x` and lowercase hex.
    pub pop: String,
}
