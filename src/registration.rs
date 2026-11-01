//! One-time registration tokens and credential registration in Ready (eligibility §1–2, BA-08,
//! BA-18 point 2, `db/Design.md` §4.5, §4.18). The conformance tests are
//! `tests/registration_conformance.rs`; the endpoints are in `http::registration`.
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
//!   unknown, expired, used or removed participant's token is one identical 401, checked first.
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
//!
//! Concurrency: a registration holds its token row and its participant row `FOR UPDATE` and the
//! current attempt `FOR SHARE` until the commit, so a token registers once and the attempt cannot
//! leave `ready` in between; the unique index on `(election_id, credential)` turns a race between
//! two participants into the same 409 ([EL-01]).

use std::fmt;

use alloy_primitives::{B256, Bytes, FixedBytes, hex};
use chacha20poly1305::aead::OsRng;
use chacha20poly1305::aead::rand_core::RngCore;
use protocol::credential::Credential;
use protocol::encoding::{CredentialKind, reg_msg};
use protocol::ids::StrictHex;
use protocol::signature::verify_pop;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use utoipa::ToSchema;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::elections::{Problems, db_kind, external_id};
use crate::error::ApiError;

/// **Proposed:** a token's lifetime when `ttl_secs` is left out: 7 days.
pub const DEFAULT_TOKEN_TTL_SECS: i64 = 7 * 86_400;
/// **Proposed:** the longest `ttl_secs`: 30 days.
pub const MAX_TOKEN_TTL_SECS: i64 = 30 * 86_400;

/// A one-time registration token, `0x` and 64 lowercase hex digits. `Debug` never shows it, and
/// its text is zeroized on drop.
#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(transparent)]
pub struct RegistrationToken(String);

impl fmt::Debug for RegistrationToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RegistrationToken(<redacted>)")
    }
}

impl Drop for RegistrationToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl RegistrationToken {
    /// A fresh token from the OS RNG and the SHA-256 of its 32 bytes, the only form stored.
    fn generate() -> (Self, Vec<u8>) {
        let mut raw = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(raw.as_mut());
        let hash = Sha256::digest(raw.as_ref()).to_vec();
        (Self(hex::encode_prefixed(raw.as_ref())), hash)
    }

    /// The SHA-256 of the token's 32 bytes, or `None` if it is not `0x` and 64 lowercase hex
    /// digits. A 256-bit random token is looked up by this digest: no constant-time scan needed.
    fn digest(&self) -> Option<Vec<u8>> {
        let digits = self.0.strip_prefix("0x")?;
        if digits.len() != 64
            || !digits
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        let mut raw = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(digits, raw.as_mut()).ok()?;
        Some(Sha256::digest(raw.as_ref()).to_vec())
    }
}

/// Body of `POST /v1/elections/{election_id}/registration-tokens`. `Debug` never shows the
/// external ID.
#[derive(Deserialize, ToSchema)]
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
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssueToken")
            .field("external_id", &"<redacted>")
            .field("role", &self.role)
            .field("ttl_secs", &self.ttl_secs)
            .finish()
    }
}

/// Response of `POST /v1/elections/{election_id}/registration-tokens`: the token, shown only
/// here. `Debug` never shows it.
#[derive(Serialize, ToSchema)]
pub struct IssuedToken {
    /// The token.
    #[schema(value_type = String)]
    pub token: RegistrationToken,
    /// Expiry, Unix seconds.
    pub expires_at: i64,
}

impl fmt::Debug for IssuedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedToken")
            .field("token", &self.token)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Body of `POST /v1/elections/{election_id}/registrations`. `Debug` never shows the external ID.
#[derive(Deserialize, ToSchema)]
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
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InterfaceRegistration")
            .field("external_id", &"<redacted>")
            .field("role", &self.role)
            .field("kind", &self.kind)
            .field("credential", &self.credential)
            .field("pop", &self.pop)
            .finish()
    }
}

/// Body of `POST /v1/registration/context`. `Debug` never shows the token.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TokenRequest {
    /// The token.
    #[schema(value_type = String)]
    pub token: RegistrationToken,
}

/// Response of `POST /v1/registration/context`: the fields of `reg_msg` but the credential.
/// `Debug` never shows the external ID.
#[derive(Serialize, ToSchema)]
pub struct TokenContext {
    /// `CORE_INSTANCE_ID`, `0x` and 64 lowercase hex digits.
    pub core_instance_id: String,
    /// The election's UUID v7.
    #[schema(value_type = String)]
    pub election_id: Uuid,
    /// The current attempt's number.
    pub attempt_no: u32,
    /// The participant's external ID.
    pub external_id: String,
    /// `voter` or `authority`.
    pub role: String,
}

impl fmt::Debug for TokenContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenContext")
            .field("core_instance_id", &self.core_instance_id)
            .field("election_id", &self.election_id)
            .field("attempt_no", &self.attempt_no)
            .field("external_id", &"<redacted>")
            .field("role", &self.role)
            .finish()
    }
}

/// Body of `POST /v1/registration`: no election and no external ID, the token names both.
/// `Debug` never shows the token.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TokenRegistration {
    /// The token.
    #[schema(value_type = String)]
    pub token: RegistrationToken,
    /// `p256`, `secp256k1` or `eoa`; authorities `p256` or `secp256k1` ([EL-02]).
    pub kind: String,
    /// The credential value, `0x` and lowercase hex.
    pub credential: String,
    /// The PoP over `reg_msg`, `0x` and lowercase hex.
    pub pop: String,
}

/// Response of a successful registration.
#[derive(Debug, Serialize, ToSchema)]
pub struct Registered {
    /// The participant's UUID v7.
    #[schema(value_type = String)]
    pub participant_id: Uuid,
}

/// How many participants of one role are listed, and how many of them have a credential.
#[derive(Debug, Serialize, ToSchema)]
pub struct Counts {
    /// Participants of the role.
    pub listed: i64,
    /// Those with a registered credential.
    pub registered: i64,
}

/// Response of `GET /v1/elections/{election_id}/registration-progress`.
#[derive(Debug, Serialize, ToSchema)]
pub struct Progress {
    /// Voters.
    pub voters: Counts,
    /// Authorities.
    pub authorities: Counts,
}

/// The one answer to every bad token: unknown, malformed, expired, used, or of a removed
/// participant (BA-18 point 2).
fn bad_token() -> ApiError {
    ApiError::Unauthorized("invalid registration token".into())
}

/// A 422 `validation_failed` with a fixed message, never a value of the request.
fn invalid(message: &str) -> ApiError {
    ApiError::Unprocessable {
        code: "validation_failed",
        message: message.into(),
    }
}

fn already_registered() -> ApiError {
    ApiError::Conflict(
        "the participant already has a credential; replacement is not supported until #59".into(),
    )
}

fn not_ready() -> ApiError {
    ApiError::Conflict("the election's current attempt is not in ready".into())
}

fn role(p: &mut Problems, given: &str) -> &'static str {
    match given {
        "voter" => "voter",
        "authority" => "authority",
        _ => {
            p.add("role", "must be voter or authority");
            "voter"
        }
    }
}

/// A participant with the election's current attempt, as a registration needs it.
#[derive(sqlx::FromRow)]
struct Target {
    participant_id: Uuid,
    election_id: Uuid,
    external_id: String,
    role: String,
    registered: bool,
    attempt_no: i32,
    state: String,
}

/// The query of a [`Target`] with the `tail` appended: a macro, because sqlx takes only literal
/// SQL.
macro_rules! target {
    ($tail:literal) => {
        concat!(
            "SELECT p.id AS participant_id, p.election_id, p.external_id, p.role::text AS role,
        p.credential IS NOT NULL AS registered, a.attempt_no, a.state::text AS state
    FROM participant p
    JOIN election e ON e.id = p.election_id
    JOIN election_attempt a ON a.id = e.current_attempt_id ",
            $tail
        )
    };
}

/// Issues a token for the participant ([`IssueToken`]); see the module's rules.
pub async fn issue(
    db: &PgPool,
    election: Uuid,
    body: &IssueToken,
) -> Result<IssuedToken, ApiError> {
    let mut p = Problems::default();
    let external = external_id(&mut p, "external_id", Some(&body.external_id));
    let role = role(&mut p, &body.role);
    let ttl = body.ttl_secs.unwrap_or(DEFAULT_TOKEN_TTL_SECS);
    if !(1..=MAX_TOKEN_TTL_SECS).contains(&ttl) {
        p.add("ttl_secs", format!("must be 1 to {MAX_TOKEN_TTL_SECS}"));
    }
    p.finish()?;

    let mut tx = db.begin().await.map_err(ApiError::internal)?;
    let target: Target = sqlx::query_as(target!(
        "WHERE p.election_id = $1 AND p.external_id = $2
           AND p.role = $3::text::participant_role
         FOR SHARE OF p, a"
    ))
    .bind(election)
    .bind(&external)
    .bind(role)
    .fetch_optional(&mut *tx)
    .await
    .map_err(ApiError::internal)?
    .ok_or_else(|| ApiError::NotFound("no such election or participant".into()))?;
    if target.state != "ready" {
        return Err(not_ready());
    }
    if target.registered {
        return Err(already_registered());
    }

    let (token, hash) = RegistrationToken::generate();
    let expires_at: i64 = sqlx::query_scalar(
        "INSERT INTO registration_token (id, participant_id, token_hash, expires_at)
         VALUES ($1, $2, $3, now() + $4::bigint::float8 * interval '1 second')
         RETURNING EXTRACT(EPOCH FROM expires_at)::bigint",
    )
    .bind(Uuid::now_v7())
    .bind(target.participant_id)
    .bind(hash)
    .bind(ttl)
    .fetch_one(&mut *tx)
    .await
    .map_err(ApiError::internal)?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(IssuedToken { token, expires_at })
}

/// The fields of `reg_msg` for the token's participant, without consuming the token.
pub async fn context(
    db: &PgPool,
    core_instance_id: &str,
    token: &RegistrationToken,
) -> Result<TokenContext, ApiError> {
    let hash = token.digest().ok_or_else(bad_token)?;
    let target: Target = sqlx::query_as(target!(
        "JOIN registration_token t ON t.participant_id = p.id
         WHERE t.token_hash = $1 AND t.used_at IS NULL AND t.expires_at > now()"
    ))
    .bind(hash)
    .fetch_optional(db)
    .await
    .map_err(ApiError::internal)?
    .ok_or_else(bad_token)?;
    Ok(TokenContext {
        core_instance_id: core_instance_id.to_owned(),
        election_id: target.election_id,
        attempt_no: u32::try_from(target.attempt_no).map_err(ApiError::internal)?,
        external_id: target.external_id,
        role: target.role,
    })
}

/// Registers a voter's credential through the Main API ([`InterfaceRegistration`]); an authority
/// is a 403 ([EL-03], [SM-14]).
pub async fn register_interface(
    db: &PgPool,
    core_instance_id: B256,
    election: Uuid,
    body: &InterfaceRegistration,
) -> Result<Registered, ApiError> {
    let mut p = Problems::default();
    let external = external_id(&mut p, "external_id", Some(&body.external_id));
    let role = role(&mut p, &body.role);
    p.finish()?;
    if role == "authority" {
        return Err(ApiError::Forbidden(
            "authorities register only with a registration token".into(),
        ));
    }

    let mut tx = db.begin().await.map_err(ApiError::internal)?;
    let target: Target = sqlx::query_as(target!(
        "WHERE p.election_id = $1 AND p.external_id = $2 AND p.role = 'voter'
         FOR UPDATE OF p FOR SHARE OF a"
    ))
    .bind(election)
    .bind(&external)
    .fetch_optional(&mut *tx)
    .await
    .map_err(ApiError::internal)?
    .ok_or_else(|| ApiError::NotFound("no such election or participant".into()))?;
    let submission = Submission {
        kind: &body.kind,
        credential: &body.credential,
        pop: &body.pop,
    };
    register(&mut tx, core_instance_id, &target, &submission, "interface").await?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(Registered {
        participant_id: target.participant_id,
    })
}

/// Registers the credential of the token's participant ([`TokenRegistration`]) and consumes the
/// token, in one transaction.
pub async fn register_token(
    db: &PgPool,
    core_instance_id: B256,
    body: &TokenRegistration,
) -> Result<Registered, ApiError> {
    let hash = body.token.digest().ok_or_else(bad_token)?;
    let mut tx = db.begin().await.map_err(ApiError::internal)?;
    // A concurrent use of the token waits for this row lock, then finds the token used: a 401.
    let target: Target = sqlx::query_as(target!(
        "JOIN registration_token t ON t.participant_id = p.id
         WHERE t.token_hash = $1 AND t.used_at IS NULL AND t.expires_at > now()
         FOR UPDATE OF t, p FOR SHARE OF a"
    ))
    .bind(&hash)
    .fetch_optional(&mut *tx)
    .await
    .map_err(ApiError::internal)?
    .ok_or_else(bad_token)?;
    let submission = Submission {
        kind: &body.kind,
        credential: &body.credential,
        pop: &body.pop,
    };
    register(&mut tx, core_instance_id, &target, &submission, "token").await?;
    sqlx::query("UPDATE registration_token SET used_at = now() WHERE token_hash = $1")
        .bind(&hash)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(Registered {
        participant_id: target.participant_id,
    })
}

/// The credential fields of a registration request.
struct Submission<'a> {
    kind: &'a str,
    credential: &'a str,
    pop: &'a str,
}

/// The checks of both paths, in the module's order, then the write; `tx` holds the participant
/// row and the attempt locked.
async fn register(
    tx: &mut PgConnection,
    core_instance_id: B256,
    target: &Target,
    s: &Submission<'_>,
    via: &'static str,
) -> Result<(), ApiError> {
    if target.state != "ready" {
        return Err(not_ready());
    }
    let kind = match s.kind {
        "p256" => CredentialKind::P256,
        "secp256k1" => CredentialKind::Secp256k1,
        "eoa" => CredentialKind::Eoa,
        _ => return Err(invalid("kind: must be p256, secp256k1 or eoa")),
    };
    // [EL-02]: an authority's key lives in its key-holder agent, never in a wallet.
    if target.role == "authority" && kind == CredentialKind::Eoa {
        return Err(invalid(
            "kind: an authority registers a p256 or secp256k1 key, never an eoa",
        ));
    }
    let credential = Bytes::from_strict_hex(s.credential)
        .ok()
        .and_then(|v| Credential::new(kind, &v).ok())
        .ok_or_else(|| invalid("credential: must be a valid credential of this kind"))?;
    let pop =
        Bytes::from_strict_hex(s.pop).map_err(|_| invalid("pop: must be 0x and lowercase hex"))?;

    // [EL-04] [EL-05] [SM-31]: the PoP of the current attempt, verified before anything is stored.
    let attempt_no = u32::try_from(target.attempt_no).map_err(ApiError::internal)?;
    let msg = reg_msg(
        core_instance_id,
        FixedBytes::from(target.election_id.into_bytes()),
        attempt_no,
        &target.external_id,
        kind.into(),
        credential.value(),
    );
    if !verify_pop(kind, credential.value(), msg, &pop) {
        return Err(invalid(
            "pop: is not a proof of possession of the credential for the current attempt",
        ));
    }

    let taken =
        || ApiError::Conflict("the credential is already registered in the election".into());
    // [EL-01]: any participant of the election, of either role and any kind.
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM participant WHERE election_id = $1 AND credential = $2)",
    )
    .bind(target.election_id)
    .bind(credential.value())
    .fetch_one(&mut *tx)
    .await
    .map_err(ApiError::internal)?;
    if exists {
        return Err(taken());
    }
    if target.registered {
        return Err(already_registered());
    }
    sqlx::query(
        "UPDATE participant SET credential_kind = $2::text::credential_kind, credential = $3,
             pop = $4, pop_attempt_no = $5, registered_via = $6::text::registration_channel,
             registered_at = now(), updated_at = now()
         WHERE id = $1",
    )
    .bind(target.participant_id)
    .bind(s.kind)
    .bind(credential.value())
    .bind(pop.as_ref())
    .bind(target.attempt_no)
    .bind(via)
    .execute(&mut *tx)
    .await
    .map_err(|e| match db_kind(&e) {
        // A concurrent registration of the same value in another participant's row.
        Some(sqlx::error::ErrorKind::UniqueViolation) => taken(),
        _ => ApiError::internal(e),
    })?;
    Ok(())
}

/// The registration progress of the election.
pub async fn progress(db: &PgPool, election: Uuid) -> Result<Progress, ApiError> {
    let row: Option<(i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT count(p.id) FILTER (WHERE p.role = 'voter'),
                count(p.id) FILTER (WHERE p.role = 'voter' AND p.credential IS NOT NULL),
                count(p.id) FILTER (WHERE p.role = 'authority'),
                count(p.id) FILTER (WHERE p.role = 'authority' AND p.credential IS NOT NULL)
         FROM election e LEFT JOIN participant p ON p.election_id = e.id
         WHERE e.id = $1 GROUP BY e.id",
    )
    .bind(election)
    .fetch_optional(db)
    .await
    .map_err(ApiError::internal)?;
    let (vl, vr, al, ar) = row.ok_or_else(|| ApiError::NotFound("no such election".into()))?;
    Ok(Progress {
        voters: Counts {
            listed: vl,
            registered: vr,
        },
        authorities: Counts {
            listed: al,
            registered: ar,
        },
    })
}
