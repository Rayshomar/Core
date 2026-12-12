//! Registration tokens and credential registration (`src/Design.md` §4, group Participants): the
//! Main API endpoints that issue tokens, register voters and report progress, and the token
//! endpoints a participant's client calls without the Main API Bearer token. The rules and the
//! **Proposed** status codes are in [`crate::registration`]. Tokens and external IDs travel only
//! in JSON bodies.

use alloy_primitives::B256;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use protocol::ids::ElectionId;

use super::AppState;
use crate::error::{ApiError, ApiJson, ApiPath, ErrorBody};
use crate::registration::{
    self, InterfaceRegistration, IssueToken, IssuedToken, Progress, Registered, TokenContext,
    TokenRegistration, TokenRequest,
};

/// `CORE_INSTANCE_ID` as the `bytes32` of `reg_msg`; validated at start-up.
pub(super) fn core_instance_id(state: &AppState) -> Result<B256, ApiError> {
    state
        .config
        .core_instance_id
        .parse()
        .map_err(ApiError::internal)
}

/// Issues a one-time registration token for a participant without a credential, while the
/// current attempt is in `ready`. The token (32 random bytes, `0x` and 64 lowercase hex digits)
/// is returned only here; Core-API keeps only its SHA-256. `ttl_secs` is 1 to 2,592,000 (30
/// days), 604,800 (7 days) by default (**Proposed**, BA-18).
#[utoipa::path(
    post,
    path = "/v1/elections/{election_id}/registration-tokens",
    tag = "Participants",
    params(("election_id" = String, Path, description = "The election's UUID v7, hyphenated lowercase")),
    request_body = IssueToken,
    security(("bearer" = [])),
    responses(
        (status = 201, description = "The token and its expiry", body = IssuedToken),
        (status = 400, description = "Invalid election ID or malformed JSON body", body = ErrorBody),
        (status = 401, description = "Missing or invalid token", body = ErrorBody),
        (status = 404, description = "No such election or participant", body = ErrorBody),
        (status = 409, description = "The attempt is not in ready, or the participant already has a credential (replacement: #59)", body = ErrorBody),
        (status = 422, description = "Invalid external ID ([DF-18]), role or ttl_secs", body = ErrorBody)
    )
)]
pub async fn issue_token(
    State(state): State<AppState>,
    ApiPath(election): ApiPath<ElectionId>,
    ApiJson(body): ApiJson<IssueToken>,
) -> Result<(StatusCode, Json<IssuedToken>), ApiError> {
    let issued = registration::issue(&state.db, election.into(), &body).await?;
    Ok((StatusCode::CREATED, Json(issued)))
}

/// Registers a voter's credential with its proof of possession over `reg_msg` of the current
/// attempt ([EL-04], [EL-05]). Voters only: an authority registers with a token from its
/// key-holder agent, so an authority here is a 403 ([EL-03]). A credential already registered in
/// the election is a 409 ([EL-01]), as is a participant that already has one (**Proposed**).
#[utoipa::path(
    post,
    path = "/v1/elections/{election_id}/registrations",
    tag = "Participants",
    params(("election_id" = String, Path, description = "The election's UUID v7, hyphenated lowercase")),
    request_body = InterfaceRegistration,
    security(("bearer" = [])),
    responses(
        (status = 201, description = "The credential is registered", body = Registered),
        (status = 400, description = "Invalid election ID or malformed JSON body", body = ErrorBody),
        (status = 401, description = "Missing or invalid token", body = ErrorBody),
        (status = 403, description = "An authority: authorities register only with a token ([EL-03])", body = ErrorBody),
        (status = 404, description = "No such election or participant", body = ErrorBody),
        (status = 409, description = "The attempt is not in ready, the credential is registered in the election ([EL-01]), or the participant already has one", body = ErrorBody),
        (status = 422, description = "Invalid external ID, role, kind or credential, or a PoP that does not verify for the current attempt ([EL-04], [EL-05])", body = ErrorBody)
    )
)]
pub async fn register(
    State(state): State<AppState>,
    ApiPath(election): ApiPath<ElectionId>,
    ApiJson(body): ApiJson<InterfaceRegistration>,
) -> Result<(StatusCode, Json<Registered>), ApiError> {
    let cid = core_instance_id(&state)?;
    let registered =
        registration::register_interface(&state.db, cid, election.into(), &body).await?;
    Ok((StatusCode::CREATED, Json(registered)))
}

/// How many voters and authorities are listed, and how many of them have a credential.
#[utoipa::path(
    get,
    path = "/v1/elections/{election_id}/registration-progress",
    tag = "Participants",
    params(("election_id" = String, Path, description = "The election's UUID v7, hyphenated lowercase")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The counts", body = Progress),
        (status = 400, description = "Invalid election ID", body = ErrorBody),
        (status = 401, description = "Missing or invalid token", body = ErrorBody),
        (status = 404, description = "No such election", body = ErrorBody)
    )
)]
pub async fn progress(
    State(state): State<AppState>,
    ApiPath(election): ApiPath<ElectionId>,
) -> Result<Json<Progress>, ApiError> {
    Ok(Json(
        registration::progress(&state.db, election.into()).await?,
    ))
}

/// The fields of `reg_msg` for the token's participant: `CORE_INSTANCE_ID`, the election, the
/// current attempt's number, the external ID and the role. Does not consume the token. No Main
/// API token: the registration token in the body is the credential. A bad token (unknown,
/// malformed, expired, used, or of a removed participant) is one identical 401 (**Proposed**).
#[utoipa::path(
    post,
    path = "/v1/registration/context",
    tag = "Participants",
    request_body = TokenRequest,
    responses(
        (status = 200, description = "The fields of reg_msg but the credential", body = TokenContext),
        (status = 400, description = "Malformed JSON body", body = ErrorBody),
        (status = 401, description = "Bad registration token", body = ErrorBody)
    )
)]
pub async fn token_context(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<TokenRequest>,
) -> Result<Json<TokenContext>, ApiError> {
    let ctx = registration::context(&state.db, &state.config.core_instance_id, &body.token).await?;
    Ok(Json(ctx))
}

/// Registers the credential of the token's participant, voter or authority, and consumes the
/// token; a refused registration leaves it unused. Authorities register a P-256 or secp256k1 key
/// ([EL-02]). The PoP is over `reg_msg` of the current attempt ([EL-04], [EL-05]). No Main API
/// token; the body names no election or external ID (400), since the token names both. The
/// status codes and their order are **Proposed**: a bad token 401; attempt not in ready 409; an
/// invalid kind, credential or PoP 422; the credential registered in the election ([EL-01]) or a
/// participant that already has one 409.
#[utoipa::path(
    post,
    path = "/v1/registration",
    tag = "Participants",
    request_body = TokenRegistration,
    responses(
        (status = 201, description = "The credential is registered", body = Registered),
        (status = 400, description = "Malformed JSON body or an unknown field", body = ErrorBody),
        (status = 401, description = "Bad registration token", body = ErrorBody),
        (status = 409, description = "The attempt is not in ready, the credential is registered in the election ([EL-01]), or the participant already has one", body = ErrorBody),
        (status = 422, description = "An authority's EOA ([EL-02]), an invalid kind or credential, or a PoP that does not verify for the current attempt ([EL-04], [EL-05])", body = ErrorBody)
    )
)]
pub async fn register_with_token(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<TokenRegistration>,
) -> Result<(StatusCode, Json<Registered>), ApiError> {
    let cid = core_instance_id(&state)?;
    let registered = registration::register_token(&state.db, cid, &body).await?;
    Ok((StatusCode::CREATED, Json(registered)))
}
