//! Participants: the Main API endpoints that add, remove and list voters and authorities by
//! external ID while the election's current attempt is in Ready (`src/Design.md` §4, group
//! Participants). The rules and the **Proposed** limits are in [`crate::registry`]. External IDs
//! travel in JSON bodies, never in paths or query strings.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use protocol::ids::{ElectionId, Uuid7};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use super::AppState;
use crate::error::{ApiError, ApiJson, ApiPath, ApiQuery, ErrorBody};
use crate::registry::{
    self, AddParticipants, DEFAULT_PAGE, MAX_PAGE, ParticipantPage, RemoveParticipants,
};

/// Body of the add response.
#[derive(Serialize, ToSchema)]
pub struct Added {
    /// How many participants were added.
    added: usize,
}

/// Body of the remove response.
#[derive(Serialize, ToSchema)]
pub struct Removed {
    /// How many participants were removed.
    removed: usize,
}

/// Query of `GET /v1/elections/{election_id}/participants`.
#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListQuery {
    /// The `next` of the previous page (a UUID v7); the first page when left out.
    #[param(value_type = Option<String>)]
    after: Option<Uuid7>,
    /// How many participants at most, 1 to 1000; 100 by default.
    limit: Option<u32>,
    /// Only `voter` or only `authority`; both when left out.
    role: Option<String>,
}

/// Adds voters and authorities, 1 to 1000 per request, all or none. Needs the current attempt in
/// `ready`. Weight: authorities 0; voters 1 while the ballot type's weighting is `none`.
#[utoipa::path(
    post,
    path = "/v1/elections/{election_id}/participants",
    tag = "Participants",
    params(("election_id" = String, Path, description = "The election's UUID v7, hyphenated lowercase")),
    request_body = AddParticipants,
    security(("bearer" = [])),
    responses(
        (status = 201, description = "All participants were added", body = Added),
        (status = 400, description = "Invalid election ID or malformed JSON body", body = ErrorBody),
        (status = 401, description = "Missing or invalid token", body = ErrorBody),
        (status = 404, description = "No such election", body = ErrorBody),
        (status = 409, description = "The attempt is not in ready, or a participant is named twice or already in the election", body = ErrorBody),
        (status = 422, description = "Invalid external ID ([DF-18]), role, weight or batch size", body = ErrorBody)
    )
)]
pub async fn add(
    State(state): State<AppState>,
    ApiPath(election): ApiPath<ElectionId>,
    ApiJson(body): ApiJson<AddParticipants>,
) -> Result<(StatusCode, Json<Added>), ApiError> {
    let added = registry::add(&state.db, election.into(), &body).await?;
    Ok((StatusCode::CREATED, Json(Added { added })))
}

/// Removes participants and their registration tokens, 1 to 1000 per request, all or none. Needs
/// the current attempt in `ready`. A POST because external IDs never travel in paths or query
/// strings.
#[utoipa::path(
    post,
    path = "/v1/elections/{election_id}/participants/remove",
    tag = "Participants",
    params(("election_id" = String, Path, description = "The election's UUID v7, hyphenated lowercase")),
    request_body = RemoveParticipants,
    security(("bearer" = [])),
    responses(
        (status = 200, description = "All participants were removed", body = Removed),
        (status = 400, description = "Invalid election ID or malformed JSON body", body = ErrorBody),
        (status = 401, description = "Missing or invalid token", body = ErrorBody),
        (status = 404, description = "No such election, or a participant is not in it", body = ErrorBody),
        (status = 409, description = "The attempt is not in ready, or a participant is named twice", body = ErrorBody),
        (status = 422, description = "Invalid external ID ([DF-18]), role or batch size", body = ErrorBody)
    )
)]
pub async fn remove(
    State(state): State<AppState>,
    ApiPath(election): ApiPath<ElectionId>,
    ApiJson(body): ApiJson<RemoveParticipants>,
) -> Result<Json<Removed>, ApiError> {
    let removed = registry::remove(&state.db, election.into(), &body).await?;
    Ok(Json(Removed { removed }))
}

/// Lists the election's participants in pages (keyset on `participant_id`): external ID, role,
/// weight, credential kind and registration time; never the proof of possession.
#[utoipa::path(
    get,
    path = "/v1/elections/{election_id}/participants",
    tag = "Participants",
    params(
        ("election_id" = String, Path, description = "The election's UUID v7, hyphenated lowercase"),
        ListQuery
    ),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "A page of participants", body = ParticipantPage),
        (status = 400, description = "Invalid election ID or query", body = ErrorBody),
        (status = 401, description = "Missing or invalid token", body = ErrorBody),
        (status = 404, description = "No such election", body = ErrorBody)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    ApiPath(election): ApiPath<ElectionId>,
    ApiQuery(query): ApiQuery<ListQuery>,
) -> Result<Json<ParticipantPage>, ApiError> {
    let limit = query.limit.unwrap_or(DEFAULT_PAGE);
    if !(1..=MAX_PAGE).contains(&limit) {
        return Err(ApiError::BadRequest(format!(
            "limit must be 1 to {MAX_PAGE}"
        )));
    }
    let role = query.role.as_deref();
    if role.is_some_and(|r| r != "voter" && r != "authority") {
        return Err(ApiError::BadRequest(
            "role must be voter or authority".into(),
        ));
    }
    let page = registry::list(
        &state.db,
        election.into(),
        query.after.map(Into::into),
        limit,
        role,
    )
    .await?;
    Ok(Json(page))
}
