//! Organizations and elections: the Main API endpoints that create and read them and edit an
//! election while its current attempt is in Ready (`src/Design.md` §4, group Elections). The
//! rules and the **Proposed** error codes are in [`crate::elections`].

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use protocol::ids::ElectionId;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::AppState;
use crate::elections::{self, Created, Election, ElectionBody};
use crate::error::{ApiError, ApiJson, ApiPath, ErrorBody};

/// Body of `POST /v1/organizations`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewOrganization {
    /// Opaque external ID of the organization, 1 to 128 printable ASCII characters ([DF-18]).
    external_id: Option<String>,
}

/// An organization.
#[derive(Serialize, ToSchema)]
pub struct Organization {
    /// UUID v7.
    #[schema(value_type = String)]
    organization_id: Uuid,
}

/// Creates the organization with this external ID. Idempotent: the same external ID returns the
/// same `organization_id`.
#[utoipa::path(
    post,
    path = "/v1/organizations",
    tag = "Elections",
    request_body = NewOrganization,
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The organization, new or existing", body = Organization),
        (status = 400, description = "Malformed JSON body", body = ErrorBody),
        (status = 401, description = "Missing or invalid token", body = ErrorBody),
        (status = 422, description = "Invalid external ID ([DF-18])", body = ErrorBody)
    )
)]
pub async fn create_organization(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<NewOrganization>,
) -> Result<Json<Organization>, ApiError> {
    let organization_id =
        elections::create_organization(&state.db, body.external_id.as_deref()).await?;
    Ok(Json(Organization { organization_id }))
}

/// Creates an election and its attempt 1 in `ready`.
///
/// Defaults are **provisional**: `max_ballots_per_leaf` 10, `min_counted` 1, `dkg_round_secs`
/// 600, the four other windows 3600, `registration_mode` `interface_or_token`, `report_invalid`
/// false, `mapping_retention_days` 0. Unsupported values are refused with a 422 whose code names
/// the issue that lifts the refusal: `ballot_type_pending_58`, `revote_policy_pending_61`,
/// `registration_mode_pending_59`, `storage_strategy_pending_56`, `target_pending_52`.
#[utoipa::path(
    post,
    path = "/v1/elections",
    tag = "Elections",
    request_body = ElectionBody,
    security(("bearer" = [])),
    responses(
        (status = 201, description = "The election and its attempt 1", body = Created),
        (status = 400, description = "Malformed JSON body", body = ErrorBody),
        (status = 401, description = "Missing or invalid token", body = ErrorBody),
        (status = 404, description = "No such organization", body = ErrorBody),
        (status = 409, description = "The organization already has an election with this external ID", body = ErrorBody),
        (status = 422, description = "Invalid values or a staging refusal", body = ErrorBody)
    )
)]
pub async fn create_election(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<ElectionBody>,
) -> Result<(StatusCode, Json<Created>), ApiError> {
    Ok((
        StatusCode::CREATED,
        Json(elections::create(&state.db, &body).await?),
    ))
}

/// Reads an election: its configuration and its current attempt's number and state.
#[utoipa::path(
    get,
    path = "/v1/elections/{election_id}",
    tag = "Elections",
    params(("election_id" = String, Path, description = "The election's UUID v7, hyphenated lowercase")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The election", body = Election),
        (status = 400, description = "Invalid election ID", body = ErrorBody),
        (status = 401, description = "Missing or invalid token", body = ErrorBody),
        (status = 404, description = "No such election", body = ErrorBody)
    )
)]
pub async fn get_election(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<ElectionId>,
) -> Result<Json<Election>, ApiError> {
    Ok(Json(elections::get(&state.db, id.into()).await?))
}

/// Edits any configuration field while the current attempt is in `ready`; fields left out keep
/// their value. `organization_id` and `external_id` cannot be changed.
#[utoipa::path(
    patch,
    path = "/v1/elections/{election_id}",
    tag = "Elections",
    params(("election_id" = String, Path, description = "The election's UUID v7, hyphenated lowercase")),
    request_body = ElectionBody,
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The election after the edit", body = Election),
        (status = 400, description = "Invalid election ID or malformed JSON body", body = ErrorBody),
        (status = 401, description = "Missing or invalid token", body = ErrorBody),
        (status = 404, description = "No such election", body = ErrorBody),
        (status = 409, description = "The current attempt is not in ready", body = ErrorBody),
        (status = 422, description = "Invalid values, an immutable field or a staging refusal", body = ErrorBody)
    )
)]
pub async fn edit_election(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<ElectionId>,
    ApiJson(body): ApiJson<ElectionBody>,
) -> Result<Json<Election>, ApiError> {
    Ok(Json(elections::edit(&state.db, id.into(), &body).await?))
}
