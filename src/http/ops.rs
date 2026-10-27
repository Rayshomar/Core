//! Operations endpoints: liveness and readiness (`src/Design.md` §4).

use std::collections::BTreeMap;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use serde::Serialize;
use utoipa::ToSchema;

use super::AppState;
use crate::error::{ApiError, ErrorBody};

/// How long the readiness check waits for the database.
const DATABASE_CHECK_TIMEOUT: Duration = Duration::from_secs(2);

/// Body of `GET /v1/health`.
#[derive(Serialize, ToSchema)]
pub struct Health {
    /// Always `ok`.
    status: &'static str,
}

/// Body of a successful `GET /v1/ready`.
#[derive(Serialize, ToSchema)]
pub struct Readiness {
    /// Always `ready`.
    status: &'static str,
    /// Result of each check, by name; later tasks add theirs.
    checks: BTreeMap<String, String>,
}

/// Liveness: answers as long as the process serves HTTP.
#[utoipa::path(
    get,
    path = "/v1/health",
    tag = "Operations",
    responses(
        (status = 200, description = "The service is running", body = Health)
    )
)]
pub async fn health() -> Json<Health> {
    Json(Health { status: "ok" })
}

/// Readiness: the dependencies answer. Checks so far: `database` (`SELECT 1`), and per configured
/// secret `operator_key` and `kek` (the secret backend still serves the key loaded at start-up).
///
/// A failing check returns 503 with the failing checks in the message, never the cause.
#[utoipa::path(
    get,
    path = "/v1/ready",
    tag = "Operations",
    responses(
        (status = 200, description = "Every check passed", body = Readiness),
        (status = 503, description = "A check failed", body = ErrorBody)
    )
)]
pub async fn ready(State(state): State<AppState>) -> Result<Json<Readiness>, ApiError> {
    let query = sqlx::query("SELECT 1").execute(&state.db);
    let database = match tokio::time::timeout(DATABASE_CHECK_TIMEOUT, query).await {
        Ok(Ok(_)) => "ok",
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "readiness: database check failed");
            "failed"
        }
        Err(_) => {
            tracing::warn!("readiness: database check timed out");
            "failed"
        }
    };
    let mut checks = BTreeMap::from([("database".to_owned(), database.to_owned())]);
    if let Some(secrets) = &state.secrets {
        for (name, ok) in secrets.check().await {
            if !ok {
                tracing::warn!(check = name, "readiness: secret check failed");
            }
            checks.insert(name.to_owned(), if ok { "ok" } else { "failed" }.to_owned());
        }
    }

    let failed: Vec<&str> = checks
        .iter()
        .filter(|(_, result)| *result != "ok")
        .map(|(name, _)| name.as_str())
        .collect();
    if failed.is_empty() {
        Ok(Json(Readiness {
            status: "ready",
            checks,
        }))
    } else {
        Err(ApiError::ServiceUnavailable(format!(
            "not ready: {}",
            failed.join(", ")
        )))
    }
}
