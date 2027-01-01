//! Main API distribution of the verified release [SM-11] [CO-02] [CO-03].

use axum::{Json, extract::State, response::IntoResponse};
use base64::{Engine, engine::general_purpose::STANDARD};

use super::AppState;
use crate::error::{ApiError, ApiPath};

fn missing() -> ApiError {
    ApiError::NotFound("no such WASM release or artifact".into())
}

/// List module versions, sizes, SHA-256 digests and detached signatures.
/// Verify the canonical manifest against independently configured keys before loading.
#[utoipa::path(get, path = "/v1/wasm/manifest", tag = "Election data",
    security(("bearer" = [])),
    responses((status = 200, description = "Signed distribution", body = Object),
              (status = 401, description = "Invalid token"), (status = 404, description = "No distribution")))]
pub(super) async fn manifest(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(state.wasm.ok_or_else(missing)?.envelope()))
}

/// Download the verified bytes. Content-Digest contains the SHA-256 digest in base64.
#[utoipa::path(get, path = "/v1/wasm/{module}/{version}/{file}", tag = "Election data",
    params(("module" = String, Path), ("version" = String, Path), ("file" = String, Path, description = "Relative path within the module, including target")),
    security(("bearer" = [])),
    responses((status = 200, description = "Verified WASM or JavaScript bytes"),
              (status = 401, description = "Invalid token"), (status = 404, description = "Unknown artifact")))]
pub(super) async fn artifact(
    State(state): State<AppState>,
    ApiPath((module, version, file)): ApiPath<(String, String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let release = state.wasm.ok_or_else(missing)?;
    let (hash, bytes) = release
        .artifact(&module, &version, &file)
        .ok_or_else(missing)?;
    let mime = if file.ends_with(".wasm") {
        "application/wasm"
    } else {
        "text/javascript"
    };
    Ok((
        [
            ("content-type", mime.to_string()),
            (
                "content-digest",
                format!("sha-256=:{}:", STANDARD.encode(hash)),
            ),
        ],
        bytes.clone(),
    ))
}
