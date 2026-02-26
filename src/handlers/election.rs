use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use sqlx::PgPool;

use crate::crypto::{AppResult, generate_crs, generate_keys, generate_tfhe_config, serialize_data};
use crate::models::InitPayload;

#[utoipa::path(
    post,
    path = "/init_key_gen/{election_id}",
    tag = "Election",
    params(
        ("election_id" = i32, Path, description = "Election ID")
    ),
    request_body = InitPayload,
    responses(
        (status = 201, description = "Keys generated successfully"),
        (status = 500, description = "Internal server error", body = String)
    )
)]
pub async fn init_key_gen(
    Path(election_id): Path<i32>,
    State(dbpool): State<PgPool>,
    Json(payload): Json<InitPayload>,
) -> AppResult<StatusCode> {
    // Generate TFHE configuration and keys
    let config = generate_tfhe_config();
    let crs = generate_crs(config)?;
    let (client_key, public_key) = generate_keys(config)?;

    // Serialize all components
    let crs_bin = serialize_data(&crs, "CRS")?;
    let client_key_bin = serialize_data(&client_key, "Client key")?;
    let public_key_bin = serialize_data(&public_key, "Public key")?;

    // Save to database
    sqlx::query!(
        r#"
            INSERT INTO election (external_election_id, election_type, specification,
            public_key, secret_key, crs)
            VALUES ($1, $2, $3, $4, $5, $6)
        "#,
        election_id,
        payload.election_type as i16,
        serde_json::to_value(payload.specifications).unwrap(),
        public_key_bin,
        client_key_bin,
        crs_bin,
    )
    .execute(&dbpool)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(StatusCode::CREATED)
}
