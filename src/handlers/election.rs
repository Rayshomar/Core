use axum::{extract::State, http::StatusCode, Json};
use sqlx::PgPool;

use crate::crypto::{deserialize_data, generate_crs, generate_keys, generate_tfhe_config, serialize_data, AppResult};
use crate::models::InitPayload;

pub async fn init_key_gen(
    axum::extract::Path(election_id): axum::extract::Path<i32>,
    State(dbpool): State<PgPool>,
    Json(payload): Json<InitPayload>,
) -> AppResult<StatusCode> {
    // Generate TFHE configuration and keys
    let config = generate_tfhe_config();
    let crs = generate_crs(config)?;
    let (client_key, server_key, public_key) = generate_keys(config)?;

    // Serialize all components
    let crs_bin = serialize_data(&crs, "CRS")?;
    let client_key_bin = serialize_data(&client_key, "Client key")?;
    let server_key_bin = serialize_data(&server_key, "Server key")?;
    let public_key_bin = serialize_data(&public_key, "Public key")?;

    // Save to database
    sqlx::query!(
        r#"
            INSERT INTO election (external_election_id, election_type, specification,
            public_key, secret_key, server_key, crs)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
        "#,
        election_id,
        payload.election_type as i16,
        serde_json::to_value(payload.specifications).unwrap(),
        public_key_bin,
        client_key_bin,
        server_key_bin,
        crs_bin,
    )
    .execute(&dbpool)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(StatusCode::CREATED)
}
