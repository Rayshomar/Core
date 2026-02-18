use axum::http::StatusCode;
use tfhe::prelude::*;
use tfhe::zk::CompactPkeCrs;
use tfhe::{ClientKey, CompactPublicKey, ConfigBuilder, ServerKey};

pub type AppResult<T> = Result<T, (StatusCode, String)>;

pub fn generate_tfhe_config() -> tfhe::Config {
    let params = tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    let cpk_params = tfhe::shortint::parameters::PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    let casting_params =
        tfhe::shortint::parameters::PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

    ConfigBuilder::with_custom_parameters(params)
        .use_dedicated_compact_public_key_parameters((cpk_params, casting_params))
        .build()
}

pub fn generate_crs(config: tfhe::Config) -> AppResult<CompactPkeCrs> {
    CompactPkeCrs::from_config(config, 64).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("CRS generation failed: {}", e),
        )
    })
}

pub fn generate_keys(config: tfhe::Config) -> AppResult<(ClientKey, ServerKey, CompactPublicKey)> {
    let client_key = ClientKey::generate(config);
    let server_key = ServerKey::new(&client_key);
    let public_key = CompactPublicKey::try_new(&client_key).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Public key generation failed: {}", e),
        )
    })?;

    Ok((client_key, server_key, public_key))
}

pub fn serialize_data<T: serde::Serialize>(data: &T, name: &str) -> AppResult<Vec<u8>> {
    bincode::serialize(data).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("{} serialization failed: {}", name, e),
        )
    })
}

pub fn deserialize_data<'a, T: serde::Deserialize<'a>>(
    data: &'a [u8],
    name: &str,
) -> AppResult<T> {
    bincode::deserialize(data).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to deserialize {}: {}", name, e),
        )
    })
}

pub const ENCRYPTION_METADATA: &[u8] = b"TFHE-rs encryption";
