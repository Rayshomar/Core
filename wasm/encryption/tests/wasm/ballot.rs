//! JavaScript entry point for the wasm32 ballot conformance case.
#![cfg(all(target_arch = "wasm32", target_os = "unknown"))]

use alloy_primitives::{Address, B256, U256};
use protocol::ballot::single_choice::SingleChoiceJson;
use protocol::ballot::{Params, SingleChoice, Weighting};
use protocol::fhe::{ElectionContext, TfheParams};
use wasm_bindgen::prelude::*;

/// Encrypts a choice against the commitments supplied by the native fixture.
#[wasm_bindgen]
pub fn prove(
    ek: &[u8],
    crs: &[u8],
    ek_hash: &[u8],
    crs_hash: &[u8],
    params_hash: &[u8],
    board: &[u8],
    leaf: &[u8],
) -> Result<Vec<u8>, String> {
    let params = Params::SingleChoice(
        SingleChoice::try_from(SingleChoiceJson {
            candidates: 2,
            allow_blank: false,
            weighting: Weighting::None,
        })
        .unwrap(),
    );
    let context = ElectionContext {
        chain_id: U256::ZERO,
        bbsc_address: Address::from_slice(board),
        attempt: 1,
        ballot_type: params.id().into(),
        params_hash: B256::from_slice(params_hash),
        ek_hash: B256::from_slice(ek_hash),
        crs_hash: B256::from_slice(crs_hash),
        evk_hash: B256::ZERO,
        tfhe_params: TfheParams::V1,
        revote_policy: 1,
        storage_strategy: 1,
        tally_width: 8,
    };
    encryption::encrypt_ballot(&context, &params, ek, crs, B256::from_slice(leaf), 1, &[1])
        .map(|ballot| ballot.ct.to_vec())
        .map_err(|error| format!("{error:?}"))
}
