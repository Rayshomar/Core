//! The built-in public tally fixture from ADR-0071 point 10.

use std::sync::OnceLock;

use alloy_primitives::{Address, B256, U256, hex};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tfhe::FheUint8Id;

use super::{
    ElectionContext, ElectionKeys, TfheObject, TfheParams, crs_max_bits, fixtures, safe_serialize,
};
use crate::ballot::tally::{CountedBallot, tally_v1_stages};
use crate::ballot::{Params, SingleChoice};
use crate::encoding::ballot_metadata;

#[derive(Deserialize)]
struct Vectors {
    computation: String,
    tfhe: String,
    tfhe_params: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    seed: u64,
    ballot_type: String,
    params: SingleChoice,
    tally_width: u8,
    chain_id: u64,
    bbsc: Address,
    ballots: Vec<Vote>,
    digests: Value,
}

#[derive(Deserialize)]
struct Vote {
    leaf: B256,
    weight: u64,
    entries: Vec<u64>,
}

/// Recomputes the small built-in reference vector and checks all its stage digests [BT-16].
/// A process checks its running build once. The result is independent of every election's keys
/// and inputs. Call on a blocking worker.
pub fn check_tally_reference() -> bool {
    static MATCHES: OnceLock<bool> = OnceLock::new();
    *MATCHES.get_or_init(|| reference_matches().unwrap_or(false))
}

fn reference_matches() -> Option<bool> {
    let vectors: Vectors =
        serde_json::from_str(include_str!("../../../test-vectors/tally-v1.json")).ok()?;
    let tfhe_params = TfheParams::V1;
    if vectors.computation != "tally/v1"
        || vectors.tfhe != "1.8.1"
        || vectors.tfhe_params != tfhe_params.id()
    {
        return Some(false);
    }
    let case = vectors
        .cases
        .into_iter()
        .find(|c| c.name == "c3_blank_w8")?;
    let shape = case.params.shape();
    let params = Params::SingleChoice(case.params);
    if case.ballot_type != params.id() || case.tally_width != 8 {
        return Some(false);
    }
    let context = ElectionContext {
        chain_id: U256::from(case.chain_id),
        bbsc_address: case.bbsc,
        attempt: 1,
        ballot_type: case.ballot_type,
        params_hash: params.params_hash(),
        ek_hash: B256::ZERO,
        crs_hash: B256::ZERO,
        evk_hash: B256::ZERO,
        tfhe_params,
        revote_policy: 2,
        storage_strategy: 1,
        tally_width: case.tally_width,
    };
    // The full key belongs only to this public fixture. Drop it before running the tally.
    let (client, ek, evk, crs) = fixtures::seeded_keys(
        tfhe_params,
        crs_max_bits(tfhe_params, &shape).ok()?,
        case.seed,
    );
    drop(client);
    let keys = ElectionKeys {
        ek: &ek,
        evk: &evk,
        crs: &crs,
    };
    let ciphertexts = case
        .ballots
        .iter()
        .enumerate()
        .map(|(index, vote)| {
            let metadata = ballot_metadata(context.chain_id, context.bbsc_address, vote.leaf);
            safe_serialize(&fixtures::seeded_ballot(
                &ek,
                &crs,
                &shape,
                &vote.entries,
                &metadata,
                case.seed,
                index as u64,
            ))
        })
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let counted: Vec<_> = case
        .ballots
        .iter()
        .zip(&ciphertexts)
        .map(|(vote, ct)| CountedBallot {
            leaf: vote.leaf,
            weight: vote.weight,
            ct,
        })
        .collect();
    let stages = tally_v1_stages::<FheUint8Id>(&context, &params, &counted, &keys).ok()?;
    let digests = json!({
        "inputs": {
            "ek": digest(&ek)?,
            "crs": digest(&crs)?,
            "ballots": ciphertexts.iter().map(|bytes| hex::encode(Sha256::digest(bytes))).collect::<Vec<_>>(),
        },
        "expanded": stages.expanded.iter().map(|entries| digests(entries)).collect::<Option<Vec<_>>>()?,
        "valid": digests(&stages.valid)?,
        "sanitized": stages.sanitized.iter().map(|entries| digests(entries)).collect::<Option<Vec<_>>>()?,
        "widened": stages.widened.iter().map(|entries| digests(entries)).collect::<Option<Vec<_>>>()?,
        "tally": digests(&stages.tally)?,
    });
    Some(digests == case.digests)
}

fn digest<T: TfheObject>(value: &T) -> Option<String> {
    Some(hex::encode(Sha256::digest(safe_serialize(value).ok()?)))
}

fn digests<T: TfheObject>(values: &[T]) -> Option<Vec<String>> {
    values.iter().map(digest).collect()
}
