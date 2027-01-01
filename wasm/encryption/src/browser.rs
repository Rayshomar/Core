//! Typed browser adapter. Only the host fetches the committed inputs.
use super::{Ballot, BallotSubmission, ElectionContext, Error, Inclusion, Params, fhe};
use alloy_primitives::{Address, B256, U256};
use js_sys::{Function, Reflect, Uint8Array};
use protocol::{credential::Credential, encoding::CredentialKind, merkle::Role};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

#[cfg(feature = "isolated")]
use wasm_bindgen_rayon as _;

#[wasm_bindgen(typescript_custom_section)]
const TYPES: &str = r#"
export interface ElectionContext {
    chain_id: string; bbsc_address: string; attempt: number; ballot_type: string;
    params_hash: string; ek_hash: string; crs_hash: string; evk_hash: string;
    tfhe_params: string; revote_policy: number; storage_strategy: number; tally_width: number;
}
export interface Voter {
    kind: number; credential: Uint8Array; weight: bigint; merkle_proof: Uint8Array[];
}
export interface SignedBallot {
    role: number; kind: number; credential: string; weight: number;
    merkle_proof: string[]; ct: string; signature: string;
}
export interface EncryptedBallot { ct: Uint8Array; payload_hash: Uint8Array }
export interface BoardRecord { leaf: Uint8Array; payload_hash: Uint8Array }
"#;

fn error(code: &str, message: &str) -> JsValue {
    let err = js_sys::Error::new(message);
    let _ = Reflect::set(&err, &"code".into(), &code.into());
    err.into()
}

fn invalid() -> JsValue {
    error("INVALID_INPUT", "Invalid ballot input")
}

fn failure(err: Error) -> JsValue {
    let code = match err {
        Error::InvalidChoices => "INVALID_CHOICES",
        Error::InvalidParams | Error::Fhe(fhe::Error::HashMismatch) => "HASH_MISMATCH",
        Error::UnknownType => "UNSUPPORTED_TYPE",
        _ => "ENCRYPTION_FAILED",
    };
    error(code, &err.to_string())
}

#[derive(Deserialize)]
struct Context {
    chain_id: U256,
    bbsc_address: Address,
    attempt: u32,
    ballot_type: String,
    params_hash: B256,
    ek_hash: B256,
    crs_hash: B256,
    evk_hash: B256,
    tfhe_params: String,
    revote_policy: u8,
    storage_strategy: u8,
    tally_width: u8,
}

fn context(value: JsValue) -> Result<ElectionContext, JsValue> {
    let c: Context = serde_wasm_bindgen::from_value(value).map_err(|_| invalid())?;
    Ok(ElectionContext {
        chain_id: c.chain_id,
        bbsc_address: c.bbsc_address,
        attempt: c.attempt,
        ballot_type: c.ballot_type,
        params_hash: c.params_hash,
        ek_hash: c.ek_hash,
        crs_hash: c.crs_hash,
        evk_hash: c.evk_hash,
        revote_policy: c.revote_policy,
        storage_strategy: c.storage_strategy,
        tally_width: c.tally_width,
        tfhe_params: fhe::TfheParams::from_id(&c.tfhe_params).map_err(|_| invalid())?,
    })
}

fn hash(bytes: &[u8]) -> Result<B256, JsValue> {
    B256::try_from(bytes).map_err(|_| invalid())
}

fn choices(value: JsValue) -> Result<Vec<u16>, JsValue> {
    serde_wasm_bindgen::from_value(value).map_err(|_| failure(Error::InvalidChoices))
}

/// Check the canonical ABI parameter bytes, EK and CRS against the frozen context [BS-01].
/// Context addresses, hashes and chain ID are 0x-prefixed strings.
#[wasm_bindgen]
pub fn check_context(
    #[wasm_bindgen(unchecked_param_type = "ElectionContext")] ctx: JsValue,
    params: &[u8],
    ek: &[u8],
    crs: &[u8],
) -> Result<(), JsValue> {
    super::check_context(
        &context(ctx)?,
        &Params::from_param_bytes(params).map_err(failure)?,
        ek,
        crs,
    )
    .map_err(failure)
}

/// Validate zero-based candidate indices with the protocol registry [BT-04] [CO-04].
#[wasm_bindgen]
pub fn validate_choices(
    params: &[u8],
    weight: u64,
    #[wasm_bindgen(unchecked_param_type = "number[]")] selected: JsValue,
) -> Result<(), JsValue> {
    super::validate_choices(
        &Params::from_param_bytes(params).map_err(failure)?,
        weight,
        &choices(selected)?,
    )
    .map_err(failure)
}

#[derive(Serialize)]
struct Output {
    #[serde(with = "serde_wasm_bindgen::preserve")]
    ct: Uint8Array,
    #[serde(with = "serde_wasm_bindgen::preserve")]
    payload_hash: Uint8Array,
}

/// Recheck the frozen inputs, validate and encode choices, then prove for this leaf
/// [BS-01] [BT-04] [BT-05] [CO-04]. Run on the initialized proof worker.
#[wasm_bindgen(unchecked_return_type = "EncryptedBallot")]
pub fn encrypt_ballot(
    #[wasm_bindgen(unchecked_param_type = "ElectionContext")] ctx: JsValue,
    params: &[u8],
    ek: &[u8],
    crs: &[u8],
    leaf: &[u8],
    weight: u64,
    #[wasm_bindgen(unchecked_param_type = "number[]")] selected: JsValue,
) -> Result<JsValue, JsValue> {
    let result = super::encrypt_ballot(
        &context(ctx)?,
        &Params::from_param_bytes(params).map_err(failure)?,
        ek,
        crs,
        hash(leaf)?,
        weight,
        &choices(selected)?,
    )
    .map_err(failure)?;
    serde_wasm_bindgen::to_value(&Output {
        ct: result.ct.as_ref().into(),
        payload_hash: result.payload_hash.as_slice().into(),
    })
    .map_err(|_| invalid())
}

#[derive(Deserialize)]
struct Voter {
    kind: u8,
    credential: Vec<u8>,
    weight: u64,
    merkle_proof: Vec<Vec<u8>>,
}

fn draft(value: JsValue) -> Result<BallotSubmission, JsValue> {
    let v: Voter = serde_wasm_bindgen::from_value(value).map_err(|_| invalid())?;
    let kind = CredentialKind::try_from(v.kind).map_err(|_| invalid())?;
    if kind == CredentialKind::Eoa || v.weight == 0 {
        return Err(invalid());
    }
    Credential::new(kind, &v.credential).map_err(|_| invalid())?;
    Ok(BallotSubmission {
        role: Role::Voter,
        kind,
        credential: v.credential.into(),
        weight: v.weight,
        proof: v
            .merkle_proof
            .iter()
            .map(|node| hash(node))
            .collect::<Result<_, _>>()?,
        bytes: Default::default(),
        signature: Default::default(),
    })
}

/// Derive the registered voter leaf used in proof metadata [BS-25].
#[wasm_bindgen]
pub fn voter_leaf(
    #[wasm_bindgen(unchecked_param_type = "Voter")] voter: JsValue,
) -> Result<Vec<u8>, JsValue> {
    let v = draft(voter)?;
    Ok(protocol::merkle::leaf(v.role, v.kind, &v.credential, v.weight).to_vec())
}

/// Sign on-device and return the JSON-ready no-chain request [DF-20].
/// The callback receives the protocol digest and returns raw signature bytes.
#[wasm_bindgen(unchecked_return_type = "SignedBallot")]
pub fn no_chain_submission(
    attempt: &str,
    #[wasm_bindgen(unchecked_param_type = "Voter")] voter: JsValue,
    ct: &[u8],
    #[wasm_bindgen(unchecked_param_type = "(digest: Uint8Array) => Uint8Array")] sign: &Function,
) -> Result<JsValue, JsValue> {
    let mut request = draft(voter)?;
    request.bytes = ct.to_vec().into();
    let signed =
        super::no_chain_submission(attempt.parse().map_err(|_| invalid())?, request, |digest| {
            sign.call1(&JsValue::UNDEFINED, &Uint8Array::from(digest.as_slice()))
                .and_then(|sig| sig.dyn_into::<Uint8Array>())
                .map(|sig| sig.to_vec().into())
                .unwrap_or_default()
        });
    if signed.signature.is_empty() {
        return Err(error("SIGNING_FAILED", "No ballot signature"));
    }
    serde_wasm_bindgen::to_value(&signed).map_err(|_| invalid())
}

#[derive(Deserialize)]
struct Record {
    leaf: Vec<u8>,
    payload_hash: Vec<u8>,
}

/// Compare the saved receipt with board records [BS-02].
#[wasm_bindgen(unchecked_return_type = "'included' | 'mismatch' | 'missing'")]
pub fn check_inclusion(
    leaf: &[u8],
    payload_hash: &[u8],
    #[wasm_bindgen(unchecked_param_type = "BoardRecord[]")] records: JsValue,
) -> Result<String, JsValue> {
    let records: Vec<Record> = serde_wasm_bindgen::from_value(records).map_err(|_| invalid())?;
    let ballots = records
        .into_iter()
        .map(|r| {
            Ok(Ballot {
                leaf: hash(&r.leaf)?,
                payloadHash: hash(&r.payload_hash)?,
                ..Default::default()
            })
        })
        .collect::<Result<Vec<_>, JsValue>>()?;
    Ok(
        match super::check_inclusion(hash(leaf)?, hash(payload_hash)?, &ballots) {
            Inclusion::Included => "included",
            Inclusion::Mismatch => "mismatch",
            Inclusion::Missing => "missing",
        }
        .into(),
    )
}

/// Register the same-origin service worker from the page before starting a proof worker [CO-01].
#[cfg(feature = "coordinator")]
#[wasm_bindgen]
pub async fn register_coordinator() -> Result<(), JsValue> {
    wasm_par_mq::register_coordinator("/coordinator.js")
        .await
        .map_err(|_| error("POOL_FAILED", "Coordinator registration failed"))
}

/// Initialize TFHE's message-passing pool inside the proof worker [CO-01].
#[cfg(feature = "coordinator")]
#[wasm_bindgen]
pub async fn init_worker_pool(count: u32) -> Result<(), JsValue> {
    wasm_par_mq::init_pool_sync_from_worker(Some(count))
        .await
        .map_err(|_| error("POOL_FAILED", "Worker initialization failed"))
}
