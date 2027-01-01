//! Native no-chain participation (BA-25). Only the client handles the signing key and choices.

#[cfg(feature = "insecure-dev")]
pub mod agent;
#[cfg(feature = "insecure-dev")]
pub use agent::verifier;
mod board;
mod http;

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use alloy_primitives::{B256, Bytes, U256};
use anyhow::{Context, Result, ensure};
use protocol::ballot::Params;
use protocol::board::{BallotInputs, BallotSubmission};
use protocol::credential::Credential;
use protocol::fhe::{ElectionContext, TfheParams};
use protocol::ids::{ElectionId, ExternalId};
use protocol::merkle::{self, EligibilityProof, MerkleTree, Role};
use protocol::signature::{eth_signed_message_hash, recover};
use serde::Deserialize;
use serde_json::{Value, json};
use signing::SigningKey;

pub use http::HttpBoard;
use http::{Api, BoardClient};

/// Create a new private file, refusing to overwrite an existing key or pending commitment.
pub fn save_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Public credential fields in Core's registration format.
pub fn public_key(spk: &Credential) -> Value {
    let kind = match spk.kind() {
        protocol::encoding::CredentialKind::P256 => "p256",
        protocol::encoding::CredentialKind::Secp256k1 => "secp256k1",
        protocol::encoding::CredentialKind::Eoa => "eoa",
    };
    json!({"kind": kind, "credential": Bytes::copy_from_slice(spk.value())})
}

#[derive(Deserialize)]
struct Registration {
    #[serde(with = "protocol::ids::strict_hex")]
    core_instance_id: B256,
    election_id: ElectionId,
    attempt_no: u32,
    external_id: ExternalId,
    role: String,
}

impl Registration {
    fn proof(&self, key: &SigningKey) -> Result<Value> {
        let role = match key.role() {
            Role::Voter => "voter",
            Role::Authority => "authority",
        };
        ensure!(self.role == role, "participant role does not match key");
        let msg = signing::registration_message(
            self.core_instance_id,
            self.election_id,
            self.attempt_no,
            &self.external_id,
            key.credential(),
        );
        let mut body = public_key(key.credential());
        body["pop"] = json!(key.prove_possession(msg)?);
        Ok(body)
    }
}

/// Register directly using the context of a one-time token [EL-02] [EL-04] [EL-05].
pub fn register(url: &str, key: &SigningKey, token: &str) -> Result<Value> {
    #[derive(Deserialize)]
    struct Registered {
        participant_id: protocol::ids::Uuid7,
    }
    let api = Api::new(url)?;
    let context: Registration =
        api.post("/v1/registration/context", &json!({"token": token}), 200)?;
    let mut body = context.proof(key)?;
    body["token"] = json!(token);
    let registered: Registered = api.post("/v1/registration", &body, 201)?;
    Ok(json!({"participant_id": registered.participant_id}))
}

/// Prepare the Interface upload body for a voter only [EL-02] [EL-03].
pub fn voter_upload(key: &SigningKey, context: &[u8]) -> Result<Value> {
    ensure!(
        key.role() == Role::Voter,
        "authorities must register with a token"
    );
    let context: Registration = serde_json::from_slice(context)?;
    let mut body = context.proof(key)?;
    body["role"] = json!("voter");
    body["external_id"] = json!(context.external_id);
    Ok(body)
}

/// Report the signed no-chain state [DF-14] [DF-15].
pub fn inspect(board: &HttpBoard) -> Result<Value> {
    let state = board::read(board, None)?;
    let config = &state.config.config;
    Ok(json!({
        "test_election": true, "attempt": board.attempt(), "operator": board.operator(),
        "election_ref": config.electionRef, "name": config.name, "phase": state.phase,
        "start_time": config.startTime, "end_time": config.endTime,
        "ballot_type": config.ballotTypeId, "ballots": state.ballots, "head": state.head,
        "eligibility_root": state.config.eligibility.root,
    }))
}

/// Look up the leaf and saved ciphertext hash in the verified log [BS-02] [CO-21].
pub fn check_ballot(board: &HttpBoard, leaf: B256, hash: B256) -> Result<Value> {
    let state = board::read(board, Some((leaf, hash)))?;
    let mut result = json!({
        "test_election": true, "attempt": board.attempt(), "leaf": leaf, "payload_hash": hash,
        "inclusion": format!("{:?}", state.inclusion).to_lowercase(),
    });
    if let Some(record) = state.found {
        result["entry_hash"] = json!(record.entry_hash);
        result["seq"] = json!(record.seq);
        result["status"] = json!(format!("{:?}", record.status).to_lowercase());
    }
    Ok(result)
}

/// Check the pre-submit file or the full printed receipt [BS-20] [CO-22].
/// A signature authenticates the entry hash. Only the log binds it to this ballot.
pub fn check_saved(board: &HttpBoard, bytes: &[u8]) -> Result<Value> {
    #[derive(Deserialize)]
    struct Saved {
        attempt: protocol::ids::AttemptId,
        leaf: B256,
        payload_hash: B256,
        #[serde(flatten)]
        extra: serde_json::Map<String, Value>,
    }
    let mut saved: Saved = serde_json::from_slice(bytes)?;
    ensure!(saved.attempt == board.attempt(), "wrong saved attempt");
    let mut result = check_ballot(board, saved.leaf, saved.payload_hash)?;
    saved.extra.remove("test_election");
    if !saved.extra.is_empty() {
        let receipt: http::Receipt = serde_json::from_value(Value::Object(saved.extra))?;
        let digest = eth_signed_message_hash(receipt.entry_hash);
        ensure!(
            receipt.head_hash == receipt.entry_hash
                && recover(digest, &receipt.signature) == Some(board.operator()),
            "invalid operator receipt"
        );
        result["receipt_matches"] = json!(
            result["entry_hash"] == json!(receipt.entry_hash) && result["seq"] == receipt.seq
        );
    }
    Ok(result)
}

/// Build the proof locally from the committed leaf list [DF-05] [EL-10].
fn membership(state: &board::Snapshot, bytes: &[u8], spk: &Credential) -> Result<EligibilityProof> {
    let eligibility = &state.config.eligibility;
    ensure!(
        eligibility.leafList.matches(bytes),
        "leaf list commitment mismatch"
    );
    let entries = merkle::decode_leaf_list(bytes)?;
    let leaves = entries
        .iter()
        .map(|e| {
            Ok(merkle::leaf(
                e.role.try_into()?,
                e.kind.try_into()?,
                &e.credential,
                e.weight,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let tree = MerkleTree::new(&leaves)?;
    ensure!(tree.root() == eligibility.root, "eligibility root mismatch");
    let index = entries
        .iter()
        .position(|e| {
            e.role == u8::from(Role::Voter)
                && e.kind == u8::from(spk.kind())
                && e.credential.as_ref() == spk.value()
        })
        .context("voter key is not eligible")?;
    EligibilityProof::new(
        Role::Voter,
        spk.clone(),
        entries[index].weight,
        &tree,
        index,
    )
    .context("invalid voter proof")
}

/// Export only public, board-verified data for the no-chain demo [CO-02] [CO-03].
pub fn browser_inputs(board: &HttpBoard, credential: &[u8]) -> Result<Value> {
    let spk = Credential::new(protocol::encoding::CredentialKind::P256, credential)?;
    let (state, proof, inputs, context) = voting_inputs(board, &spk)?;
    let config = &state.config.config;
    let pins: Vec<_> = config
        .wasmDigests
        .iter()
        .map(|p| json!({"name":p.name,"digest":p.digest}))
        .collect();
    ensure!(!pins.is_empty(), "board has no WASM pins");
    let Params::SingleChoice(params) = Params::from_param_bytes(&inputs.params)?;
    Ok(json!({
        "attempt":board.attempt(), "pins":pins, "name":config.name,
        "protocol":config.protocolVersion, "backend":config.backendId, "tfhe":config.tfheVersion,
        "weight":proof.weight.to_string(), "proof":proof.merkle_proof,
        "candidates":params.params().candidates,
        "params":inputs.params, "ek":inputs.ek, "crs":inputs.crs,
        "context":{
            "chain_id":context.chain_id, "bbsc_address":context.bbsc_address, "attempt":context.attempt,
            "ballot_type":context.ballot_type, "params_hash":context.params_hash, "ek_hash":context.ek_hash,
            "crs_hash":context.crs_hash, "evk_hash":context.evk_hash, "tfhe_params":context.tfhe_params.id(),
            "revote_policy":context.revote_policy, "storage_strategy":context.storage_strategy,
            "tally_width":context.tally_width,
        }
    }))
}

fn voting_inputs(
    board: &HttpBoard,
    spk: &Credential,
) -> Result<(
    board::Snapshot,
    EligibilityProof,
    BallotInputs,
    ElectionContext,
)> {
    let state = board::read(board, None)?;
    ensure!(state.phase == "open", "board is not open");
    let config = &state.config.config;
    let keys = state.keys.as_ref().context("missing published keys")?;
    ensure!(
        config.tfheVersion == "1.8.1" && config.zkComputeLoad == 2,
        "unsupported proof parameters"
    );
    let proof = membership(&state, &board.leaves()?, spk)?;
    let inputs = board.inputs()?;
    let BallotInputs { params, ek, crs } = &inputs;
    ensure!(
        config.ballotParams.matches(params) && keys.ek.matches(ek) && keys.crs.matches(crs),
        "ballot input commitment mismatch"
    );
    let attempt = board.attempt();
    let context = ElectionContext {
        chain_id: U256::ZERO,
        bbsc_address: attempt.board_id(),
        // No-chain proof metadata uses the attempt UUID, not its ordinal.
        attempt: 0,
        ballot_type: config.ballotTypeId.clone(),
        params_hash: config.ballotParams.hash,
        ek_hash: keys.ek.hash,
        crs_hash: keys.crs.hash,
        evk_hash: keys.evk.hash,
        tfhe_params: TfheParams::from_id(&config.tfheParams)?,
        revote_policy: config.revotePolicy,
        storage_strategy: config.storageStrategy,
        tally_width: config.tallyWidth,
    };
    Ok((state, proof, inputs, context))
}

/// Encrypt locally and persist the commitment before sending [BS-02] [CO-21].
/// The signed entry hash identifies the no-chain append [BS-20] [CO-22].
pub fn vote(board: &HttpBoard, key: &SigningKey, choices: &[u16], save: &Path) -> Result<Value> {
    ensure!(key.role() == Role::Voter, "expected a voter key");
    let (_, proof, BallotInputs { params, ek, crs }, context) =
        voting_inputs(board, key.credential())?;
    let params = Params::from_param_bytes(&params)?;
    let attempt = board.attempt();
    let ballot = encryption::encrypt_ballot(
        &context,
        &params,
        &ek,
        &crs,
        proof.leaf,
        proof.weight,
        choices,
    )?;
    let request = BallotSubmission {
        role: proof.role,
        kind: proof.credential.kind(),
        credential: Bytes::copy_from_slice(proof.credential.value()),
        weight: proof.weight,
        proof: proof.merkle_proof,
        bytes: ballot.ct,
        signature: Bytes::new(),
    };
    let signed = encryption::no_chain_submission(attempt, request, |digest| {
        key.sign(digest).unwrap_or_default()
    });
    ensure!(!signed.signature.is_empty(), "ballot signing failed");
    let hash = ballot.payload_hash;
    let mut result = json!({
        "test_election": true, "attempt": attempt, "leaf": proof.leaf, "payload_hash": hash,
    });
    save_new(save, &serde_json::to_vec(&result)?)?;
    let receipt = board.submit(&signed)?;
    let checked = board::read(board, Some((proof.leaf, hash)))?;
    ensure!(
        checked.found.is_some_and(|record| record.matches(&receipt)),
        "receipt does not match the signed ballot entry"
    );
    result["entry_hash"] = json!(receipt.entry_hash);
    result["head_hash"] = json!(receipt.head_hash);
    result["seq"] = json!(receipt.seq);
    result["signature"] = json!(receipt.signature);
    Ok(result)
}
