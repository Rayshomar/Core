//! Cross-implementation conformance using Core's native verifier and a real browser.
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use protocol::ballot::{Params, Weighting, single_choice::SingleChoiceJson};
use protocol::board::BallotSubmission;
use protocol::credential::Credential;
use protocol::encoding::{ballot_metadata, no_chain_ballot_signature_hash};
use protocol::fhe::{
    ElectionContext, ElectionKeys, TfheParams, crs_max_bits, safe_serialize, test_keys::TestKeys,
    verify_ballot,
};
use protocol::ids::AttemptId;
use protocol::merkle::leaf;
use serde_json::json;
use std::{
    io::Write,
    process::{Command, Stdio},
};

/// [BS-01] [BS-25] [BT-04] [BT-05] [CO-01] [CO-04] [DF-20] Verify both worker modes.
#[test]
#[ignore = "pending #48"]
fn browser_proofs_verify_in_core() {
    let attempt: AttemptId = "0192f4a8-7b3c-7d2e-8f1a-3b4c5d6e7f80".parse().unwrap();
    let params = Params::SingleChoice(
        SingleChoiceJson {
            candidates: 2,
            allow_blank: false,
            weighting: Weighting::None,
        }
        .try_into()
        .unwrap(),
    );
    let Params::SingleChoice(ballot) = &params;
    let shape = ballot.shape();
    let tfhe = TfheParams::V1;
    let keys = TestKeys::generate(tfhe, crs_max_bits(tfhe, &shape).unwrap());
    let ek = Bytes::from(safe_serialize(&keys.ek).unwrap());
    let crs = Bytes::from(safe_serialize(&keys.crs).unwrap());
    let ctx = ElectionContext {
        chain_id: U256::ZERO,
        bbsc_address: attempt.board_id(),
        attempt: 1,
        ballot_type: params.id().into(),
        params_hash: params.params_hash(),
        ek_hash: keccak256(&ek),
        crs_hash: keccak256(&crs),
        evk_hash: B256::ZERO,
        tfhe_params: tfhe,
        revote_policy: 1,
        storage_strategy: 1,
        tally_width: 8,
    };
    let fixture = json!({
        "attempt": attempt, "params": Bytes::from(params.param_bytes()), "ek": ek, "crs": crs,
        "context": { "chain_id": "0x0", "bbsc_address": ctx.bbsc_address, "attempt": 1,
          "ballot_type": ctx.ballot_type, "params_hash": ctx.params_hash, "ek_hash": ctx.ek_hash,
          "crs_hash": ctx.crs_hash, "evk_hash": ctx.evk_hash, "tfhe_params": tfhe.id(),
          "revote_policy": 1, "storage_strategy": 1, "tally_width": 8 }
    });
    let mut runner = Command::new(std::env::var_os("PYTHON").unwrap_or_else(|| "python3".into()))
        .arg("tests/wasm/browser.py")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    runner
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&fixture).unwrap())
        .unwrap();
    let result = runner.wait_with_output().unwrap();
    assert!(result.status.success());
    let ballots: [BallotSubmission; 2] = serde_json::from_slice(&result.stdout).unwrap();
    let public = ElectionKeys {
        ek: &keys.ek,
        evk: &keys.evk,
        crs: &keys.crs,
    };
    for request in ballots {
        let voter = leaf(
            request.role,
            request.kind,
            &request.credential,
            request.weight,
        );
        let hash = keccak256(&request.bytes);
        let meta = ballot_metadata(U256::ZERO, ctx.bbsc_address, voter);
        let credential = Credential::new(request.kind, &request.credential).unwrap();
        assert!(credential.verify_pop(
            no_chain_ballot_signature_hash(&meta, hash),
            &request.signature
        ));
        verify_ballot(&ctx, voter, hash, &request.bytes, &shape, &public).unwrap();
        let wrong_board = ElectionContext {
            bbsc_address: Address::ZERO,
            ..ctx.clone()
        };
        assert!(verify_ballot(&wrong_board, voter, hash, &request.bytes, &shape, &public).is_err());
    }
}
