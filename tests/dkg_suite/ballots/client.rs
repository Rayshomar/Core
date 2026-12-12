use encryption::{
    Inclusion, check_context, check_inclusion, encrypt_ballot, no_chain_submission,
    validate_choices,
};
use protocol::fhe::Error as FheError;

use super::*;

/// [BS-01] [BT-02] [DF-23] The public encryption operation checks the type, parameters,
/// EK and CRS commitments itself.
#[test]
fn client_encrypt_checks_frozen_inputs() {
    let k = keys();
    let ctx = context(AttemptId::try_from(Uuid::now_v7()).unwrap());
    let params = BallotParams::SingleChoice(choices());
    check_context(&ctx, &params, &k.ek, &k.crs).unwrap();
    let other_params = BallotParams::SingleChoice(
        SingleChoiceJson {
            candidates: CANDIDATES,
            allow_blank: true,
            weighting: Weighting::None,
        }
        .try_into()
        .unwrap(),
    );
    let wrong_type = ElectionContext {
        ballot_type: "other/v1".into(),
        ..ctx.clone()
    };
    let wrong_ek = ElectionContext {
        ek_hash: B256::ZERO,
        ..ctx.clone()
    };
    let wrong_crs = ElectionContext {
        crs_hash: B256::ZERO,
        ..ctx.clone()
    };
    for (name, ctx, params) in [
        ("type", &wrong_type, &params),
        ("parameters", &ctx, &other_params),
        ("EK", &wrong_ek, &params),
        ("CRS", &wrong_crs, &params),
    ] {
        assert!(
            encrypt_ballot(ctx, params, &k.ek, &k.crs, B256::repeat_byte(1), 1, &[1]).is_err(),
            "{name}"
        );
    }
}

/// [BT-04] Out-of-range, multiple and blank choices are refused directly through encryption.
#[test]
fn client_encrypt_validates_choices() {
    let k = keys();
    let ctx = context(AttemptId::try_from(Uuid::now_v7()).unwrap());
    let params = BallotParams::SingleChoice(choices());
    let voter = B256::repeat_byte(1);
    validate_choices(&params, 1, &[CANDIDATES - 1]).unwrap();
    for choice in [&[][..], &[CANDIDATES], &[0, 1], &[1, 1]] {
        assert!(
            encrypt_ballot(&ctx, &params, &k.ek, &k.crs, voter, 1, choice).is_err(),
            "{choice:?}"
        );
    }
}

/// [BS-25] [BT-09] [DF-03] [DF-24] [SM-03] Verify the canonical client output and change one
/// field of the proof domain at a time.
#[test]
fn client_ballot_is_canonical_and_bound_to_chain_board_and_leaf() {
    let k = keys();
    let ctx = context(AttemptId::try_from(Uuid::now_v7()).unwrap());
    let ballot_type = choices();
    let shape = ballot_type.shape();
    let params = BallotParams::SingleChoice(ballot_type);
    let voter = B256::repeat_byte(1);
    let ballot = encrypt_ballot(&ctx, &params, &k.ek, &k.crs, voter, 1, &[1]).unwrap();
    assert_eq!(ballot.payload_hash, keccak256(&ballot.ct));
    let list = read_ballot(TFHE, &k.tfhe.crs, &shape, &ballot.ct).unwrap();
    assert_eq!(safe_serialize(&list).unwrap(), ballot.ct.as_ref());

    let keys = ElectionKeys {
        ek: &k.tfhe.ek,
        evk: &k.tfhe.evk,
        crs: &k.tfhe.crs,
    };
    let verify = |ctx: &ElectionContext, leaf| {
        verify_ballot(ctx, leaf, ballot.payload_hash, &ballot.ct, &shape, &keys)
    };
    let entries = verify(&ctx, voter).unwrap();
    assert_eq!(entries.len(), shape.0.len());
    for i in 0..entries.len() {
        assert_eq!(entries.get_kind_of(i), Some(tfhe::FheTypes::Bool));
    }

    let another_chain = ElectionContext {
        chain_id: U256::from(1),
        ..ctx.clone()
    };
    let another_board = ElectionContext {
        bbsc_address: Address::repeat_byte(2),
        ..ctx.clone()
    };
    for (ctx, voter) in [
        (&another_chain, voter),
        (&another_board, voter),
        (&ctx, B256::repeat_byte(2)),
    ] {
        assert_eq!(verify(ctx, voter).err(), Some(FheError::ProofRejected));
    }
}

/// [BS-01] [BS-25] The Rust encryption entry point runs in JS with the frozen EK and CRS.
/// Native verification accepts its canonical Verify proof for the same choice context.
#[test]
#[ignore = "requires the Node.js wasm_ballot fixture described in wasm/Design.md"]
fn client_ballot_produced_on_wasm_verifies_natively() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let k = keys();
    let context = context(AttemptId::try_from(Uuid::now_v7()).unwrap());
    let leaf = B256::repeat_byte(1);
    let input = json!([
        Bytes::copy_from_slice(&k.ek),
        Bytes::copy_from_slice(&k.crs),
        context.ek_hash,
        context.crs_hash,
        context.params_hash,
        context.bbsc_address,
        leaf,
    ]);
    let module = std::env::var_os("WASM_BALLOT_TEST_MODULE")
        .expect("set WASM_BALLOT_TEST_MODULE to the absolute path of the generated wasm_ballot.js");
    let mut js = Command::new("node")
        .arg("wasm/encryption/tests/wasm/run.cjs")
        .arg(module)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    js.stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&input).unwrap())
        .unwrap();
    let output = js.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let ct = output.stdout;
    let shape = choices().shape();
    let list = read_ballot(TFHE, &k.tfhe.crs, &shape, &ct).unwrap();
    assert_eq!(safe_serialize(&list).unwrap(), ct);
    let keys = ElectionKeys {
        ek: &k.tfhe.ek,
        evk: &k.tfhe.evk,
        crs: &k.tfhe.crs,
    };
    let entries = verify_ballot(&context, leaf, keccak256(&ct), &ct, &shape, &keys).unwrap();
    assert_eq!(entries.len(), shape.0.len());
}

/// [DF-20] Check the digest against independent ABI encoding and the returned request against
/// the board's signature validator.
#[tokio::test]
async fn client_request_uses_the_shared_no_chain_digest() {
    let cast = Cast::new().await;
    let election = rules::Election::new(&cast, rules::Rules::default());
    let attempt = AttemptId::try_from(Uuid::now_v7()).unwrap();
    let actor = rules::Actor::Voter(VOTER);
    let leaf = cast.leaf(actor);
    let draft = rules::draft(&cast, actor, election.proof(leaf), b"ciphertext fixture");
    let metadata = ballot_metadata(U256::ZERO, attempt.board_id(), leaf);
    let hash = keccak256(&draft.bytes);
    let expected = keccak256((Bytes::from(metadata.clone()), hash).abi_encode_params());
    assert_eq!(no_chain_ballot_signature_hash(&metadata, hash), expected);

    let signed = no_chain_submission(attempt, draft.clone(), |digest| {
        assert_eq!(digest, expected);
        cast.voters[VOTER]
            .sign_hash(digest)
            .unwrap()
            .to_vec()
            .into()
    });
    assert_eq!(
        signed,
        BallotSubmission {
            signature: signed.signature.clone(),
            ..draft
        }
    );
    let ballot = Ballot {
        leaf,
        role: signed.role.into(),
        kind: signed.kind.into(),
        weight: signed.weight,
        boardId: attempt.board_id(),
        credential: signed.credential,
        merkleProof: signed.proof,
        payloadHash: hash,
        ..Ballot::default()
    };
    assert!(ballot.has_valid_proof(election.eligibility.root));
    assert!(ballot.has_valid_signature(&signed.signature));
}

/// [SM-03] Inclusion is scoped to the requested leaf even if another leaf has the same hash.
#[test]
fn client_checks_inclusion_by_leaf() {
    let leaf = B256::repeat_byte(1);
    let hash = B256::repeat_byte(2);
    let unrelated = Ballot {
        leaf: B256::repeat_byte(3),
        payloadHash: hash,
        ..Ballot::default()
    };
    let mismatch = Ballot {
        leaf,
        payloadHash: B256::repeat_byte(4),
        ..Ballot::default()
    };
    let included = Ballot {
        leaf,
        payloadHash: hash,
        ..Ballot::default()
    };
    assert_eq!(
        check_inclusion(leaf, hash, std::slice::from_ref(&unrelated)),
        Inclusion::Missing
    );
    assert_eq!(
        check_inclusion(leaf, hash, &[unrelated, mismatch.clone()]),
        Inclusion::Mismatch
    );
    assert_eq!(
        check_inclusion(leaf, hash, &[mismatch, included]),
        Inclusion::Included
    );
}
