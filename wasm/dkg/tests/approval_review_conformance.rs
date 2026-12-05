//! Round-zero conformance cases from the review of !42.

mod common;

use alloy_primitives::keccak256;
use alloy_sol_types::{SolType, sol_data};
use common::{session, sign};
use dkg::{
    Backend, BackendAdvance, Error, Params, Received, Round, State, dkg_init, dkg_round,
    dkg_round_with_publisher, verify_round_zero,
};
use protocol::board::{BROADCAST, verify_party_digest};
use protocol::encoding::{Party, VerifierPolicy};

struct ApprovalFixture;

impl Backend for ApprovalFixture {
    fn backend_id(&self) -> &str {
        "approval-review-fixture/v1"
    }

    fn rounds(&self) -> u16 {
        1
    }

    fn messages_per_party(&self, round: u16, _party: u16) -> usize {
        usize::from(round == 0)
    }

    fn advance_with_snapshot(
        &self,
        _state: &State,
        _inbox: &[Received<'_>],
        publish: &dyn Fn(&[u8]) -> Result<String, Error>,
    ) -> Result<BackendAdvance, Error> {
        publish(b"public artifact")?;
        Ok(BackendAdvance {
            outgoing: Vec::new(),
            snapshot: Default::default(),
        })
    }
}

/// [KG-08] [SM-20] [SM-27] All senders use the same fixed-size approval
/// commitment. A batch for a different configuration cannot reuse those approvals.
#[test]
fn round_zero_signatures_commit_to_the_approved_configuration() {
    let (params, keys) = session(ApprovalFixture.backend_id());
    let (mut states, messages): (Vec<_>, Vec<_>) = (1..=3)
        .zip(&keys)
        .map(|(party, key)| {
            dkg_init(&params, &ApprovalFixture, party, &|digest| {
                sign(key, digest)
            })
            .unwrap()
        })
        .unzip();
    type Approval = (
        sol_data::String,
        sol_data::String,
        sol_data::Array<Party>,
        sol_data::Uint<8>,
        sol_data::Uint<32>,
        sol_data::FixedBytes<32>,
        VerifierPolicy,
    );
    let commitment = keccak256(Approval::abi_encode_params(&(
        &params.backend_id,
        &params.tfhe_params,
        params.parties.as_slice(),
        params.t,
        params.crs_max_bits,
        params.config_hash,
        params.verifier_policy.clone(),
    )));
    for (message, party) in messages.iter().zip(&params.parties) {
        type SignedMessage = (
            sol_data::String,
            sol_data::FixedBytes<32>,
            sol_data::Uint<16>,
            sol_data::Uint<16>,
            sol_data::Uint<16>,
            sol_data::Bytes,
            sol_data::FixedBytes<32>,
        );
        let expected = keccak256(SignedMessage::abi_encode_params(&(
            "rayshomar/dkg-message/v1",
            params.session_id,
            0u16,
            message.from,
            BROADCAST,
            &message.payload,
            commitment,
        )));
        assert!(verify_party_digest(party, expected, &message.signature));
    }
    let signer = |digest| sign(&keys[0], digest);
    let publish = |_: &[u8]| Ok("fixture".to_string());
    assert!(matches!(
        dkg_round_with_publisher(
            &mut states[0],
            &ApprovalFixture,
            &messages,
            &signer,
            &publish
        ),
        Ok(Round::Done)
    ));

    let mut changed = params;
    changed.verifier_policy.minCounted += 1;
    let (mut state, own) = dkg_init(&changed, &ApprovalFixture, 1, &signer).unwrap();
    let mut mixed = messages;
    mixed[0] = own;
    assert!(matches!(
        dkg_round(&mut state, &ApprovalFixture, &mixed, &signer),
        Err(Error::InvalidSignature)
    ));
}

/// [KG-08] [SM-20] [SM-27] Oversized configurations fail before signing or
/// accepting an approval, including on the restored-state round entry point.
#[test]
fn oversized_round_zero_configuration_is_rejected_before_use() {
    let (params, keys) = session(ApprovalFixture.backend_id());
    let (state, approval) = dkg_init(&params, &ApprovalFixture, 1, &|digest| {
        sign(&keys[0], digest)
    })
    .unwrap();
    let oversized = "x".repeat(16 * 1024 * 1024 + 1);
    let changed = Params {
        tfhe_params: oversized.clone(),
        ..params
    };
    let signer = |_| panic!("oversized configuration reached the signer");
    assert!(matches!(
        dkg_init(&changed, &ApprovalFixture, 1, &signer),
        Err(Error::TooLarge)
    ));
    assert!(matches!(
        verify_round_zero(&changed, &approval),
        Err(Error::TooLarge)
    ));
    let mut saved = serde_json::to_value(state).unwrap();
    saved["params"]["tfhe_params"] = oversized.into();
    let mut state: State = serde_json::from_value(saved).unwrap();
    assert!(matches!(
        dkg_round(&mut state, &ApprovalFixture, &[approval], &signer),
        Err(Error::TooLarge)
    ));
    assert_eq!(state.current_round(), Some(0));
}

/// [KG-09] [DF-08] A correctly signed approval carrying a low-order X25519
/// public key cannot advance the dealer or reach its public-artifact publisher.
#[test]
fn signed_low_order_key_stops_the_dealer_before_publication() {
    let (params, keys) = session(ApprovalFixture.backend_id());
    let (mut states, mut messages): (Vec<_>, Vec<_>) = (1..=3)
        .zip(&keys)
        .map(|(party, key)| {
            dkg_init(&params, &ApprovalFixture, party, &|digest| {
                sign(key, digest)
            })
            .unwrap()
        })
        .unzip();
    let altered = &mut messages[0];
    altered.payload = vec![0; 32];
    altered.payload[0] = 1;
    let digest = altered.signing_hash(&params);
    altered.signature = sign(&keys[0], digest);
    assert!(verify_party_digest(
        &params.parties[0],
        digest,
        &altered.signature
    ));
    assert!(matches!(
        verify_round_zero(&params, altered),
        Err(Error::InvalidPayload)
    ));
    assert!(matches!(
        dkg_round_with_publisher(
            &mut states[2],
            &ApprovalFixture,
            &messages,
            &|digest| sign(&keys[2], digest),
            &|_| panic!("low-order approval reached the publisher"),
        ),
        Err(Error::InvalidPayload)
    ));
    assert_eq!(states[2].current_round(), Some(0));
    assert!(states[2].received().is_empty());
}
