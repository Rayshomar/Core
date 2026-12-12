//! Pending native threshold-key conformance for key generation §§2–7 and threshold decryption §1.

#[path = "../../dkg/tests/common/mod.rs"]
mod common;

use std::cell::RefCell;
use std::sync::{Arc, OnceLock};

use alloy_primitives::keccak256;
use common::{BOARD, session, sign};
use decryption::Backend as DecryptionBackend;
use decryption::insecure_dev::{Error, Partial, Tally, combine, partial_decrypt, verify_partial};
use dkg::insecure_dev::{InsecureDev, Output, check_public_outputs, dkg_finalize};
use dkg::{
    ArtifactRef, Backend, Message, Round, State, dkg_init, dkg_round, dkg_round_with_publisher,
};
use k256::ecdsa::SigningKey;
use protocol::board::BROADCAST;
use protocol::encoding::{B256, U256};
use protocol::fhe::{
    BallotShape, ElectionContext, EntryKind, Error as FheError, ObjectKind, TfheParams, read_crs,
    read_ek, read_evk, safe_serialize,
};
use protocol::sealed_secret::Kind;
use tfhe::prelude::CiphertextList;
use tfhe::{CompactCiphertextList, FheUint8, FheUint16, with_server_key_as_context};

const PASSPHRASE: &[u8] = b"local threshold conformance only";
const RESULT: [u8; 2] = [3, 1];

fn approved_shape() -> &'static BallotShape {
    static SHAPE: OnceLock<BallotShape> = OnceLock::new();
    SHAPE.get_or_init(|| BallotShape(vec![EntryKind::Bool; RESULT.len()]))
}

struct Ceremony {
    outputs: Vec<Output>,
    replayed_hash: B256,
    keys: [SigningKey; 3],
    session: B256,
    threshold: u8,
    context: ElectionContext,
    saved_state: Vec<u8>,
    evk_artifact: Arc<[u8]>,
    evk_reference: ArtifactRef,
    broadcast_len: usize,
}

fn addressed_to(messages: &[Message], party: u16) -> Vec<Message> {
    messages
        .iter()
        .filter(|m| m.to == BROADCAST || m.to == party)
        .cloned()
        .collect()
}

fn hashes(output: &Output) -> [B256; 3] {
    [&output.public.ek, &output.public.evk, &output.public.crs]
        .map(|bytes| keccak256(bytes.as_ref()))
}

fn ceremony() -> &'static Ceremony {
    static CEREMONY: OnceLock<Ceremony> = OnceLock::new();
    CEREMONY.get_or_init(|| {
        let backend = InsecureDev;
        assert_eq!(backend.backend_id(), "insecure-dev/v1");
        let (params, keys) = session(backend.backend_id());
        let (mut states, mut incoming): (Vec<_>, Vec<_>) = (1..=3)
            .zip(&keys)
            .map(|(party, key)| {
                dkg_init(&params, &backend, party, &|digest| sign(key, digest)).unwrap()
            })
            .unzip();
        let stored = serde_json::to_vec(&states[0]).unwrap();
        let mut replay: State = serde_json::from_slice(&stored).unwrap();
        let mut done = [false; 3];
        let mut replay_done = false;
        let uploaded = RefCell::new(None::<Arc<[u8]>>);
        const EVK_URI: &str = "ipfs://bafkreiffuws2ljnfuws2ljnfuws2ljnfuws2ljnfuws2ljnfuws2ljnfuu";
        let publish = |bytes: &[u8]| {
            *uploaded.borrow_mut() = Some(Arc::from(bytes));
            Ok(EVK_URI.to_string())
        };
        for _ in 0..backend.rounds() {
            let mut outgoing = Vec::new();
            if !replay_done {
                let mut inbox = addressed_to(&incoming, 1);
                inbox.reverse();
                let signer = |digest| sign(&keys[0], digest);
                replay_done = matches!(
                    dkg_round(&mut replay, &backend, &inbox, &signer).unwrap(),
                    Round::Done
                );
            }
            for (i, (state, key)) in states.iter_mut().zip(&keys).enumerate() {
                if done[i] {
                    continue;
                }
                let party = u16::try_from(i + 1).unwrap();
                let inbox = addressed_to(&incoming, party);
                let result = if i == 2 && state.current_round() == Some(0) {
                    dkg_round_with_publisher(
                        state,
                        &backend,
                        &inbox,
                        &|digest| sign(key, digest),
                        &publish,
                    )
                } else {
                    dkg_round(state, &backend, &inbox, &|digest| sign(key, digest))
                };
                match result.unwrap() {
                    Round::Continue(messages) => outgoing.extend(messages),
                    Round::Done => done[i] = true,
                }
            }
            assert_eq!(replay_done, done[0]);
            if done.into_iter().all(|done| done) {
                break;
            }
            incoming = outgoing;
        }
        assert!(done.into_iter().all(|done| done), "ceremony did not finish");
        let evk_artifact = uploaded.into_inner().unwrap();
        let evk_reference = ArtifactRef {
            hash: keccak256(&evk_artifact),
            size: evk_artifact.len() as u64,
            uri: EVK_URI.to_string(),
        };
        let fetch = |reference: &ArtifactRef| {
            assert_eq!(reference.hash, evk_reference.hash);
            assert_eq!(reference.uri, evk_reference.uri);
            Ok(Arc::clone(&evk_artifact))
        };
        let broadcast_len = states[2].received().last().unwrap().payload.len();
        let saved_state = serde_json::to_vec(&states[0]).unwrap();
        let replayed_hash = backend
            .finalize(replay, PASSPHRASE, &fetch)
            .unwrap()
            .transcript_hash;
        let outputs: Vec<_> = states
            .into_iter()
            .map(|state| backend.finalize(state, PASSPHRASE, &fetch).unwrap())
            .collect();
        let [ek_hash, evk_hash, crs_hash] = hashes(&outputs[2]);
        Ceremony {
            outputs,
            replayed_hash,
            keys,
            session: params.session_id,
            threshold: params.t,
            saved_state,
            evk_artifact,
            evk_reference,
            broadcast_len,
            context: ElectionContext {
                chain_id: U256::ZERO,
                bbsc_address: BOARD,
                attempt: 1,
                ballot_type: "single_choice/v1".into(),
                params_hash: B256::ZERO,
                ek_hash,
                evk_hash,
                crs_hash,
                tfhe_params: TfheParams::V1,
                revote_policy: 1,
                storage_strategy: 1,
                tally_width: 8,
            },
        }
    })
}

/// [DF-05] [KG-13] Even with calldata election storage, the signed dealer broadcast
/// commits only to an off-chain EvK reference; altered fetched bytes fail finalization.
#[test]
fn calldata_ceremony_fetches_and_authenticates_offchain_evk() {
    let ceremony = ceremony();
    assert!(ceremony.evk_reference.uri.starts_with("ipfs://"));
    assert!(ceremony.broadcast_len < ceremony.evk_artifact.len());
    assert!(ceremony.evk_reference.matches(&ceremony.evk_artifact));
    let state: State = serde_json::from_slice(&ceremony.saved_state).unwrap();
    let mut altered = ceremony.evk_artifact.to_vec();
    altered[0] ^= 1;
    let bad = Arc::<[u8]>::from(altered);
    assert!(matches!(
        dkg_finalize(state, PASSPHRASE, &|_| Ok(Arc::clone(&bad))),
        Err(dkg::Error::PublicOutputMismatch("EvK"))
    ));
}

/// [KG-09] [KG-13] [KG-14] [DF-09] Explicit native opt-in enables a complete ceremony.
/// Every party agrees on public outputs and the transcript, including after deserialization.
#[test]
fn ceremony_seals_distinct_shares_and_checks_each_public_hash() {
    let ceremony = ceremony();
    let dealer = &ceremony.outputs[2];
    let expected = hashes(dealer);
    assert_ne!(dealer.transcript_hash, B256::ZERO);
    assert_eq!(ceremony.replayed_hash, dealer.transcript_hash);
    assert_eq!(dealer.public.verification_keys.len(), 3);
    assert!(
        dealer
            .public
            .verification_keys
            .iter()
            .all(|key| !key.is_empty())
    );
    assert!(!dealer.public.backend_data.is_empty());
    let shape = BallotShape(vec![EntryKind::Uint(8)]);
    assert!(read_crs(&ceremony.context, &shape, &dealer.public.crs).is_ok());

    let mut shares = Vec::new();
    for party in &ceremony.outputs {
        assert_eq!(party.transcript_hash, dealer.transcript_hash);
        assert_eq!(hashes(party), expected);
        assert!(party.public.verification_keys == dealer.public.verification_keys);
        assert!(party.public.backend_data == dealer.public.backend_data);
        assert!(check_public_outputs(&party.public, expected).is_ok());
        for (i, artifact) in ["EK", "EvK", "CRS"].into_iter().enumerate() {
            let mut changed = expected;
            changed[i][0] ^= 1;
            assert!(
                check_public_outputs(&party.public, changed).is_err(),
                "{artifact}"
            );
        }
        let share = party
            .sealed_dsk
            .open(Kind::DecryptionShare, PASSPHRASE)
            .unwrap();
        assert!(!share.is_empty() && !shares.contains(&share));
        shares.push(share);
    }
}

struct Ciphertexts {
    entries: Vec<Vec<u8>>,
    wrong_width: Vec<u8>,
}

fn ciphertexts() -> &'static Ciphertexts {
    static CIPHERTEXTS: OnceLock<Ciphertexts> = OnceLock::new();
    CIPHERTEXTS.get_or_init(|| {
        let ceremony = ceremony();
        let public = &ceremony.outputs[2].public;
        let ek = read_ek(&ceremony.context, &public.ek).unwrap();
        let evk = read_evk(&ceremony.context, &public.evk).unwrap();
        let list = CompactCiphertextList::builder(&ek)
            .push(RESULT[0])
            .push(RESULT[1])
            .push(7u16)
            .build();
        let expanded = with_server_key_as_context(evk, || list.expand().unwrap());
        Ciphertexts {
            entries: (0..RESULT.len())
                .map(|i| safe_serialize(&expanded.get::<FheUint8>(i).unwrap().unwrap()).unwrap())
                .collect(),
            wrong_width: safe_serialize(&expanded.get::<FheUint16>(RESULT.len()).unwrap().unwrap())
                .unwrap(),
        }
    })
}

fn signed_partials(ceremony: &Ceremony, tally: Tally<'_>) -> Vec<Partial> {
    ceremony
        .outputs
        .iter()
        .zip(&ceremony.keys)
        .map(|(output, key)| {
            partial_decrypt(&output.sealed_dsk, PASSPHRASE, tally, &|digest| {
                sign(key, digest)
            })
            .unwrap()
        })
        .collect()
}

/// [TD-01] A verifier recomputes the tally binding from public bytes. Valid subsets give the
/// same expected plaintext. Wrong party, session, tally or signature never counts.
#[test]
fn verified_distinct_partials_recover_the_same_tally() {
    let ceremony = ceremony();
    let public = &ceremony.outputs[2].public;
    let tally = Tally {
        session: ceremony.session,
        context: &ceremony.context,
        entries: &ciphertexts().entries,
        shape: approved_shape(),
        report_invalid: false,
    };
    let partials = signed_partials(ceremony, tally);
    let mut swapped = tally.entries.to_vec();
    swapped.swap(0, 1);
    let other_tally = Tally {
        entries: &swapped,
        ..tally
    };
    let other_session = Tally {
        session: B256::repeat_byte(0x61),
        ..tally
    };

    for (i, (partial, vk)) in partials.iter().zip(&public.verification_keys).enumerate() {
        let party = u16::try_from(i + 1).unwrap();
        let next = (i + 1) % partials.len();
        assert_eq!(partial.party, party);
        assert!(verify_partial(vk, party, tally, partial));
        assert!(!verify_partial(vk, party, other_tally, partial));
        assert!(!verify_partial(vk, party, other_session, partial));
        assert!(!verify_partial(
            &public.verification_keys[next],
            party,
            tally,
            partial
        ));
        let mut forged = partial.clone();
        forged.party = u16::try_from(next + 1).unwrap();
        assert!(!verify_partial(vk, party, tally, &forged));
        let mut forged = partial.clone();
        forged.share[0] ^= 1;
        assert!(!verify_partial(vk, party, tally, &forged));
        let mut forged = partial.clone();
        forged.proof[0] ^= 1;
        assert!(!verify_partial(vk, party, tally, &forged));
    }

    let recover = |tally, shares: &[Partial]| combine(public, ceremony.threshold, tally, shares);
    assert!(recover(tally, &partials[..1]).is_err());
    assert!(recover(tally, &[partials[0].clone(), partials[0].clone()]).is_err());
    assert!(recover(other_session, &partials[..2]).is_err());
    assert!(recover(other_tally, &partials[..2]).is_err());
    let mut bad_proof = partials[..2].to_vec();
    bad_proof[1].proof[0] ^= 1;
    assert!(recover(tally, &bad_proof).is_err());
    for [i, j] in [[0, 1], [0, 2], [1, 2]] {
        let subset = [partials[i].clone(), partials[j].clone()];
        assert_eq!(recover(tally, &subset).unwrap(), RESULT.map(u64::from));
    }
}

/// [DF-01] [DF-02] To create a partial, a party accepts only bounded, versioned entries
/// conformant with the advertised TFHE parameters and tally width.
#[test]
fn decryption_refuses_bad_tfhe_entries_before_issuing_a_partial() {
    let ceremony = ceremony();
    let ciphertexts = ciphertexts();
    let tally = Tally {
        session: ceremony.session,
        context: &ceremony.context,
        entries: &ciphertexts.entries,
        shape: approved_shape(),
        report_invalid: false,
    };
    let first = &ceremony.outputs[0].sealed_dsk;
    let signer = |digest| sign(&ceremony.keys[0], digest);
    assert!(partial_decrypt(first, PASSPHRASE, tally, &signer).is_ok());

    for (label, entry) in [
        ("malformed", vec![0, 1, 2]),
        ("wrong width", ciphertexts.wrong_width.clone()),
    ] {
        let entries = [tally.entries[0].clone(), entry];
        let bad_tally = Tally {
            entries: &entries,
            ..tally
        };
        assert!(
            partial_decrypt(first, PASSPHRASE, bad_tally, &signer).is_err(),
            "{label}"
        );
    }
    let limit = usize::try_from(ObjectKind::Ciphertext.size_limit()).unwrap();
    let mut oversized = tally.entries.to_vec();
    oversized[1].resize(limit + 1, 0);
    assert!(matches!(
        partial_decrypt(
            first,
            PASSPHRASE,
            Tally {
                entries: &oversized,
                ..tally
            },
            &signer
        ),
        Err(Error::Ciphertext(FheError::TooLarge))
    ));
}

/// [DF-02] [TD-10] A tally with more conformant entries than the approved ballot shape
/// fails before signing and cannot be verified or combined.
#[test]
fn excessive_tally_entries_are_rejected_before_signing() {
    let ceremony = ceremony();
    let public = &ceremony.outputs[2].public;
    let mut entries = ciphertexts().entries.clone();
    entries.push(entries[0].clone());
    let tally = Tally {
        session: ceremony.session,
        context: &ceremony.context,
        entries: &entries,
        shape: approved_shape(),
        report_invalid: false,
    };
    let signer = |_: B256| -> Vec<u8> { panic!("oversized tally reached signer") };
    assert!(matches!(
        partial_decrypt(&ceremony.outputs[0].sealed_dsk, PASSPHRASE, tally, &signer),
        Err(Error::InvalidTally)
    ));
    let valid = Tally {
        entries: &ciphertexts().entries,
        ..tally
    };
    let partials = signed_partials(ceremony, valid);
    assert!(!verify_partial(
        &public.verification_keys[0],
        1,
        tally,
        &partials[0]
    ));
    assert!(matches!(
        combine(public, ceremony.threshold, tally, &partials[..2]),
        Err(Error::InvalidTally)
    ));
}

/// [TD-01] The next Core and agent layers can use the shared decryption boundary
/// without importing the development dealer's partial or tally types.
#[test]
fn shared_backend_interface_verifies_and_combines() {
    let ceremony = ceremony();
    let backend: &dyn DecryptionBackend = &decryption::insecure_dev::InsecureDev;
    assert_eq!(backend.backend_id(), "insecure-dev/v1");
    let tally = decryption::Tally {
        session: ceremony.session,
        context: &ceremony.context,
        entries: &ciphertexts().entries,
        shape: approved_shape(),
        report_invalid: false,
    };
    let partials: Vec<_> = ceremony.outputs[..2]
        .iter()
        .zip(&ceremony.keys[..2])
        .map(|(output, key)| {
            backend
                .partial_decrypt(&output.sealed_dsk, PASSPHRASE, tally, &|digest| {
                    sign(key, digest)
                })
                .unwrap()
        })
        .collect();
    let public = &ceremony.outputs[2].public;
    assert!(backend.verify_partial(&public.verification_keys[0], 1, tally, &partials[0]));
    assert_eq!(
        backend
            .combine(public, ceremony.threshold, tally, &partials)
            .unwrap(),
        RESULT.map(u64::from)
    );
}

fn webauthn_assertion(key: &p256::ecdsa::SigningKey, challenge: B256) -> Vec<u8> {
    use alloy_sol_types::{SolType, sol_data};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use p256::ecdsa::{Signature, signature::hazmat::PrehashSigner as _};
    use sha2::{Digest, Sha256};

    let prefix = r#"{"type":"webauthn.get","#;
    let client_data = format!(
        r#"{prefix}"challenge":"{}","origin":"https://vote.example","crossOrigin":false}}"#,
        URL_SAFE_NO_PAD.encode(challenge)
    );
    let mut authenticator_data = Sha256::digest(b"vote.example").to_vec();
    authenticator_data.push(0x05); // User present and user verified.
    authenticator_data.extend_from_slice(&1u32.to_be_bytes());
    let digest = Sha256::new()
        .chain_update(&authenticator_data)
        .chain_update(Sha256::digest(client_data.as_bytes()))
        .finalize();
    let signature: Signature = key.sign_prehash(&digest).unwrap();
    let signature = signature.normalize_s().unwrap_or(signature).to_bytes();
    type Assertion = (
        sol_data::FixedBytes<32>,
        sol_data::FixedBytes<32>,
        sol_data::Uint<256>,
        sol_data::Uint<256>,
        sol_data::Bytes,
        sol_data::String,
    );
    Assertion::abi_encode_params(&(
        B256::from_slice(&signature[..32]),
        B256::from_slice(&signature[32..]),
        U256::from(prefix.len()),
        U256::from(1),
        authenticator_data.as_slice(),
        client_data.as_str(),
    ))
}

/// [DF-21] [TD-01] Both decryption APIs accept a valid kind-1 WebAuthn assertion
/// and combine its share with a second party's. One byte over the proof limit fails.
#[test]
fn webauthn_partial_verifies_and_combines_at_the_proof_limit() {
    use alloy_sol_types::{SolType, sol_data};

    let ceremony = ceremony();
    let mut public = dkg::PublicOutputs {
        ek: Arc::clone(&ceremony.outputs[2].public.ek),
        evk: Arc::clone(&ceremony.outputs[2].public.evk),
        crs: Arc::clone(&ceremony.outputs[2].public.crs),
        verification_keys: ceremony.outputs[2].public.verification_keys.clone(),
        backend_data: ceremony.outputs[2].public.backend_data.clone(),
    };
    // Keep the ceremony's real share commitment and supply a kind-1 credential in its VK.
    type VerificationKey = (
        sol_data::FixedBytes<32>,
        sol_data::Uint<16>,
        sol_data::Uint<8>,
        sol_data::Bytes,
        sol_data::FixedBytes<32>,
    );
    let (session, party, _, _, commitment) =
        VerificationKey::abi_decode_params_validate(&public.verification_keys[0]).unwrap();
    let key = p256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
    let point = key.verifying_key().to_encoded_point(false);
    public.verification_keys[0] = VerificationKey::abi_encode_params(&(
        session,
        party,
        1u8,
        &point.as_bytes()[1..],
        commitment,
    ));
    let vk = &public.verification_keys[0];
    let native_tally = Tally {
        session,
        context: &ceremony.context,
        entries: &ciphertexts().entries,
        shape: approved_shape(),
        report_invalid: false,
    };
    let shared_tally = decryption::Tally {
        session,
        context: native_tally.context,
        entries: native_tally.entries,
        shape: native_tally.shape,
        report_invalid: false,
    };
    let backend: &dyn DecryptionBackend = &decryption::insecure_dev::InsecureDev;
    let sign_webauthn = |digest| {
        let mut assertion = webauthn_assertion(&key, digest);
        assert!(assertion.len() > 128);
        // DF-21 permits trailing bytes. Keep the signature valid at the exact limit.
        assertion.resize(dkg::MAX_DKG_SIGNATURE_BYTES, 0);
        assertion
    };
    let shares = &ceremony.outputs;
    let mut native = [
        partial_decrypt(
            &shares[0].sealed_dsk,
            PASSPHRASE,
            native_tally,
            &sign_webauthn,
        )
        .unwrap(),
        partial_decrypt(&shares[1].sealed_dsk, PASSPHRASE, native_tally, &|digest| {
            sign(&ceremony.keys[1], digest)
        })
        .unwrap(),
    ];
    let mut shared = [
        backend
            .partial_decrypt(
                &shares[0].sealed_dsk,
                PASSPHRASE,
                shared_tally,
                &sign_webauthn,
            )
            .unwrap(),
        backend
            .partial_decrypt(&shares[1].sealed_dsk, PASSPHRASE, shared_tally, &|digest| {
                sign(&ceremony.keys[1], digest)
            })
            .unwrap(),
    ];
    assert!(verify_partial(vk, party, native_tally, &native[0]));
    assert!(backend.verify_partial(vk, party, shared_tally, &shared[0]));
    let expected = RESULT.map(u64::from);
    assert_eq!(
        combine(&public, ceremony.threshold, native_tally, &native).unwrap(),
        expected
    );
    assert_eq!(
        backend
            .combine(&public, ceremony.threshold, shared_tally, &shared)
            .unwrap(),
        expected
    );

    native[0].proof.push(0);
    shared[0].proof.push(0);
    assert!(!verify_partial(vk, party, native_tally, &native[0]));
    assert!(!backend.verify_partial(vk, party, shared_tally, &shared[0]));
    assert!(matches!(
        combine(&public, ceremony.threshold, native_tally, &native),
        Err(Error::InvalidPartial(index)) if index == party
    ));
    assert!(
        backend
            .combine(&public, ceremony.threshold, shared_tally, &shared)
            .is_err()
    );
    let oversized_signature = |_| native[0].proof.clone();
    assert!(matches!(
        partial_decrypt(&shares[0].sealed_dsk, PASSPHRASE, native_tally, &oversized_signature),
        Err(Error::InvalidPartial(index)) if index == party
    ));
    assert!(
        backend
            .partial_decrypt(
                &shares[0].sealed_dsk,
                PASSPHRASE,
                shared_tally,
                &oversized_signature
            )
            .is_err()
    );
}
