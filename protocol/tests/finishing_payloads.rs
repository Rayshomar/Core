//! ADR-0075 v1 inner payload vectors and reader conformance.

#![cfg(feature = "client")]

use alloy_primitives::{Address, B256, Bytes, U256, b256, hex, keccak256};
use alloy_sol_types::SolValue;
use protocol::ballot::SingleChoice;
use protocol::ballot::single_choice::SingleChoiceParams;
use protocol::board::{CipherTally, ElectionResult, PartialDecryption};
use protocol::encoding::BlobRef;
use protocol::fhe::{ElectionContext, ObjectKind, TfheParams, safe_serialize};
use protocol::finishing::*;
use tfhe::prelude::*;
use tfhe::{ClientKey, ConfigBuilder, FheUint8, FheUint16};

const TALLY_TAG: &str = "rayshomar/tally/v1";
const PARTIAL_TAG: &str = "rayshomar/partial/v1";
const RESULT_TAG: &str = "rayshomar/result/single_choice/v1";
const DEV: &str = "insecure-dev/v1";
const PROOF_LIMIT: usize = 64 * 1024;

fn reference(bytes: &[u8]) -> BlobRef {
    BlobRef {
        strategy: 1,
        hash: keccak256(bytes),
        size: bytes.len() as u64,
        uri: String::new(),
    }
}

fn single(allow_blank: bool) -> SingleChoice {
    SingleChoice::new(SingleChoiceParams {
        candidates: 3,
        allowBlank: allow_blank,
        weighting: 0,
    })
    .unwrap()
}

fn context() -> ElectionContext {
    ElectionContext {
        chain_id: U256::ZERO,
        bbsc_address: Address::repeat_byte(0x42),
        attempt: 1,
        ballot_type: "single_choice/v1".into(),
        params_hash: B256::ZERO,
        ek_hash: B256::ZERO,
        crs_hash: B256::ZERO,
        evk_hash: B256::ZERO,
        tfhe_params: TfheParams::V1,
        revote_policy: 1,
        storage_strategy: 1,
        tally_width: 8,
    }
}

fn padded(bytes: &[u8]) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    bytes.extend([0; 32]);
    bytes
}

/// [DF-25] Foundry `cast abi-encode 'f(string,bytes[])'` and `cast keccak` fix the
/// top-level wire bytes with two distinguishable opaque entries.
#[test]
#[ignore = "pending #42"]
fn tally_bytes_and_commitment() {
    let entries = [
        Bytes::from_static(&[0xaa, 0xbb]),
        Bytes::from_static(&[0xcc]),
    ];
    let expected = hex!(
        "0000000000000000000000000000000000000000000000000000000000000040
         0000000000000000000000000000000000000000000000000000000000000080
         0000000000000000000000000000000000000000000000000000000000000012
         72617973686f6d61722f74616c6c792f76310000000000000000000000000000
         0000000000000000000000000000000000000000000000000000000000000002
         0000000000000000000000000000000000000000000000000000000000000040
         0000000000000000000000000000000000000000000000000000000000000080
         0000000000000000000000000000000000000000000000000000000000000002
         aabb000000000000000000000000000000000000000000000000000000000000
         0000000000000000000000000000000000000000000000000000000000000001
         cc00000000000000000000000000000000000000000000000000000000000000"
    );
    let (bytes, hash) = encode_tally(&entries);
    assert_eq!(bytes.as_ref(), expected);
    assert_eq!(
        hash,
        b256!("5f693f8d06e17dd187b5454fad1d6b898b62d7f7f45e64ad17112de528962848")
    );
    assert_eq!(reference(&bytes).hash, hash);
}

/// [DF-25] A reader checks the outer commitment, ABI, shape and each TFHE entry.
#[test]
#[ignore = "pending #42"]
fn tally_reader_requires_canonical_bounded_conformant_entries() {
    use tfhe::shortint::parameters::v1_8::V1_8_PARAM_MESSAGE_1_CARRY_1_KS_PBS_TUNIFORM_2M128;

    let ctx = context();
    let client = ClientKey::generate(ctx.tfhe_params.config());
    let first: Bytes = safe_serialize(&FheUint8::encrypt(1u8, &client))
        .unwrap()
        .into();
    let second: Bytes = safe_serialize(&FheUint8::encrypt(2u8, &client))
        .unwrap()
        .into();
    let entries = vec![first.clone(), second.clone()];
    let bytes = (TALLY_TAG, entries.as_slice()).abi_encode_params();
    let blob = reference(&bytes);
    assert_eq!(decode_tally(&bytes, &blob, &ctx, 2).unwrap(), entries);
    assert!(decode_tally(&bytes, &blob, &ctx, 3).is_err());
    let wrong_width = ElectionContext {
        tally_width: 16,
        ..ctx.clone()
    };
    assert!(decode_tally(&bytes, &blob, &wrong_width, 2).is_err());
    for corrupt in [
        BlobRef {
            size: blob.size + 1,
            ..blob.clone()
        },
        BlobRef {
            hash: B256::ZERO,
            ..blob
        },
    ] {
        assert!(decode_tally(&bytes, &corrupt, &ctx, 2).is_err());
    }

    let wide: Bytes = safe_serialize(&FheUint16::encrypt(1u16, &client))
        .unwrap()
        .into();
    let other_client = ClientKey::generate(ConfigBuilder::with_custom_parameters(
        V1_8_PARAM_MESSAGE_1_CARRY_1_KS_PBS_TUNIFORM_2M128,
    ));
    let other_params: Bytes = safe_serialize(&FheUint8::encrypt(1u8, &other_client))
        .unwrap()
        .into();
    let oversized: Bytes = vec![0; ObjectKind::Ciphertext.size_limit() as usize + 1].into();
    for (label, malformed) in [
        (
            "wrong tag",
            ("rayshomar/tally/v2", entries.as_slice()).abi_encode_params(),
        ),
        (
            "wrapped tuple",
            (TALLY_TAG, entries.as_slice()).abi_encode(),
        ),
        ("trailing ABI word", padded(&bytes)),
        ("truncated ABI", bytes[..bytes.len() - 32].to_vec()),
        (
            "wrong entry width",
            (TALLY_TAG, vec![first.clone(), wide]).abi_encode_params(),
        ),
        (
            "other PBS parameters",
            (TALLY_TAG, vec![first.clone(), other_params]).abi_encode_params(),
        ),
        (
            "malformed entry",
            (TALLY_TAG, vec![first.clone(), Bytes::from_static(b"bad")]).abi_encode_params(),
        ),
        (
            "entry over limit",
            (TALLY_TAG, vec![first, oversized]).abi_encode_params(),
        ),
    ] {
        assert!(
            decode_tally(&malformed, &reference(&malformed), &ctx, 2).is_err(),
            "{label}"
        );
    }
}

/// [DF-26] Foundry `cast abi-encode 'f(string,bytes,bytes)'` and `cast keccak` fix
/// the raw share and proof in top-level fields, without the session or party.
#[test]
#[ignore = "pending #42"]
fn partial_bytes_and_commitment() {
    let share = [0x11; 32];
    let mut proof = [0x22; 65];
    proof[64] = 27;
    let expected = hex!(
        "0000000000000000000000000000000000000000000000000000000000000060
         00000000000000000000000000000000000000000000000000000000000000a0
         00000000000000000000000000000000000000000000000000000000000000e0
         0000000000000000000000000000000000000000000000000000000000000014
         72617973686f6d61722f7061727469616c2f7631000000000000000000000000
         0000000000000000000000000000000000000000000000000000000000000020
         1111111111111111111111111111111111111111111111111111111111111111
         0000000000000000000000000000000000000000000000000000000000000041
         2222222222222222222222222222222222222222222222222222222222222222
         2222222222222222222222222222222222222222222222222222222222222222
         1b00000000000000000000000000000000000000000000000000000000000000"
    );
    let (bytes, hash) = encode_partial(&share, &proof);
    assert_eq!(bytes.as_ref(), expected);
    assert_eq!(
        hash,
        b256!("f89b753bc7f5685eeae8a265cef4f83c05182048efae3dc9adc42b02eb022fce")
    );
    assert_eq!(reference(&expected).hash, hash);
    assert_eq!(
        decode_partial(&expected, &reference(&expected), DEV).unwrap(),
        (
            Bytes::copy_from_slice(&share),
            Bytes::copy_from_slice(&proof)
        )
    );
}

/// [DF-26] An otherwise correctly committed payload cannot change the layout or backend bounds.
#[test]
#[ignore = "pending #42"]
fn partial_reader_requires_canonical_bounded_committed_fields() {
    let share = Bytes::from(vec![0x11; 32]);
    let proof = Bytes::from(vec![0x22; 64]);
    let canonical = (PARTIAL_TAG, &share, &proof).abi_encode_params();
    let blob = reference(&canonical);
    for corrupt in [
        BlobRef {
            size: blob.size - 1,
            ..blob.clone()
        },
        BlobRef {
            hash: B256::ZERO,
            ..blob
        },
    ] {
        assert!(decode_partial(&canonical, &corrupt, DEV).is_err());
    }
    for (label, malformed) in [
        (
            "wrong tag",
            ("rayshomar/partial/v2", &share, &proof).abi_encode_params(),
        ),
        ("wrapped tuple", (PARTIAL_TAG, &share, &proof).abi_encode()),
        ("trailing ABI word", padded(&canonical)),
        ("truncated ABI", canonical[..canonical.len() - 1].to_vec()),
        (
            "short share",
            (PARTIAL_TAG, Bytes::from(vec![0; 31]), &proof).abi_encode_params(),
        ),
        (
            "long share",
            (PARTIAL_TAG, Bytes::from(vec![0; 33]), &proof).abi_encode_params(),
        ),
        (
            "long proof",
            (PARTIAL_TAG, &share, Bytes::from(vec![0; PROOF_LIMIT + 1])).abi_encode_params(),
        ),
    ] {
        assert!(
            decode_partial(&malformed, &reference(&malformed), DEV).is_err(),
            "{label}"
        );
    }
}

/// [DF-27] Foundry `cast abi-encode 'f(string,uint64[],bool,uint64)'` and `cast keccak`
/// fix candidate order and distinguish absent blanks from a present zero count.
#[test]
#[ignore = "pending #42"]
fn result_bytes_and_commitment() {
    let with_blanks = hex!(
        "0000000000000000000000000000000000000000000000000000000000000080
         00000000000000000000000000000000000000000000000000000000000000e0
         0000000000000000000000000000000000000000000000000000000000000001
         0000000000000000000000000000000000000000000000000000000000000002
         0000000000000000000000000000000000000000000000000000000000000021
         72617973686f6d61722f726573756c742f73696e676c655f63686f6963652f76
         3100000000000000000000000000000000000000000000000000000000000000
         0000000000000000000000000000000000000000000000000000000000000003
         0000000000000000000000000000000000000000000000000000000000000002
         0000000000000000000000000000000000000000000000000000000000000000
         0000000000000000000000000000000000000000000000000000000000000001"
    );
    let counts = [2, 0, 1];
    let mut zero_blanks = with_blanks;
    zero_blanks[127] = 0;
    let mut absent_blanks = zero_blanks;
    absent_blanks[95] = 0;
    for (counted, blanks, expected, hash) in [
        (
            5,
            Some(2),
            with_blanks,
            b256!("cdc507de0c32a97d6d0ad819d6d4f614a5f74b3b64799a5759eb8a86c8ae0fd3"),
        ),
        (
            3,
            Some(0),
            zero_blanks,
            b256!("581293b195f4bdb9a39e837605c39cf3ea5b270403927309b63e803f45756346"),
        ),
        (
            5,
            None,
            absent_blanks,
            b256!("0d8417cb3ed985666e2ea649572a90c2cea9408cbc2ef429958573d6933d3500"),
        ),
    ] {
        let params = single(blanks.is_some());
        let (bytes, written_hash) = encode_single_choice_result(&params, counted, &counts).unwrap();
        assert_eq!(bytes.as_ref(), expected);
        assert_eq!(written_hash, hash);
        assert_eq!(keccak256(bytes), hash);
        let read = decode_single_choice_result(&expected, &params, counted).unwrap();
        assert_eq!(read.counts, counts);
        assert_eq!(read.blanks, blanks);
    }
}

/// [DF-27] Readers reject noncanonical words, inconsistent counts and an unfrozen blank flag.
#[test]
#[ignore = "pending #42"]
fn result_reader_requires_canonical_consistent_fields() {
    let counts = vec![2u64, 0, 1];
    let canonical = (RESULT_TAG, counts.as_slice(), true, 2u64).abi_encode_params();
    let mut bool_overflow = canonical.clone();
    bool_overflow[95] = 2;
    let mut count_overflow = canonical.clone();
    count_overflow[8 * 32] = 1;
    let params = single(true);
    for (label, malformed) in [
        (
            "wrong tag",
            (
                "rayshomar/result/single_choice/v2",
                counts.as_slice(),
                true,
                2u64,
            )
                .abi_encode_params(),
        ),
        (
            "wrapped tuple",
            (RESULT_TAG, counts.as_slice(), true, 2u64).abi_encode(),
        ),
        ("trailing ABI word", padded(&canonical)),
        ("out-of-range bool", bool_overflow),
        ("out-of-range uint64", count_overflow),
        (
            "wrong shape",
            (RESULT_TAG, vec![2u64, 1], true, 2u64).abi_encode_params(),
        ),
        (
            "oversized array",
            (RESULT_TAG, vec![0u64; 513], true, 5u64).abi_encode_params(),
        ),
        (
            "sum above counted",
            (RESULT_TAG, vec![3u64, 3, 0], true, 0u64).abi_encode_params(),
        ),
        (
            "sum overflow",
            (RESULT_TAG, vec![u64::MAX, 1, 0], true, 0u64).abi_encode_params(),
        ),
        (
            "wrong blank flag",
            (RESULT_TAG, counts.as_slice(), false, 0u64).abi_encode_params(),
        ),
        (
            "wrong blank count",
            (RESULT_TAG, counts.as_slice(), true, 1u64).abi_encode_params(),
        ),
    ] {
        assert!(
            decode_single_choice_result(&malformed, &params, 5).is_err(),
            "{label}"
        );
    }
    let absent_but_nonzero = (RESULT_TAG, counts.as_slice(), false, 2u64).abi_encode_params();
    assert!(decode_single_choice_result(&absent_but_nonzero, &single(false), 5).is_err());
}

/// [DF-25] [DF-26] [DF-27] Outer log readers preserve legacy references and bytes.
/// A matching outer commitment does not make an older inner payload v1.
#[test]
#[ignore = "pending #42"]
fn historical_board_entries_remain_inspectable() {
    alloy_sol_types::sol! {
        struct LegacyTally {
            uint32 countedCount;
            bytes32 countedListHash;
            BlobRef countedList;
            BlobRef cipherTally;
        }
    }

    let old = Bytes::from_static(b"historical development data");
    let blob = reference(&old);
    let list = reference(&vec![0u64, 1].abi_encode());
    let encoded = LegacyTally {
        countedCount: 2,
        countedListHash: list.hash,
        countedList: list,
        cipherTally: blob.clone(),
    }
    .abi_encode();
    let (tally, checked_count) = CipherTally::decode_logged(&encoded).unwrap();
    assert_eq!(tally.countedCount, 2);
    assert_eq!(tally.cipherTally.hash, blob.hash);
    assert_eq!(checked_count, None);
    assert!(decode_tally(&old, &tally.cipherTally, &context(), 2).is_err());

    let partial = PartialDecryption {
        sessionId: B256::repeat_byte(1),
        leaf: B256::repeat_byte(2),
        data: blob,
        payload: old.clone(),
    };
    let logged = PartialDecryption::abi_decode(&partial.abi_encode()).unwrap();
    assert_eq!(logged, partial);
    assert!(decode_partial(&logged.payload, &logged.data, DEV).is_err());

    let result = ElectionResult {
        resultHash: keccak256(&old),
        result: old,
    };
    let logged = ElectionResult::abi_decode(&result.abi_encode()).unwrap();
    assert_eq!(logged, result);
    assert!(decode_single_choice_result(&logged.result, &single(false), 2).is_err());
}
