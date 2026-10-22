//! Conformance tests without keys: the TFHE parameter identifier, `crs_max_bits`, and inputs
//! every reader refuses before parsing (data formats §2, key generation §1).

use alloy_primitives::keccak256;
use protocol::fhe::{
    BallotShape, EntryKind, Error, ObjectKind, TfheParams, crs_max_bits, read_ballot,
    safe_deserialize,
};
use tfhe::zk::CompactPkeCrs;
use tfhe::{CompactPublicKey, ServerKey};

/// `tfhe_params` (key generation §1): the identifier recorded on the BBSC is stable and maps back
/// to the same parameter set.
#[test]
#[ignore = "pending #23"]
fn tfhe_params_identifier_is_stable() {
    assert_eq!(
        TfheParams::V1.id(),
        "message_2_carry_2_ks_pbs_tuniform_2m128/v1"
    );
    assert_eq!(TfheParams::from_id(TfheParams::V1.id()), Ok(TfheParams::V1));
}

/// `tfhe_params`: an identifier this build does not know is refused, including near misses.
#[test]
#[ignore = "pending #23"]
fn unknown_tfhe_params_are_refused() {
    for id in [
        "",
        "message_2_carry_2_ks_pbs_tuniform_2m128",
        "message_2_carry_2_ks_pbs_tuniform_2m128/v2",
        "MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128/V1",
        " message_2_carry_2_ks_pbs_tuniform_2m128/v1",
        "PARAM_MESSAGE_2_CARRY_2_KS_PBS",
    ] {
        assert_eq!(TfheParams::from_id(id), Err(Error::UnknownParams), "{id:?}");
    }
}

/// `crs_max_bits` covers every block of the shape: an `FheBool` takes one block and a `Uint(b)`
/// takes b / 2 blocks of 2 message bits (ballot types §1, [BT-03]).
#[test]
#[ignore = "pending #23"]
fn crs_max_bits_covers_the_shape() {
    let cases = [
        (vec![EntryKind::Bool], 2),
        (vec![EntryKind::Bool; 5], 10),
        (vec![EntryKind::Uint(8)], 8),
        (
            vec![EntryKind::Bool, EntryKind::Uint(2), EntryKind::Uint(16)],
            20,
        ),
    ];
    for (entries, bits) in cases {
        let shape = BallotShape(entries);
        let max = crs_max_bits(TfheParams::V1, &shape).expect("valid shape");
        assert!(max >= bits, "{shape:?}: {max} < {bits}");
    }
}

/// Ballot types §1: integer entries are whole blocks, and a ballot has at least one entry.
#[test]
#[ignore = "pending #23"]
fn invalid_shapes_are_refused() {
    for entries in [
        vec![],
        vec![EntryKind::Uint(0)],
        vec![EntryKind::Uint(3)],
        vec![EntryKind::Bool, EntryKind::Uint(7)],
    ] {
        let shape = BallotShape(entries);
        assert_eq!(
            crs_max_bits(TfheParams::V1, &shape),
            Err(Error::InvalidShape),
            "{shape:?}"
        );
    }
}

/// [DF-02], [SM-04] Every kind has a size limit, and bytes over it are refused as too large
/// before parsing. The buffer is zeroed and never written, so it costs no memory unless read.
#[test]
#[ignore = "pending #23"]
fn input_over_the_size_limit_is_refused() {
    fn over(kind: ObjectKind) -> Vec<u8> {
        let limit = kind.size_limit();
        assert!(limit > 0, "{kind:?}");
        vec![0; usize::try_from(limit + 1).expect("limit fits in memory")]
    }
    assert_eq!(
        safe_deserialize::<CompactPublicKey>(&over(ObjectKind::Ek)).err(),
        Some(Error::TooLarge)
    );
    assert_eq!(
        safe_deserialize::<ServerKey>(&over(ObjectKind::Evk)).err(),
        Some(Error::TooLarge)
    );
    assert_eq!(
        safe_deserialize::<CompactPkeCrs>(&over(ObjectKind::Crs)).err(),
        Some(Error::TooLarge)
    );
    // The CRS is not looked at: the size check comes first.
    let crs = small_crs();
    let shape = BallotShape(vec![EntryKind::Bool]);
    assert_eq!(
        read_ballot(TfheParams::V1, &crs, &shape, &over(ObjectKind::Ballot)).err(),
        Some(Error::TooLarge)
    );
}

/// [DF-02], [SM-04] Empty and random bytes are refused by every reader with an error.
#[test]
#[ignore = "pending #23"]
fn empty_and_random_input_is_refused() {
    let crs = small_crs();
    let shape = BallotShape(vec![EntryKind::Bool]);
    let mut inputs = vec![Vec::new()];
    for (i, len) in [1usize, 7, 8, 64, 1000, 100_000].into_iter().enumerate() {
        let mut bytes = Vec::with_capacity(len);
        let mut block = keccak256([i as u8]);
        while bytes.len() < len {
            bytes.extend_from_slice(block.as_slice());
            block = keccak256(block);
        }
        bytes.truncate(len);
        inputs.push(bytes);
    }
    for bytes in &inputs {
        let n = bytes.len();
        assert!(
            safe_deserialize::<CompactPublicKey>(bytes).is_err(),
            "EK {n}"
        );
        assert!(safe_deserialize::<ServerKey>(bytes).is_err(), "EvK {n}");
        assert!(safe_deserialize::<CompactPkeCrs>(bytes).is_err(), "CRS {n}");
        assert!(
            read_ballot(TfheParams::V1, &crs, &shape, bytes).is_err(),
            "ballot {n}"
        );
    }
}

/// A CRS for one `FheBool`, for the ballot reader; these inputs never reach it.
fn small_crs() -> CompactPkeCrs {
    CompactPkeCrs::from_config(TfheParams::V1.config(), 2).expect("CRS")
}
