//! Conformance tests: reading and verifying ballots (data formats §2, ballot types §1, ballot
//! submission §1 and §5). Run with `--features server,test-keys` (and `--release`: key
//! generation and proofs are slow without optimizations).

use std::sync::OnceLock;

use alloy_primitives::keccak256;
use protocol::encoding::{Address, B256, U256, ballot_metadata};
use protocol::fhe::{
    BallotShape, ElectionContext, ElectionKeys, EntryKind, Error, TfheParams, crs_max_bits,
    read_ballot, safe_serialize, test_keys, verify_ballot,
};
use tfhe::prelude::*;
use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
use tfhe::shortint::parameters::v1_8::{
    V1_8_PARAM_KEYSWITCH_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV1,
    V1_8_PARAM_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV1,
};
use tfhe::zk::{CompactPkeCrs, ZkComputeLoad};
use tfhe::{
    ClientKey, CompactCiphertextListExpander, CompactPublicKey, ConfigBuilder, FheBool,
    FheBoolConformanceParams, FheUint8, FheUint8ConformanceParams, ProvenCompactCiphertextList,
    ServerKey, set_server_key,
};

const PARAMS: TfheParams = TfheParams::V1;
const LEAF: B256 = B256::repeat_byte(0x11);
const VALUES: [u64; 4] = [0, 1, 0, 200];

/// The election's shape: three `FheBool` and one 8-bit integer, 7 blocks.
fn shape() -> BallotShape {
    BallotShape(vec![
        EntryKind::Bool,
        EntryKind::Bool,
        EntryKind::Bool,
        EntryKind::Uint(8),
    ])
}

/// A shape with room for every ballot these tests build, so only the shape check can refuse
/// them.
fn crs_shape() -> BallotShape {
    BallotShape(vec![EntryKind::Bool; 12])
}

fn ctx() -> ElectionContext {
    ElectionContext {
        chain_id: U256::from(31337),
        bbsc_address: Address::repeat_byte(0xbb),
        attempt: 1,
        ballot_type: "single_choice/v1".into(),
        params_hash: B256::repeat_byte(1),
        ek_hash: B256::repeat_byte(2),
        crs_hash: B256::repeat_byte(3),
        evk_hash: B256::repeat_byte(4),
        tfhe_params: PARAMS,
        revote_policy: 2,
        storage_strategy: 1,
        tally_width: 16,
    }
}

/// Ballot metadata of `ctx` and `leaf` (ballot submission §1).
fn metadata(ctx: &ElectionContext, leaf: B256) -> Vec<u8> {
    ballot_metadata(ctx.chain_id, ctx.bbsc_address, leaf)
}

/// One key set for every test of this binary, with a CRS for [`crs_shape`].
fn keys() -> &'static test_keys::TestKeys {
    static K: OnceLock<test_keys::TestKeys> = OnceLock::new();
    K.get_or_init(|| {
        let bits = crs_max_bits(PARAMS, &crs_shape()).expect("valid shape");
        test_keys::TestKeys::generate(PARAMS, bits)
    })
}

/// The serialized ballot of [`VALUES`] for [`ctx`] and [`LEAF`].
fn valid_ballot() -> &'static [u8] {
    static B: OnceLock<Vec<u8>> = OnceLock::new();
    B.get_or_init(|| ballot(&keys().crs, &shape(), &VALUES, &metadata(&ctx(), LEAF)))
}

/// A serialized ballot under the test EK.
fn ballot(crs: &CompactPkeCrs, shape: &BallotShape, values: &[u64], metadata: &[u8]) -> Vec<u8> {
    let list = test_keys::ballot(&keys().ek, crs, shape, values, metadata);
    safe_serialize(&list).expect("serialize")
}

/// `verify_ballot` with its payload hash, the test EK and EvK, and `crs`.
fn verify(
    ctx: &ElectionContext,
    leaf: B256,
    ct: &[u8],
    shape: &BallotShape,
    crs: &CompactPkeCrs,
) -> Result<CompactCiphertextListExpander, Error> {
    let keys = keys();
    let keys = ElectionKeys {
        ek: &keys.ek,
        evk: &keys.evk,
        crs,
    };
    verify_ballot(ctx, leaf, keccak256(ct), ct, shape, &keys)
}

/// The decrypted entries of an expanded ballot of [`shape`].
fn decrypt(ex: &CompactCiphertextListExpander, client: &ClientKey) -> Vec<u64> {
    assert_eq!(ex.len(), 4);
    let mut out: Vec<u64> = (0..3)
        .map(|i| {
            let b: FheBool = ex.get(i).expect("entry").expect("FheBool");
            u64::from(b.decrypt(client))
        })
        .collect();
    let u: FheUint8 = ex.get(3).expect("entry").expect("FheUint8");
    out.push(u64::from(FheDecrypt::<u8>::decrypt(&u, client)));
    out
}

/// [SM-03] A valid ballot verifies against the metadata rebuilt from the context and the leaf,
/// and expands to the encrypted values.
#[test]
#[ignore = "pending #23"]
fn valid_ballot_verifies() {
    let keys = keys();
    let ex = verify(&ctx(), LEAF, valid_ballot(), &shape(), &keys.crs).expect("valid ballot");
    assert_eq!(decrypt(&ex, &keys.client), VALUES);
}

/// [SM-03] The same `ct` is rejected under another chain ID, BBSC or eligibility leaf (a copied
/// ballot), and with a payload hash other than `keccak256(ct)`.
#[test]
#[ignore = "pending #23"]
fn ballot_is_bound_to_chain_bbsc_and_leaf() {
    let keys = keys();
    let ct = valid_ballot();
    let crs = &keys.crs;

    let other_chain = ElectionContext {
        chain_id: U256::from(1),
        ..ctx()
    };
    let other_bbsc = ElectionContext {
        bbsc_address: Address::repeat_byte(0xbc),
        ..ctx()
    };
    for (name, c, leaf) in [
        ("chain_id", &other_chain, LEAF),
        ("bbsc", &other_bbsc, LEAF),
        ("eligibility_leaf", &ctx(), B256::repeat_byte(0x12)),
    ] {
        assert_eq!(
            verify(c, leaf, ct, &shape(), crs).err(),
            Some(Error::ProofRejected),
            "{name}"
        );
    }

    let ek = ElectionKeys {
        ek: &keys.ek,
        evk: &keys.evk,
        crs,
    };
    let mut wrong = keccak256(ct);
    wrong.0[31] ^= 1;
    assert_eq!(
        verify_ballot(&ctx(), LEAF, wrong, ct, &shape(), &ek).err(),
        Some(Error::PayloadHashMismatch)
    );
}

/// [DF-03] A ballot with one entry too many or too few is refused by the reader and by
/// verification.
#[test]
#[ignore = "pending #23"]
fn wrong_entry_count_is_refused() {
    let keys = keys();
    let md = metadata(&ctx(), LEAF);
    let mut more = shape().0;
    more.push(EntryKind::Bool);
    let mut fewer = shape().0;
    fewer.remove(0);
    for (name, entries, values) in [
        ("one more", more, vec![0, 1, 0, 200, 1]),
        ("one fewer", fewer, vec![1, 0, 200]),
    ] {
        let ct = ballot(&keys.crs, &BallotShape(entries), &values, &md);
        assert_eq!(
            read_ballot(PARAMS, &keys.crs, &shape(), &ct).err(),
            Some(Error::NotConformant),
            "{name}"
        );
        assert!(
            verify(&ctx(), LEAF, &ct, &shape(), &keys.crs).is_err(),
            "{name}"
        );
    }
}

/// [DF-03] A ballot with the shape's block count (7) but other entry kinds is refused.
#[test]
#[ignore = "pending #23"]
fn other_entry_kinds_are_refused() {
    use EntryKind::{Bool, Uint};
    let keys = keys();
    let md = metadata(&ctx(), LEAF);
    for (entries, values) in [
        (vec![Uint(2), Bool, Bool, Uint(8)], vec![0, 1, 0, 200]),
        (vec![Bool; 7], vec![0, 1, 0, 0, 0, 1, 1]),
        (
            vec![Bool, Bool, Bool, Uint(4), Uint(4)],
            vec![0, 1, 0, 8, 12],
        ),
        (vec![Uint(8), Bool, Bool, Bool], vec![200, 0, 1, 0]),
    ] {
        let s = BallotShape(entries);
        let ct = ballot(&keys.crs, &s, &values, &md);
        assert_eq!(
            read_ballot(PARAMS, &keys.crs, &shape(), &ct).err(),
            Some(Error::NotConformant),
            "{s:?}"
        );
        assert!(
            verify(&ctx(), LEAF, &ct, &shape(), &keys.crs).is_err(),
            "{s:?}"
        );
    }
}

/// [DF-03] A ballot made under another parameter set (TFHE-rs 1.8's ZK v1 compact public key
/// parameters, of dimension 1024 instead of 2048) is refused.
#[test]
#[ignore = "pending #23"]
fn ballot_under_other_parameters_is_refused() {
    let keys = keys();
    let config =
        ConfigBuilder::with_custom_parameters(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128)
            .use_dedicated_compact_public_key_parameters((
                V1_8_PARAM_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV1,
                V1_8_PARAM_KEYSWITCH_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV1,
            ))
            .build();
    let client = ClientKey::generate(config);
    let ek = CompactPublicKey::new(&client);
    let bits = crs_max_bits(PARAMS, &crs_shape()).expect("valid shape");
    let crs = CompactPkeCrs::from_config(config, bits).expect("CRS");
    let list = ProvenCompactCiphertextList::builder(&ek)
        .push(false)
        .push(true)
        .push(false)
        .push(200u8)
        .build_with_proof_packed(&crs, &metadata(&ctx(), LEAF), ZkComputeLoad::Verify)
        .expect("ballot");
    let ct = safe_serialize(&list).expect("serialize");
    assert!(read_ballot(PARAMS, &keys.crs, &shape(), &ct).is_err());
    assert!(verify(&ctx(), LEAF, &ct, &shape(), &keys.crs).is_err());
}

/// [DF-03] A ballot proven with another CRS is refused.
#[test]
#[ignore = "pending #23"]
fn ballot_under_other_crs_is_refused() {
    let keys = keys();
    let bits = crs_max_bits(PARAMS, &crs_shape()).expect("valid shape");
    let other = test_keys::crs(PARAMS, bits);
    let ct = ballot(&other, &shape(), &VALUES, &metadata(&ctx(), LEAF));
    assert!(verify(&ctx(), LEAF, &ct, &shape(), &keys.crs).is_err());
}

/// `crs_max_bits`: a CRS of `crs_max_bits(shape)` proves a ballot of the shape in one list, and a
/// ballot of a larger shape than the CRS allows is refused.
#[test]
#[ignore = "pending #23"]
fn crs_max_bits_bounds_the_ballot() {
    let keys = keys();
    let md = metadata(&ctx(), LEAF);
    let exact = test_keys::crs(PARAMS, crs_max_bits(PARAMS, &shape()).expect("valid shape"));
    let ct = ballot(&exact, &shape(), &VALUES, &md);
    let ex = verify(&ctx(), LEAF, &ct, &shape(), &exact).expect("ballot within the CRS");
    assert_eq!(decrypt(&ex, &keys.client), VALUES);

    let small_shape = BallotShape(vec![EntryKind::Bool, EntryKind::Bool]);
    let small = test_keys::crs(PARAMS, crs_max_bits(PARAMS, &small_shape).expect("valid"));
    let ct = ballot(&small, &shape(), &VALUES, &md);
    assert!(read_ballot(PARAMS, &small, &shape(), &ct).is_err());
    assert!(verify(&ctx(), LEAF, &ct, &shape(), &small).is_err());
}

/// [BT-09] Verification expands in the sanitizing mode with the EvK's casting key: the entries
/// come out under the compute parameters and decrypt with the compute key.
#[test]
#[ignore = "pending #23"]
fn entries_come_out_under_the_compute_parameters() {
    let keys = keys();
    let ex = verify(&ctx(), LEAF, valid_ballot(), &shape(), &keys.crs).expect("valid ballot");
    let bool_params = FheBoolConformanceParams::from(&keys.evk);
    for i in 0..3 {
        let b: FheBool = ex.get(i).expect("entry").expect("FheBool");
        assert!(b.is_conformant(&bool_params), "entry {i}");
    }
    let u: FheUint8 = ex.get(3).expect("entry").expect("FheUint8");
    assert!(u.is_conformant(&FheUint8ConformanceParams::from(&keys.evk)));
    assert_eq!(decrypt(&ex, &keys.client), VALUES);
}

/// [BT-09] With an EvK without casting key, verification fails instead of expanding without
/// casting, even when the thread has a usable server key set.
#[test]
#[ignore = "pending #23"]
fn evk_without_casting_key_is_refused() {
    let keys = keys();
    set_server_key(keys.evk.clone());
    let (isk, _casting, comp, decomp, ns, nsc, rr, oprf, tk, tag) =
        keys.evk.clone().into_raw_parts();
    let evk = ServerKey::from_raw_parts(isk, None, comp, decomp, ns, nsc, rr, oprf, tk, tag);
    let ct = valid_ballot();
    let ek = ElectionKeys {
        ek: &keys.ek,
        evk: &evk,
        crs: &keys.crs,
    };
    assert_eq!(
        verify_ballot(&ctx(), LEAF, keccak256(ct), ct, &shape(), &ek).err(),
        Some(Error::NoCastingKey)
    );
}
