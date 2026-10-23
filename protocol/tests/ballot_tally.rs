//! Conformance tests: the homomorphic side of `single_choice/v1` and the canonical tally
//! `tally/v1` (`docs/protocols/ballot-types.md` §1, §1.5 and §2.1, BA-04, ADR-0071), with local
//! keys. Run with `--features server,test-keys` (and `--release`: key generation, proofs and PBS
//! are slow without optimizations).

use std::str::FromStr;
use std::sync::OnceLock;

use alloy_primitives::{B256, hex};
use protocol::ballot::single_choice::{ID, SingleChoiceParams};
use protocol::ballot::tally::{CountedBallot, sanitize, tally_v1, tally_v1_stages, widen};
use protocol::ballot::{Error, Params, SingleChoice};
use protocol::encoding::{Address, U256, ballot_metadata};
use protocol::fhe::{
    BallotShape, ElectionContext, ElectionKeys, EntryKind, Error as FheError, TfheObject,
    TfheParams, crs_max_bits, read_ballot, safe_serialize, test_keys,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tfhe::prelude::*;
use tfhe::{FheBool, FheUint, FheUint2Id, FheUint8Id, FheUint32Id, FheUintId, set_server_key};

const PARAMS: TfheParams = TfheParams::V1;
const CHAIN_ID: u64 = 31337;
const BBSC: Address = Address::repeat_byte(0xbb);

/// Ballots of three candidates, in this order: valid, blank, two choices, valid, valid, all
/// three. The first *N* make an election of *N* ballots.
const MIX: [[u64; 3]; 6] = [
    [0, 1, 0],
    [0, 0, 0],
    [1, 1, 0],
    [0, 1, 0],
    [0, 0, 1],
    [1, 1, 1],
];

fn single(candidates: u16, allow_blank: bool) -> SingleChoice {
    SingleChoice::new(SingleChoiceParams {
        candidates,
        allowBlank: allow_blank,
        weighting: 0,
    })
    .expect("valid parameters")
}

/// One key set for every test of this binary, with a CRS for four `FheBool` entries.
fn keys() -> &'static test_keys::TestKeys {
    static K: OnceLock<test_keys::TestKeys> = OnceLock::new();
    K.get_or_init(|| {
        let shape = BallotShape(vec![EntryKind::Bool; 4]);
        test_keys::TestKeys::generate(PARAMS, crs_max_bits(PARAMS, &shape).expect("shape"))
    })
}

/// Entries encrypted directly under the test client key, as an expanded ballot would hold them.
fn encrypt(values: &[u64]) -> Vec<FheBool> {
    values
        .iter()
        .map(|&v| FheBool::encrypt(v != 0, &keys().client))
        .collect()
}

fn decrypt_bools(entries: &[FheBool]) -> Vec<u64> {
    entries
        .iter()
        .map(|e| u64::from(e.decrypt(&keys().client)))
        .collect()
}

fn decrypt_uints<Id: FheUintId>(entries: &[FheUint<Id>], client: &tfhe::ClientKey) -> Vec<u64>
where
    FheUint<Id>: FheDecrypt<u64>,
{
    entries.iter().map(|e| e.decrypt(client)).collect()
}

fn leaf(i: usize) -> B256 {
    B256::repeat_byte(u8::try_from(i + 1).expect("few ballots"))
}

fn context(params: &Params, tally_width: u8) -> ElectionContext {
    ElectionContext {
        chain_id: U256::from(CHAIN_ID),
        bbsc_address: BBSC,
        attempt: 1,
        ballot_type: params.id().into(),
        params_hash: params.params_hash(),
        ek_hash: B256::ZERO,
        crs_hash: B256::ZERO,
        evk_hash: B256::ZERO,
        tfhe_params: PARAMS,
        revote_policy: 2,
        storage_strategy: 1,
        tally_width,
    }
}

/// Serialized proven ballots of `values` under the test keys, ballot *i* bound to [`leaf`]`(i)`.
fn ballots(ctx: &ElectionContext, shape: &BallotShape, values: &[[u64; 3]]) -> Vec<Vec<u8>> {
    let k = keys();
    values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let metadata = ballot_metadata(ctx.chain_id, ctx.bbsc_address, leaf(i));
            let list = test_keys::ballot(&k.ek, &k.crs, shape, v, &metadata);
            safe_serialize(&list).expect("serialize")
        })
        .collect()
}

fn counted(cts: &[Vec<u8>]) -> Vec<CountedBallot<'_>> {
    cts.iter()
        .enumerate()
        .map(|(i, ct)| CountedBallot {
            leaf: leaf(i),
            weight: 1,
            ct,
        })
        .collect()
}

fn election_keys(k: &test_keys::TestKeys) -> ElectionKeys<'_> {
    ElectionKeys {
        ek: &k.ek,
        evk: &k.evk,
        crs: &k.crs,
    }
}

/// The plaintext tally: the sum of the one-hot ballots (blank and invalid ones add nothing).
fn plain_tally(values: &[[u64; 3]]) -> Vec<u64> {
    (0..3)
        .map(|j| {
            values
                .iter()
                .filter(|v| v.iter().sum::<u64>() == 1)
                .map(|v| v[j])
                .sum()
        })
        .collect()
}

fn digest<T: TfheObject>(obj: &T) -> String {
    hex::encode(Sha256::digest(safe_serialize(obj).expect("serialize")))
}

/// [BT-03] A ballot of another shape than `shape(params)` is refused by `read_ballot` with that
/// shape (fewer or more entries, or an integer entry); a ballot of `encode`'s output is read.
#[test]
fn read_ballot_refuses_other_shapes() {
    let k = keys();
    let p = single(3, false);
    let shape = p.shape();
    let ok = test_keys::ballot(&k.ek, &k.crs, &shape, &p.encode(&[1]).expect("valid"), b"m");
    let ok = safe_serialize(&ok).expect("serialize");
    assert!(read_ballot(PARAMS, &k.crs, &shape, &ok).is_ok());
    for other in [
        vec![EntryKind::Bool; 2],
        vec![EntryKind::Bool; 4],
        vec![EntryKind::Bool, EntryKind::Bool, EntryKind::Uint(2)],
    ] {
        let values = vec![0; other.len()];
        let ct = test_keys::ballot(&k.ek, &k.crs, &BallotShape(other.clone()), &values, b"m");
        let ct = safe_serialize(&ct).expect("serialize");
        assert_eq!(
            read_ballot(PARAMS, &k.crs, &shape, &ct).err(),
            Some(FheError::NotConformant),
            "{other:?}"
        );
    }
}

/// [BT-06] `Valid` is 1 for a one-hot ballot and, only with `allowBlank`, for an all-zero ballot;
/// 0 for two choices and for all ones.
#[test]
fn valid_accepts_one_hot_and_blank_only_when_allowed() {
    set_server_key(keys().evk.clone());
    for blank in [false, true] {
        let p = single(3, blank);
        let valid = |m: &[u64]| -> bool { p.valid(1, &encrypt(m)).decrypt(&keys().client) };
        for m in [[1, 0, 0], [0, 1, 0], [0, 0, 1]] {
            assert!(valid(&m), "{m:?}");
        }
        assert_eq!(valid(&[0, 0, 0]), blank, "blank, allowBlank = {blank}");
        for m in [[1, 1, 0], [0, 1, 1], [1, 0, 1], [1, 1, 1]] {
            assert!(!valid(&m), "{m:?}");
        }
    }
}

/// [BT-06] With more than 255 candidates (the `FheUint16` sum of `Valid`), `Valid` is 1 for a
/// one-hot ballot, 0 for two choices, and equals `allowBlank` for an all-zero ballot (review
/// M1-5-03).
#[test]
fn valid_with_more_than_255_candidates() {
    set_server_key(keys().evk.clone());
    let at = |indices: &[usize]| -> Vec<u64> {
        (0..256).map(|i| u64::from(indices.contains(&i))).collect()
    };
    for blank in [false, true] {
        let p = single(256, blank);
        let valid = |m: &[u64]| -> bool { p.valid(1, &encrypt(m)).decrypt(&keys().client) };
        assert!(valid(&at(&[255])), "one-hot at 255, allowBlank = {blank}");
        assert!(!valid(&at(&[0, 255])), "0 and 255, allowBlank = {blank}");
        assert_eq!(valid(&at(&[])), blank, "blank, allowBlank = {blank}");
    }
}

/// [BT-06] Sanitization zeroes every entry of an invalid ballot and keeps a valid one unchanged.
#[test]
fn sanitize_zeroes_invalid_ballots_and_keeps_valid_ones() {
    set_server_key(keys().evk.clone());
    let p = single(3, false);
    for m in [[0, 1, 0], [0, 0, 1], [1, 1, 0], [1, 1, 1], [0, 0, 0]] {
        let entries = encrypt(&m);
        let sanitized = sanitize(&p.valid(1, &entries), &entries);
        let expected = if m.iter().sum::<u64>() == 1 {
            m.to_vec()
        } else {
            vec![0; 3]
        };
        assert_eq!(decrypt_bools(&sanitized), expected, "{m:?}");
    }
    let entries = encrypt(&[1, 0, 1]);
    let kept = sanitize(&FheBool::encrypt(true, &keys().client), &entries);
    assert_eq!(decrypt_bools(&kept), [1, 0, 1]);
}

/// [BT-06] Widening keeps every entry's value at the tally width *W* (8 and 32 bits).
#[test]
fn widen_keeps_the_value() {
    set_server_key(keys().evk.clone());
    let client = &keys().client;
    for m in [[1, 0, 1], [0, 1, 0]] {
        let entries = encrypt(&m);
        assert_eq!(decrypt_uints(&widen::<FheUint8Id>(&entries), client), m);
        assert_eq!(decrypt_uints(&widen::<FheUint32Id>(&entries), client), m);
    }
}

/// [BT-06] [BT-15] `tally_v1` of a mix of valid, blank and invalid ballots decrypts to the
/// plaintext counts of the valid ones, for N = 1, odd and even N, with and without `allowBlank`,
/// at W = 8 and W = 32.
#[test]
fn tally_v1_counts_the_valid_ballots() {
    let k = keys();
    for (blank, n) in [(false, 1), (true, 3), (false, 3), (true, 4), (false, 6)] {
        let p = single(3, blank);
        let params = Params::SingleChoice(p.clone());
        let values = &MIX[..n];
        let ctx = context(&params, 8);
        let cts = ballots(&ctx, &p.shape(), values);
        let tally = tally_v1::<FheUint8Id>(&ctx, &params, &counted(&cts), &election_keys(k))
            .expect("tally");
        assert_eq!(
            decrypt_uints(&tally, &k.client),
            plain_tally(values),
            "allowBlank = {blank}, N = {n}"
        );
        if n == 4 {
            let ctx = context(&params, 32);
            let tally = tally_v1::<FheUint32Id>(&ctx, &params, &counted(&cts), &election_keys(k))
                .expect("tally");
            assert_eq!(decrypt_uints(&tally, &k.client), plain_tally(values));
        }
    }
}

/// [BT-06] [BT-10] [SM-03] `tally_v1` refuses its inputs before any sum: a *W* too narrow for
/// the counted ballots or other than `ctx.tally_width`, parameters other than the context's, a
/// ballot counted under another leaf than its proof binds, and an empty list (review M1-5-01).
#[test]
fn tally_v1_refuses_bad_inputs() {
    let k = keys();
    let keys = election_keys(k);
    let p = single(3, true);
    let params = Params::SingleChoice(p.clone());
    let ctx = context(&params, 8);
    let cts = ballots(&ctx, &p.shape(), &MIX[..4]);
    let ballots = counted(&cts);

    // 4 ballots need more than 2 bits.
    let narrow = context(&params, 2);
    assert_eq!(
        tally_v1::<FheUint2Id>(&narrow, &params, &ballots, &keys).err(),
        Some(Error::TallyWidth)
    );
    assert_eq!(
        tally_v1::<FheUint32Id>(&ctx, &params, &ballots, &keys).err(),
        Some(Error::TallyWidth)
    );
    let other = Params::SingleChoice(single(3, false));
    assert_eq!(
        tally_v1::<FheUint8Id>(&ctx, &other, &ballots, &keys).err(),
        Some(Error::InvalidParams)
    );
    let mut wrong_leaf = ballots.clone();
    wrong_leaf[0].leaf = leaf(1);
    assert_eq!(
        tally_v1::<FheUint8Id>(&ctx, &params, &wrong_leaf, &keys).err(),
        Some(Error::Fhe(FheError::ProofRejected))
    );
    assert_eq!(
        tally_v1::<FheUint8Id>(&ctx, &params, &[], &keys).err(),
        Some(Error::NoBallots)
    );
}

/// [BT-06] [BT-15] `tally_v1` gives byte-identical ciphertexts when called from outer rayon pools
/// of 1 and 4 threads, and twice in a row (ADR-0071 point 5).
#[test]
fn tally_v1_bytes_do_not_depend_on_the_callers_pool() {
    let k = keys();
    let p = single(3, true);
    let params = Params::SingleChoice(p.clone());
    let ctx = context(&params, 8);
    let cts = ballots(&ctx, &p.shape(), &MIX[..4]);
    let ballots = counted(&cts);
    let keys = election_keys(k);
    let run = |threads: usize| -> Vec<Vec<u8>> {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .expect("pool");
        let tally = pool
            .install(|| tally_v1::<FheUint8Id>(&ctx, &params, &ballots, &keys))
            .expect("tally");
        tally
            .iter()
            .map(|c| safe_serialize(c).expect("serialize"))
            .collect()
    };
    let one = run(1);
    let four = run(4);
    let again = run(4);
    assert_eq!(one, four);
    assert_eq!(four, again);
}

/// The digests of every stage of `tally_v1` (the layout of `test-vectors/tally-v1.json`) and the
/// decrypted tally; checks that `tally_v1` returns the same bytes as the stages' tally.
fn stage_digests<Id: FheUintId>(
    ctx: &ElectionContext,
    params: &Params,
    ballots: &[CountedBallot<'_>],
    keys: &test_keys::TestKeys,
) -> (Value, Vec<u64>)
where
    FheUint<Id>: FheDecrypt<u64> + TfheObject,
{
    let s = tally_v1_stages::<Id>(ctx, params, ballots, &election_keys(keys)).expect("stages");
    let tally = tally_v1::<Id>(ctx, params, ballots, &election_keys(keys)).expect("tally");
    let d = |v: &[FheBool]| v.iter().map(digest).collect::<Vec<_>>();
    let du = |v: &[FheUint<Id>]| v.iter().map(digest).collect::<Vec<_>>();
    assert_eq!(du(&tally), du(&s.tally), "tally_v1 and its stages");
    let digests = json!({
        "expanded": s.expanded.iter().map(|b| d(b)).collect::<Vec<_>>(),
        "valid": d(&s.valid),
        "sanitized": s.sanitized.iter().map(|b| d(b)).collect::<Vec<_>>(),
        "widened": s.widened.iter().map(|b| du(b)).collect::<Vec<_>>(),
        "tally": du(&s.tally),
    });
    (digests, decrypt_uints(&s.tally, &keys.client))
}

/// [BT-06] [BT-15] For the seeded inputs of `test-vectors/tally-v1.json` (W = 8 and W = 32), the
/// SHA-256 of the `safe_serialize` bytes of the inputs and of every stage (expanded entries,
/// `Valid`, sanitized, widened, tally) equals the reference digests (ADR-0071 point 9), and the
/// tally decrypts to the case's plaintext counts. On a difference it prints the digests computed
/// here, in the file's layout.
#[test]
fn tally_v1_stages_match_the_reference_digests() {
    let file: Value =
        serde_json::from_str(include_str!("../../test-vectors/tally-v1.json")).expect("valid JSON");
    assert_eq!(file["computation"], "tally/v1");
    assert_eq!(file["tfhe_params"], PARAMS.id());
    let cases = file["cases"].as_array().expect("cases");
    assert!(
        cases.iter().any(|c| c["tally_width"] == 8) && cases.iter().any(|c| c["tally_width"] == 32)
    );

    let mut computed = Vec::new();
    for case in cases {
        let name = case["name"].as_str().expect("name");
        assert_eq!(case["ballot_type"], ID, "{name}");
        let p: SingleChoice = serde_json::from_value(case["params"].clone()).expect(name);
        let params = Params::SingleChoice(p.clone());
        let seed = case["seed"].as_u64().expect("seed");
        let width = u8::try_from(case["tally_width"].as_u64().expect("width")).expect("u8");
        let mut ctx = context(&params, width);
        ctx.chain_id = U256::from(case["chain_id"].as_u64().expect("chain_id"));
        ctx.bbsc_address = Address::from_str(case["bbsc"].as_str().expect("bbsc")).expect("bbsc");

        let shape = p.shape();
        let k =
            test_keys::TestKeys::seeded(PARAMS, crs_max_bits(PARAMS, &shape).expect("shape"), seed);
        let mut cts = Vec::new();
        let mut leaves_weights = Vec::new();
        for (i, b) in case["ballots"]
            .as_array()
            .expect("ballots")
            .iter()
            .enumerate()
        {
            let leaf = B256::from_str(b["leaf"].as_str().expect("leaf")).expect("leaf");
            let values: Vec<u64> = (b["entries"].as_array().expect("entries").iter())
                .map(|v| v.as_u64().expect("entry"))
                .collect();
            let metadata = ballot_metadata(ctx.chain_id, ctx.bbsc_address, leaf);
            let list =
                test_keys::seeded_ballot(&k.ek, &k.crs, &shape, &values, &metadata, seed, i as u64);
            cts.push(safe_serialize(&list).expect("serialize"));
            leaves_weights.push((leaf, b["weight"].as_u64().expect("weight")));
        }
        let counted: Vec<CountedBallot<'_>> = (leaves_weights.iter().zip(&cts))
            .map(|(&(leaf, weight), ct)| CountedBallot { leaf, weight, ct })
            .collect();

        let (mut digests, decrypted) = match width {
            8 => stage_digests::<FheUint8Id>(&ctx, &params, &counted, &k),
            32 => stage_digests::<FheUint32Id>(&ctx, &params, &counted, &k),
            w => panic!("{name}: no test for W = {w}"),
        };
        let expected: Vec<u64> = (case["expected"].as_array().expect("expected").iter())
            .map(|v| v.as_u64().expect("count"))
            .collect();
        assert_eq!(decrypted, expected, "{name}");
        digests["inputs"] = json!({
            "ek": digest(&k.ek),
            "crs": digest(&k.crs),
            "ballots": cts.iter().map(|ct| hex::encode(Sha256::digest(ct))).collect::<Vec<_>>(),
        });
        computed.push(json!({"name": name, "digests": digests}));
    }
    let matches = cases
        .iter()
        .zip(&computed)
        .all(|(case, c)| case["digests"] == c["digests"]);
    assert!(
        matches,
        "tally/v1 digests differ from test-vectors/tally-v1.json; computed here:\n{}",
        serde_json::to_string_pretty(&computed).expect("JSON")
    );
}
