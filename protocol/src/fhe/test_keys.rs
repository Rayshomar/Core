//! Local keys, CRS and ballots for tests (feature `test-keys`).
//!
//! **Never in release builds:** these keys come from one local `ClientKey`, which can decrypt
//! every ballot; real keys come only from the DKG (key generation §2, P3).

use sha2::{Digest, Sha256};
use tfhe::core_crypto::commons::generators::DeterministicSeeder;
use tfhe::core_crypto::commons::math::random::DefaultRandomGenerator;
use tfhe::core_crypto::prelude::NormalizedHammingWeightBound;
use tfhe::shortint::engine::ShortintEngine;
use tfhe::xof_key_set::CompressedXofKeySet;
use tfhe::zk::{CompactPkeCrs, ZkComputeLoad};
use tfhe::{
    ClientKey, CompactCiphertextListBuilder, CompactPublicKey, ProvenCompactCiphertextList, Seed,
    ServerKey, Tag,
};

use super::{BallotShape, EntryKind, TfheParams};

/// Keys and CRS of one local test election.
pub struct TestKeys {
    /// The full secret key, which only tests hold.
    pub client: ClientKey,
    /// EK.
    pub ek: CompactPublicKey,
    /// EvK with its casting key.
    pub evk: ServerKey,
    /// CRS for proven lists of up to `crs_max_bits` bits.
    pub crs: CompactPkeCrs,
}

impl TestKeys {
    /// Fresh keys for `params` and a CRS of `crs_max_bits` bits.
    pub fn generate(params: TfheParams, crs_max_bits: usize) -> Self {
        let client = ClientKey::generate(params.config());
        Self {
            ek: CompactPublicKey::new(&client),
            evk: ServerKey::new(&client),
            crs: crs(params, crs_max_bits),
            client,
        }
    }
}

impl TestKeys {
    /// Keys and CRS derived from `seed` alone, so their bytes, and those of every ballot built with
    /// [`seeded_ballot`], are the same on every run and machine (ADR-0071 point 9), as in
    /// `research/tally-determinism`. The EvK has its casting key.
    ///
    /// The keys come from a `CompressedXofKeySet` seeded with `derive(seed, "keys", 0)`, the CRS
    /// from the thread's shortint engine seeded with `derive(seed, "crs", 0)`.
    pub fn seeded(params: TfheParams, crs_max_bits: usize, seed: u64) -> Self {
        let (client, key_set) = CompressedXofKeySet::generate(
            params.config(),
            derive(seed, "keys", 0).to_vec(),
            128,
            NormalizedHammingWeightBound::new(0.8).expect("bound"),
            Tag::default(),
        )
        .expect("key set");
        let (ek, evk) = key_set.decompress().into_raw_parts();
        let crs = with_seeded_engine(derive(seed, "crs", 0), || crs(params, crs_max_bits));
        Self {
            client,
            ek,
            evk,
            crs,
        }
    }
}

/// A ballot as [`ballot`] builds it, with its encryption and proof randomness derived from `seed`
/// and the ballot's `index`: the encryption from `derive(seed, "ballot", index)`, the proof from
/// the thread's shortint engine seeded with `derive(seed, "proof", index)`. Its bytes are
/// reproducible.
pub fn seeded_ballot(
    ek: &CompactPublicKey,
    crs: &CompactPkeCrs,
    shape: &BallotShape,
    values: &[u64],
    metadata: &[u8],
    seed: u64,
    index: u64,
) -> ProvenCompactCiphertextList {
    let builder = builder(ek, shape, values);
    with_seeded_engine(derive(seed, "proof", index), || {
        builder.build_with_proof_packed_seeded(
            crs,
            metadata,
            ZkComputeLoad::Verify,
            &derive(seed, "ballot", index),
        )
    })
    .expect("ballot")
}

/// Domain-separated 32 bytes from a test seed.
fn derive(seed: u64, label: &str, index: u64) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"rayshomar/test-keys/v1/")
        .chain_update(label)
        .chain_update([0])
        .chain_update(seed.to_le_bytes())
        .chain_update(index.to_le_bytes())
        .finalize()
        .into()
}

/// Runs `f` with this thread's shortint engine (the randomness of CRS generation and proofs)
/// seeded from `bytes`, then gives the thread a freshly seeded engine again.
fn with_seeded_engine<R>(bytes: [u8; 32], f: impl FnOnce() -> R) -> R {
    let seed = Seed(u128::from_le_bytes(
        bytes[..16].try_into().expect("16 bytes"),
    ));
    let mut seeder = DeterministicSeeder::<DefaultRandomGenerator>::new(seed);
    ShortintEngine::with_thread_local_mut(|e| *e = ShortintEngine::new_from_seeder(&mut seeder));
    let r = f();
    ShortintEngine::with_thread_local_mut(|e| *e = ShortintEngine::new());
    r
}

/// A fresh CRS for `params` of `crs_max_bits` bits.
pub fn crs(params: TfheParams, crs_max_bits: usize) -> CompactPkeCrs {
    CompactPkeCrs::from_config(params.config(), crs_max_bits).expect("CRS")
}

/// A ballot as the encryption module builds it: the entries of `shape` with `values` (0 or 1
/// for [`EntryKind::Bool`]), encrypted under `ek`, packed and proven
/// with `crs`, `ZkComputeLoad::Verify` and `metadata` (ballot submission §1, BA-09). A ballot
/// larger than the CRS allows is still built, as several proven lists.
pub fn ballot(
    ek: &CompactPublicKey,
    crs: &CompactPkeCrs,
    shape: &BallotShape,
    values: &[u64],
    metadata: &[u8],
) -> ProvenCompactCiphertextList {
    builder(ek, shape, values)
        .build_with_proof_packed(crs, metadata, ZkComputeLoad::Verify)
        .expect("ballot")
}

/// A list builder holding the entries of `shape` with `values`.
fn builder(
    ek: &CompactPublicKey,
    shape: &BallotShape,
    values: &[u64],
) -> CompactCiphertextListBuilder {
    assert_eq!(shape.0.len(), values.len(), "one value per entry");
    let mut builder = ProvenCompactCiphertextList::builder(ek);
    for (kind, &value) in shape.0.iter().zip(values) {
        match *kind {
            EntryKind::Bool => {
                builder.push(value != 0);
            }
            EntryKind::Uint(bits) => {
                builder
                    .push_with_num_bits(value, usize::from(bits))
                    .expect("block-aligned width");
            }
        }
    }
    builder
}
