//! Local keys, CRS and ballots for tests (feature `test-keys`).
//!
//! **Never in release builds:** these keys come from one local `ClientKey`, which can decrypt
//! every ballot; real keys come only from the DKG (key generation §2, P3).

use tfhe::zk::{CompactPkeCrs, ZkComputeLoad};
use tfhe::{ClientKey, CompactPublicKey, ProvenCompactCiphertextList, ServerKey};

use super::{BallotShape, EntryKind, TfheParams};

// Core's optimized integration suite also includes this module directly.
#[path = "fixtures.rs"]
pub(super) mod fixtures;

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
        let (client, ek, evk, crs) = fixtures::seeded_keys(params, crs_max_bits, seed);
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
    fixtures::seeded_ballot(ek, crs, shape, values, metadata, seed, index)
}

/// A fresh CRS for `params` of `crs_max_bits` bits.
pub fn crs(params: TfheParams, crs_max_bits: usize) -> CompactPkeCrs {
    fixtures::crs(params, crs_max_bits)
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
    fixtures::builder(ek, shape, values)
        .build_with_proof_packed(crs, metadata, ZkComputeLoad::Verify)
        .expect("ballot")
}
