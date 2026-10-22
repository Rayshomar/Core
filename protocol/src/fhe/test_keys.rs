//! Local keys, CRS and ballots for tests (feature `test-keys`).
//!
//! **Never in release builds:** these keys come from one local `ClientKey`, which can decrypt
//! every ballot; real keys come only from the DKG (key generation §2, P3).

use tfhe::zk::{CompactPkeCrs, ZkComputeLoad};
use tfhe::{ClientKey, CompactPublicKey, ProvenCompactCiphertextList, ServerKey};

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
    pub fn seeded(params: TfheParams, crs_max_bits: usize, seed: u64) -> Self {
        let _ = (params, crs_max_bits, seed);
        todo!("#117")
    }
}

/// A ballot as [`ballot`] builds it, with its encryption and proof randomness derived from `seed`
/// and the ballot's `index`, so its bytes are reproducible.
pub fn seeded_ballot(
    ek: &CompactPublicKey,
    crs: &CompactPkeCrs,
    shape: &BallotShape,
    values: &[u64],
    metadata: &[u8],
    seed: u64,
    index: u64,
) -> ProvenCompactCiphertextList {
    let _ = (ek, crs, shape, values, metadata, seed, index);
    todo!("#117")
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
        .build_with_proof_packed(crs, metadata, ZkComputeLoad::Verify)
        .expect("ballot")
}
