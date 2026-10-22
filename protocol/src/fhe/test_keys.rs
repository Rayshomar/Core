//! Local keys, CRS and ballots for tests (feature `test-keys`).
//!
//! **Never in release builds:** these keys come from one local `ClientKey`, which can decrypt
//! every ballot; real keys come only from the DKG (key generation §2, P3).

use tfhe::zk::CompactPkeCrs;
use tfhe::{ClientKey, CompactPublicKey, ProvenCompactCiphertextList, ServerKey};

use super::{BallotShape, TfheParams};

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
        let _ = (params, crs_max_bits);
        todo!("#23")
    }
}

/// A fresh CRS for `params` of `crs_max_bits` bits.
pub fn crs(params: TfheParams, crs_max_bits: usize) -> CompactPkeCrs {
    let _ = (params, crs_max_bits);
    todo!("#23")
}

/// A ballot as the encryption module builds it: the entries of `shape` with `values` (0 or 1
/// for [`EntryKind::Bool`](super::EntryKind::Bool)), encrypted under `ek`, packed and proven
/// with `crs`, `ZkComputeLoad::Verify` and `metadata` (ballot submission §1, BA-09). A ballot
/// larger than the CRS allows is still built, as several proven lists.
pub fn ballot(
    ek: &CompactPublicKey,
    crs: &CompactPkeCrs,
    shape: &BallotShape,
    values: &[u64],
    metadata: &[u8],
) -> ProvenCompactCiphertextList {
    let _ = (ek, crs, shape, values, metadata);
    todo!("#23")
}
