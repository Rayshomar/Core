//! Eligibility leaves and the sorted-pair Merkle tree (`docs/protocols/eligibility.md` §3).
//!
//! The leaf is `keccak256(keccak256(abi.encode(uint8 role, uint8 kind, bytes credential,
//! uint64 weight)))` ([DF-17]); the tree is OpenZeppelin's `StandardMerkleTree`, whose roots and
//! proofs `MerkleProof.verify` accepts ([EL-10]). The conformance tests in
//! `protocol/tests/merkle_vectors.rs` pin both to the OpenZeppelin vectors in
//! `test-vectors/merkle.json`.
//!
//! Stubs until #22 implements them.

use alloy_primitives::B256;

use crate::Error;
use crate::encoding::CredentialKind;

/// Role of a leaf (eligibility §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Role {
    /// A voter.
    Voter = 1,
    /// An authority.
    Authority = 2,
}

impl TryFrom<u8> for Role {
    type Error = Error;

    fn try_from(code: u8) -> Result<Self, Error> {
        match code {
            1 => Ok(Self::Voter),
            2 => Ok(Self::Authority),
            _ => Err(Error::UnknownCode(code)),
        }
    }
}

impl From<Role> for u8 {
    fn from(role: Role) -> u8 {
        role as u8
    }
}

/// `keccak256(keccak256(abi.encode(uint8 role, uint8 kind, bytes credential, uint64 weight)))`
/// ([DF-17], eligibility §3).
pub fn leaf(role: Role, kind: CredentialKind, credential: &[u8], weight: u64) -> B256 {
    let _ = (role, kind, credential, weight);
    todo!("#22")
}

/// An eligibility tree in OpenZeppelin's `StandardMerkleTree` layout ([EL-10]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleTree {
    nodes: Vec<B256>,
}

impl MerkleTree {
    /// Builds the tree over `leaves`, given in any order; [`Error::EmptyTree`] without leaves.
    pub fn new(leaves: &[B256]) -> Result<Self, Error> {
        let _ = leaves;
        todo!("#22")
    }

    /// The root.
    pub fn root(&self) -> B256 {
        todo!("#22")
    }

    /// The proof of `leaves[index]`, `index` in the order given to [`MerkleTree::new`].
    pub fn proof(&self, index: usize) -> Vec<B256> {
        let _ = index;
        todo!("#22")
    }
}

/// Whether `proof` leads from `leaf` to `root`, hashing pairs in sorted order
/// (`MerkleProof.verify`, [EL-10]).
pub fn verify_proof(root: B256, leaf: B256, proof: &[B256]) -> bool {
    let _ = (root, leaf, proof);
    todo!("#22")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Role codes 1 and 2 round-trip; other codes are rejected (eligibility §3).
    #[test]
    fn role_codes_round_trip() {
        for code in 0..=u8::MAX {
            match Role::try_from(code) {
                Ok(r) => assert_eq!(u8::from(r), code),
                Err(e) => assert!(!(1..=2).contains(&code), "{e}"),
            }
        }
    }
}
