//! Eligibility leaves and the sorted-pair Merkle tree (`docs/protocols/eligibility.md` §3).
//!
//! The leaf is `keccak256(keccak256(abi.encode(uint8 role, uint8 kind, bytes credential,
//! uint64 weight)))` ([DF-17]); the tree is OpenZeppelin's `StandardMerkleTree`, whose roots and
//! proofs `MerkleProof.verify` accepts ([EL-10]). The conformance tests in
//! `protocol/tests/merkle_vectors.rs` pin both to the OpenZeppelin vectors in
//! `test-vectors/merkle.json`.

use alloy_primitives::{B256, keccak256};
use alloy_sol_types::{SolType, sol_data};

use crate::Error;
use crate::credential::Credential;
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
    keccak256(keccak256(<(
        sol_data::Uint<8>,
        sol_data::Uint<8>,
        sol_data::Bytes,
        sol_data::Uint<64>,
    )>::abi_encode_params(&(
        u8::from(role),
        u8::from(kind),
        credential,
        weight,
    ))))
}

/// keccak256 of the two nodes in ascending order (`Hashes.commutativeKeccak256`).
fn hash_pair(a: B256, b: B256) -> B256 {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    keccak256([lo.as_slice(), hi.as_slice()].concat())
}

/// An eligibility tree in OpenZeppelin's `StandardMerkleTree` layout ([EL-10]): the leaves sorted
/// ascending, stored in reverse at the end of a complete binary tree of `2n − 1` nodes, each inner
/// node the keccak256 of its two children in ascending order, the root at index 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleTree {
    nodes: Vec<B256>,
    /// Node index of each leaf, in the order given to [`MerkleTree::new`].
    positions: Vec<usize>,
}

impl MerkleTree {
    /// Builds the tree over `leaves`, given in any order; [`Error::EmptyTree`] without leaves.
    pub fn new(leaves: &[B256]) -> Result<Self, Error> {
        if leaves.is_empty() {
            return Err(Error::EmptyTree);
        }
        // Stable, as OpenZeppelin's sort, so equal leaves keep their input order.
        let mut order: Vec<usize> = (0..leaves.len()).collect();
        order.sort_by_key(|&i| leaves[i]);
        let len = 2 * leaves.len() - 1;
        let mut nodes = vec![B256::ZERO; len];
        let mut positions = vec![0; leaves.len()];
        for (rank, &i) in order.iter().enumerate() {
            positions[i] = len - 1 - rank;
            nodes[len - 1 - rank] = leaves[i];
        }
        for i in (0..len - leaves.len()).rev() {
            nodes[i] = hash_pair(nodes[2 * i + 1], nodes[2 * i + 2]);
        }
        Ok(Self { nodes, positions })
    }

    /// The root.
    pub fn root(&self) -> B256 {
        self.nodes[0]
    }

    /// The proof of `leaves[index]`, `index` in the order given to [`MerkleTree::new`]: the
    /// siblings from the leaf up to the root. Panics if `index` is out of range.
    pub fn proof(&self, index: usize) -> Vec<B256> {
        let mut i = self.positions[index];
        let mut proof = Vec::new();
        while i > 0 {
            proof.push(self.nodes[if i % 2 == 1 { i + 1 } else { i - 1 }]);
            i = (i - 1) / 2;
        }
        proof
    }
}

/// Whether `proof` leads from `leaf` to `root`, hashing pairs in sorted order
/// (`MerkleProof.verify`, [EL-10]).
pub fn verify_proof(root: B256, leaf: B256, proof: &[B256]) -> bool {
    proof
        .iter()
        .fold(leaf, |node, &sibling| hash_pair(node, sibling))
        == root
}

#[allow(missing_docs)] // the documentation is the struct's and the field comments
mod sol_types {
    alloy_sol_types::sol! {
        /// One entry of the published leaf list (eligibility §3): the fields of a [`leaf`].
        ///
        /// **Proposed** (#37, the owner confirms in the issue MR): the leaf list is
        /// `abi.encode(LeafEntry[])` in `leaf_index` order, that is sorted by [`leaf`] ascending;
        /// its BlobRef has the election's storage strategy, `hash` the keccak256 of the bytes,
        /// their `size` and an empty `uri`.
        #[derive(Debug, Default, PartialEq, Eq, Hash)]
        struct LeafEntry {
            /// A [`Role`] code.
            uint8 role;
            /// A credential kind code (eligibility §1).
            uint8 kind;
            /// The stored credential value.
            bytes credential;
            /// Voter weight; 0 for authorities.
            uint64 weight;
        }
    }
}
pub use sol_types::LeafEntry;

/// The leaf-list bytes `abi.encode(LeafEntry[])` of `entries`, given in `leaf_index` order
/// (**Proposed**, [`LeafEntry`]).
pub fn encode_leaf_list(entries: &[LeafEntry]) -> Vec<u8> {
    <sol_data::Array<LeafEntry>>::abi_encode(entries)
}

/// The [`leaf`] of a leaf-list entry; [`Error::InvalidLeafList`] for an unknown role or kind code.
fn entry_leaf(e: &LeafEntry) -> Result<B256, Error> {
    let role = Role::try_from(e.role).map_err(|_| Error::InvalidLeafList)?;
    let kind = CredentialKind::try_from(e.kind).map_err(|_| Error::InvalidLeafList)?;
    Ok(leaf(role, kind, &e.credential, e.weight))
}

/// Reads leaf-list bytes: exactly the canonical `abi.encode(LeafEntry[])` of entries with known
/// role and kind codes, sorted by leaf ascending ([`Error::InvalidLeafList`] otherwise). The
/// caller checks the bytes against their BlobRef first ([DF-05]).
pub fn decode_leaf_list(bytes: &[u8]) -> Result<Vec<LeafEntry>, Error> {
    let entries =
        <sol_data::Array<LeafEntry>>::abi_decode(bytes).map_err(|_| Error::InvalidLeafList)?;
    // Re-encoding refuses trailing bytes, other offsets and non-canonical words.
    if encode_leaf_list(&entries) != bytes {
        return Err(Error::InvalidLeafList);
    }
    let leaves = entries
        .iter()
        .map(entry_leaf)
        .collect::<Result<Vec<_>, _>>()?;
    if !leaves.windows(2).all(|w| w[0] < w[1]) {
        return Err(Error::InvalidLeafList);
    }
    Ok(entries)
}

/// A participant's proof of eligibility (`wasm/Design.md` §3): their leaf's fields, the leaf and
/// its Merkle proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EligibilityProof {
    /// Role of the leaf.
    pub role: Role,
    /// The registered credential.
    pub credential: Credential,
    /// Voter weight; 0 for authorities.
    pub weight: u64,
    /// [`leaf`] of the fields above.
    pub leaf: B256,
    /// Siblings from the leaf to the root.
    pub merkle_proof: Vec<B256>,
}

impl EligibilityProof {
    /// The proof of `leaves[index]` of `tree`, for the participant with these fields; `None` if
    /// their leaf is not the tree's leaf at `index` (a leaf list and tree that do not match).
    pub fn new(
        role: Role,
        credential: Credential,
        weight: u64,
        tree: &MerkleTree,
        index: usize,
    ) -> Option<Self> {
        let leaf = leaf(role, credential.kind(), credential.value(), weight);
        let position = *tree.positions.get(index)?;
        (tree.nodes[position] == leaf).then(|| Self {
            role,
            credential,
            weight,
            leaf,
            merkle_proof: tree.proof(index),
        })
    }

    /// Whether the leaf is that of the fields and the proof leads from it to `root` ([DF-17],
    /// [EL-10]).
    pub fn verify(&self, root: B256) -> bool {
        self.leaf
            == leaf(
                self.role,
                self.credential.kind(),
                self.credential.value(),
                self.weight,
            )
            && verify_proof(root, self.leaf, &self.merkle_proof)
    }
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

    /// [EL-10] An `EligibilityProof` from a tree verifies against its root, and not with another
    /// weight, role or root; a leaf that is not the tree's leaf at that index gives none.
    #[test]
    fn eligibility_proof_verifies_against_the_root() {
        let creds: Vec<Credential> = (1..=3u8)
            .map(|b| Credential::new(CredentialKind::Eoa, &[b; 20]).unwrap())
            .collect();
        let leaves: Vec<B256> = creds
            .iter()
            .map(|c| leaf(Role::Voter, c.kind(), c.value(), 1))
            .collect();
        let tree = MerkleTree::new(&leaves).unwrap();
        for (i, c) in creds.iter().enumerate() {
            let p = EligibilityProof::new(Role::Voter, c.clone(), 1, &tree, i).unwrap();
            assert!(p.verify(tree.root()));
            assert!(!p.verify(leaves[i]));
            assert!(
                !EligibilityProof {
                    weight: 2,
                    ..p.clone()
                }
                .verify(tree.root())
            );
            assert!(
                !EligibilityProof {
                    role: Role::Authority,
                    ..p
                }
                .verify(tree.root())
            );
        }
        assert!(EligibilityProof::new(Role::Voter, creds[0].clone(), 1, &tree, 1).is_none());
        assert!(EligibilityProof::new(Role::Voter, creds[0].clone(), 2, &tree, 0).is_none());
        assert!(EligibilityProof::new(Role::Voter, creds[0].clone(), 1, &tree, 3).is_none());
    }
}
