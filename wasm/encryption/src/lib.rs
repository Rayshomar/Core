//! Client-side ballot encryption and proof generation for native Rust and wasm32.
//! The host fetches the election context and keys and submits the resulting ballot.

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod browser;

use alloy_primitives::{B256, Bytes, U256, keccak256};
use protocol::ballot::{Error, Params};
use protocol::board::{Ballot, BallotSubmission};
use protocol::encoding::{ballot_metadata, no_chain_ballot_signature_hash};
use protocol::fhe::{self, ElectionContext};
use protocol::ids::AttemptId;
use protocol::merkle;
use tfhe::zk::{CompactPkeCrs, ZkComputeLoad};
use tfhe::{CompactPublicKey, ProvenCompactCiphertextList};

/// A safe-serialized client ballot and its commitment.
pub struct EncryptedBallot {
    /// Proven compact ciphertext list.
    pub ct: Bytes,
    /// Keccak-256 of the ciphertext bytes.
    pub payload_hash: B256,
}

/// Checks the frozen ballot type and canonical parameter hash [BS-01] [BT-02],
/// and checks the EK and CRS hashes and conformance for the declared shape [DF-23].
pub fn check_context(
    context: &ElectionContext,
    params: &Params,
    ek: &[u8],
    crs: &[u8],
) -> Result<(), Error> {
    read_encryption_inputs(context, params, ek, crs).map(|_| ())
}

fn read_encryption_inputs(
    context: &ElectionContext,
    params: &Params,
    ek: &[u8],
    crs: &[u8],
) -> Result<(CompactPublicKey, CompactPkeCrs), Error> {
    if context.ballot_type != params.id() {
        return Err(Error::UnknownType);
    }
    if context.params_hash != params.params_hash() {
        return Err(Error::InvalidParams);
    }
    let shape = match params {
        Params::SingleChoice(ballot) => ballot.shape(),
    };
    let ek = fhe::read_ek(context, ek).map_err(Error::Fhe)?;
    let crs = fhe::read_crs(context, &shape, crs).map_err(Error::Fhe)?;
    Ok((ek, crs))
}

/// Validates the client's plaintext choices [BT-04]. The staged `single_choice/v1`
/// type is unweighted, so it validates the candidate indices independently of the leaf's weight.
pub fn validate_choices(params: &Params, _weight: u64, choices: &[u16]) -> Result<(), Error> {
    match params {
        Params::SingleChoice(ballot) => ballot.validate(choices),
    }
}

/// Checks the frozen inputs [BS-01] [BT-02] [DF-23] and uses the registry's validating
/// encoder [BT-03] [BT-04]. Encrypts with a `Verify` proof bound to the chain, board and leaf
/// [BS-25] [SM-03], and returns the canonical safe-serialized list and its hash [DF-01] [DF-24].
pub fn encrypt_ballot(
    context: &ElectionContext,
    params: &Params,
    ek: &[u8],
    crs: &[u8],
    leaf: B256,
    _weight: u64,
    choices: &[u16],
) -> Result<EncryptedBallot, Error> {
    // Reject invalid choices before paying for CRS conformance checks [BT-04].
    let encoded = match params {
        Params::SingleChoice(ballot) => ballot.encode(choices)?,
    };
    let (ek, crs) = read_encryption_inputs(context, params, ek, crs)?;
    let mut builder = ProvenCompactCiphertextList::builder(&ek);
    builder.extend(encoded.into_iter().map(|value| value != 0));
    let metadata = ballot_metadata(context.chain_id, context.bbsc_address, leaf);
    // TFHE's default seeder has no browser backend without its JS API. Use the host's
    // Web Crypto CSPRNG and keep the seed local to each ballot.
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    let list = {
        let mut seed = zeroize::Zeroizing::new([0u8; 16]);
        getrandom::fill(seed.as_mut()).map_err(|_| Error::Fhe(fhe::Error::ProofGeneration))?;
        builder.build_with_proof_packed_seeded(
            &crs,
            &metadata,
            ZkComputeLoad::Verify,
            seed.as_ref(),
        )
    };
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    let list = builder.build_with_proof_packed(&crs, &metadata, ZkComputeLoad::Verify);
    let list = list.map_err(|_| Error::Fhe(fhe::Error::ProofGeneration))?;
    let ct = fhe::safe_serialize(&list).map_err(Error::Fhe)?;
    Ok(EncryptedBallot {
        payload_hash: payload_hash(&ct),
        ct: ct.into(),
    })
}

/// The Keccak-256 commitment over the exact serialized ciphertext bytes (ballot submission §1).
pub fn payload_hash(ct: &[u8]) -> B256 {
    keccak256(ct)
}

/// Signs a JSON-serializable no-chain ballot request [DF-19] [DF-20]. Derives the leaf from the
/// request's credential fields and binds the signature to chain zero, the board ID and the ciphertext.
/// The caller supplies the signing operation on the voter's device and retains their SSK.
pub fn no_chain_submission(
    attempt: AttemptId,
    mut unsigned: BallotSubmission,
    sign: impl FnOnce(B256) -> Bytes,
) -> BallotSubmission {
    let leaf = merkle::leaf(
        unsigned.role,
        unsigned.kind,
        &unsigned.credential,
        unsigned.weight,
    );
    let metadata = ballot_metadata(U256::ZERO, attempt.board_id(), leaf);
    let digest = no_chain_ballot_signature_hash(&metadata, payload_hash(&unsigned.bytes));
    unsigned.signature = sign(digest);
    unsigned
}

/// Result of checking the saved commitment for the requested leaf.
#[derive(Debug, PartialEq, Eq)]
pub enum Inclusion {
    /// A record for the leaf has the saved hash.
    Included,
    /// The leaf has records with different hashes.
    Mismatch,
    /// There is no record for the leaf.
    Missing,
}

/// Checks the attempt's board records for the client's saved hash [BS-02].
/// A matching record for the requested leaf is sufficient regardless of its verification status.
pub fn check_inclusion(leaf: B256, payload_hash: B256, records: &[Ballot]) -> Inclusion {
    let mut inclusion = Inclusion::Missing;
    for record in records.iter().filter(|record| record.leaf == leaf) {
        if record.payloadHash == payload_hash {
            return Inclusion::Included;
        }
        inclusion = Inclusion::Mismatch;
    }
    inclusion
}
