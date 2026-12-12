//! The `decryption` WASM module (client-side crypto). Design: `wasm/Design.md`.

use dkg::PublicOutputs;
use protocol::encoding::B256;
use protocol::fhe::{BallotShape, ElectionContext};
use protocol::sealed_secret::SealedSecret;

/// A tally bound to the approved election and ballot shape ([TD-01], [TD-10]).
#[derive(Clone, Copy)]
pub struct Tally<'a> {
    /// Attempt-specific DKG session.
    pub session: B256,
    /// Approved election context.
    pub context: &'a ElectionContext,
    /// Ordered serialized TFHE entries.
    pub entries: &'a [Vec<u8>],
    /// Approved ballot shape.
    pub shape: &'a BallotShape,
    /// Whether the approved election adds an invalid-count entry.
    pub report_invalid: bool,
}

/// A backend-neutral signed partial decryption ([TD-01]).
#[derive(Clone)]
pub struct Partial {
    /// One-based party index.
    pub party: u16,
    /// Backend-owned partial bytes.
    pub payload: Vec<u8>,
    /// Public proof or authenticated signature.
    pub proof: Vec<u8>,
}

/// A key backend that can create, verify and combine tally partials ([TD-01]).
pub trait Backend {
    /// Identifier pinned in the election configuration.
    fn backend_id(&self) -> &str;
    /// Produces a partial only after the host verifies the attestation gate.
    fn partial_decrypt(
        &self,
        sealed_dsk: &SealedSecret,
        passphrase: &[u8],
        tally: Tally<'_>,
        sign: &dyn Fn(B256) -> Vec<u8>,
    ) -> Result<Partial, Box<dyn std::error::Error>>;
    /// Publicly verifies one party's partial.
    fn verify_partial(
        &self,
        verification_key: &[u8],
        party: u16,
        tally: Tally<'_>,
        partial: &Partial,
    ) -> bool;
    /// Combines at least the approved threshold of valid partials.
    fn combine(
        &self,
        public: &PublicOutputs,
        threshold: u8,
        tally: Tally<'_>,
        partials: &[Partial],
    ) -> Result<Vec<u64>, Box<dyn std::error::Error>>;
}

#[cfg(all(feature = "insecure-dev", not(target_arch = "wasm32")))]
pub mod insecure_dev;
