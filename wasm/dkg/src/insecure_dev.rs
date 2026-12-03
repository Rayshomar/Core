//! Pending development backend interface ([KG-14]).

use std::sync::Arc;

use protocol::encoding::B256;
use protocol::sealed_secret::SealedSecret;

use crate::{Backend, Error, State};

/// Development-only dealer backend.
pub struct InsecureDev;

impl Backend for InsecureDev {
    fn backend_id(&self) -> &str {
        todo!("pending #39")
    }

    fn rounds(&self) -> u16 {
        todo!("pending #39")
    }

    fn messages_per_party(&self, _round: u16, _party: u16) -> usize {
        todo!("pending #39")
    }
}

/// Byte encodings of the public DKG outputs.
pub struct PublicOutputs {
    /// Encryption key.
    pub ek: Arc<[u8]>,
    /// Evaluation key, including casting.
    pub evk: Arc<[u8]>,
    /// Public proof parameters.
    pub crs: Arc<[u8]>,
    /// A verification key for each party in party-list order.
    pub verification_keys: Vec<Vec<u8>>,
    /// Backend-specific data needed by the public combiner.
    pub backend_data: Vec<u8>,
}

/// Output of finalizing one local DKG state.
pub struct Output {
    /// This party's sealed storage share.
    pub sealed_dsk: SealedSecret,
    /// Artifacts all parties agree on.
    pub public: PublicOutputs,
    /// Hash of the completed transcript.
    pub transcript_hash: B256,
}

/// Finalizes one party's state to its sealed share and the public artifacts.
pub fn dkg_finalize(_state: State, _passphrase: &[u8]) -> Result<Output, Error> {
    todo!("pending #39")
}

/// Checks published hashes of EK, EvK and CRS, in that order ([KG-13]).
pub fn check_public_outputs(_outputs: &PublicOutputs, _hashes: [B256; 3]) -> Result<(), Error> {
    todo!("pending #39")
}
