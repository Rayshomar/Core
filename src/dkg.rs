//! Core's DKG coordinator interface and local share custody.

use std::{fmt, sync::Arc};

use alloy_primitives::Bytes;
use futures_util::stream::BoxStream;
use protocol::encoding::BlobRef;
use protocol::ids::AttemptId;
use sqlx::PgPool;

use crate::clock::Clock;
use crate::error::ApiError;
use crate::secrets::{BoxFuture, OperatorSigner};

mod custody;
mod rounds;
pub use custody::{Binding, Custody};

/// TFHE-rs version pinned in Cargo.toml and in new signed DKG configurations.
pub(crate) const TFHE_VERSION: &str = "1.8.1";

/// Public DKG artifact transport ([DF-05], [DF-06]).
pub trait Artifacts: Send + Sync + fmt::Debug {
    /// Opens the byte stream at the reference's URI.
    fn fetch(&self, reference: &BlobRef) -> BoxStream<'_, Result<Bytes, ApiError>>;

    /// Uploads bytes and returns their IPFS URI.
    fn upload(&self, bytes: Arc<[u8]>) -> BoxFuture<'_, Result<String, ApiError>>;
}

/// Core's Starting hook and worker key accessor ([KG-10], [KG-12], [KG-13], [DF-23]).
pub struct Coordinator {
    db: PgPool,
    signer: Arc<dyn OperatorSigner>,
    clock: Clock,
    secrets: Custody,
    backend: Arc<dyn ::dkg::Backend + Send + Sync>,
    artifacts: Arc<dyn Artifacts>,
}

impl fmt::Debug for Coordinator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Coordinator")
            .field("backend", &self.backend.backend_id())
            .finish_non_exhaustive()
    }
}

impl Coordinator {
    /// Constructs the coordinator for signed no-chain boards.
    pub fn new(
        db: PgPool,
        signer: Arc<dyn OperatorSigner>,
        clock: Clock,
        secrets: Custody,
        backend: Arc<dyn ::dkg::Backend + Send + Sync>,
        artifacts: Arc<dyn Artifacts>,
    ) -> Self {
        Self {
            db,
            signer,
            clock,
            secrets,
            backend,
            artifacts,
        }
    }

    /// Loads the checked public evaluation key for a worker.
    pub async fn evaluation_key(
        &self,
        _attempt: AttemptId,
    ) -> Result<Arc<tfhe::ServerKey>, ApiError> {
        unimplemented!("pending #40")
    }
}
