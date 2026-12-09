//! Core's DKG coordinator interface and local share custody.

use std::{fmt, sync::Arc};

use alloy_primitives::Bytes;
use futures_util::stream::BoxStream;
use protocol::encoding::BlobRef;
use protocol::ids::AttemptId;
use sqlx::PgPool;

use crate::clock::Clock;
use crate::elections::transitions::DkgHook;
use crate::error::ApiError;
use crate::secrets::{BoxFuture, OperatorSigner};

mod custody;
pub use custody::{Binding, Custody};

/// Public DKG artifact transport ([DF-05], [DF-06]).
pub trait Artifacts: Send + Sync + fmt::Debug {
    /// Opens the byte stream at the reference's URI.
    fn fetch(&self, reference: &BlobRef) -> BoxStream<'_, Result<Bytes, ApiError>>;

    /// Uploads bytes and returns their IPFS URI.
    fn upload(&self, bytes: Arc<[u8]>) -> BoxFuture<'_, Result<String, ApiError>>;
}

/// Core's Starting hook and worker key accessor ([KG-10], [KG-12], [KG-13], [DF-23]).
#[derive(Debug)]
pub struct Coordinator;

impl Coordinator {
    /// Constructs the coordinator for signed no-chain boards.
    pub fn new(
        _db: PgPool,
        _signer: Arc<dyn OperatorSigner>,
        _clock: Clock,
        _secrets: Custody,
        _backend: Arc<dyn ::dkg::Backend + Send + Sync>,
        _artifacts: Arc<dyn Artifacts>,
    ) -> Self {
        unimplemented!("pending #40")
    }

    /// Loads the checked public evaluation key for a worker.
    pub async fn evaluation_key(
        &self,
        _attempt: AttemptId,
    ) -> Result<Arc<tfhe::ServerKey>, ApiError> {
        unimplemented!("pending #40")
    }
}

impl DkgHook for Coordinator {
    fn started(&self, _attempt: AttemptId) -> BoxFuture<'_, ()> {
        unimplemented!("pending #40")
    }
}
