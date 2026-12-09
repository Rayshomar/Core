//! Core DKG coordinator and custody interfaces for pending #40 conformance.

use std::{fmt, sync::Arc};

use alloy_primitives::{B256, Bytes};
use futures_util::stream::BoxStream;
use protocol::encoding::BlobRef;
use protocol::ids::AttemptId;
use sqlx::PgPool;
use zeroize::Zeroizing;

use crate::clock::Clock;
use crate::elections::transitions::DkgHook;
use crate::error::ApiError;
use crate::secrets::{BoxFuture, Kek, OperatorSigner};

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

/// Frozen context that identifies Core's local state and share ([SM-02], [SM-06]).
#[derive(Clone)]
pub struct Binding {
    /// Attempt that owns the secret.
    pub attempt: AttemptId,
    /// Canonical board session ID.
    pub session: B256,
    /// Core's one-based party index.
    pub party: u16,
    /// Backend recorded by the board.
    pub backend: String,
}

/// Backup-excluded, KEK-wrapped custody boundary ([SM-02], [SM-06], [SM-07], [SM-08]).
#[derive(Clone)]
pub struct Custody;

impl Custody {
    /// Uses an external KEK for this database.
    pub fn new(_db: PgPool, _kek: Arc<dyn Kek>) -> Self {
        unimplemented!("pending #40")
    }

    /// Persists an opaque local share in its authenticated context.
    pub async fn save_share(&self, _binding: &Binding, _share: &[u8]) -> Result<(), ApiError> {
        unimplemented!("pending #40")
    }

    /// Reopens the local share in its authenticated context.
    pub async fn load_share(
        &self,
        _binding: &Binding,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ApiError> {
        unimplemented!("pending #40")
    }

    /// Persists the local DKG restart state.
    pub async fn save_snapshot(
        &self,
        _binding: &Binding,
        _snapshot: &[u8],
    ) -> Result<(), ApiError> {
        unimplemented!("pending #40")
    }

    /// Reopens the local DKG restart state.
    pub async fn load_snapshot(
        &self,
        _binding: &Binding,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ApiError> {
        unimplemented!("pending #40")
    }
}
