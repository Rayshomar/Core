//! Core's DKG coordinator interface and local share custody.

use std::{collections::HashMap, fmt, sync::Arc};

use alloy_primitives::Bytes;
use futures_util::stream::BoxStream;
use protocol::encoding::BlobRef;
use protocol::ids::AttemptId;
use sqlx::PgPool;
#[cfg(feature = "insecure-dev")]
use tokio::sync::Notify;
use tokio::sync::{Mutex, OnceCell};

use crate::clock::Clock;
use crate::error::ApiError;
use crate::secrets::{BoxFuture, OperatorSigner};

mod artifacts;
mod custody;
mod outputs;
mod rounds;
#[cfg(feature = "insecure-dev")]
pub(crate) use artifacts::Ipfs;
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

type EvaluationKeySlot = Arc<OnceCell<Arc<tfhe::ServerKey>>>;

/// Core's Starting hook and worker key accessor ([KG-10], [KG-12], [KG-13], [DF-23]).
pub struct Coordinator {
    db: PgPool,
    signer: Arc<dyn OperatorSigner>,
    clock: Clock,
    secrets: Custody,
    backend: Arc<dyn ::dkg::Backend + Send + Sync>,
    artifacts: Arc<dyn Artifacts>,
    round_fetches: Mutex<HashMap<AttemptId, rounds::RoundFetches>>,
    evaluation_keys: Mutex<HashMap<AttemptId, EvaluationKeySlot>>,
    #[cfg(feature = "insecure-dev")]
    custody_read_probe: std::sync::Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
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
            round_fetches: Mutex::default(),
            evaluation_keys: Mutex::default(),
            #[cfg(feature = "insecure-dev")]
            custody_read_probe: std::sync::Mutex::new(None),
        }
    }

    /// Conformance synchronization after a missing-share read and before the snapshot read.
    #[cfg(feature = "insecure-dev")]
    #[doc(hidden)]
    pub fn set_custody_read_probe(&self, entered: Arc<Notify>, release: Arc<Notify>) {
        *self.custody_read_probe.lock().unwrap() = Some((entered, release));
    }

    /// Loads the checked public evaluation key from the signed board ([DF-05], [DF-06],
    /// [DF-23]). Concurrent workers share one successful load per attempt. Errors can be retried.
    pub async fn evaluation_key(
        &self,
        attempt: AttemptId,
    ) -> Result<Arc<tfhe::ServerKey>, ApiError> {
        if self.is_terminal(attempt).await? {
            self.evaluation_keys.lock().await.remove(&attempt);
            return Err(ApiError::Conflict("the attempt is terminal".into()));
        }
        let slot = self
            .evaluation_keys
            .lock()
            .await
            .entry(attempt)
            .or_default()
            .clone();
        let key = slot
            .get_or_try_init(|| self.read_evaluation_key(attempt))
            .await
            .cloned()?;
        if self.is_terminal(attempt).await? {
            self.evaluation_keys.lock().await.remove(&attempt);
            return Err(ApiError::Conflict("the attempt is terminal".into()));
        }
        Ok(key)
    }

    async fn is_terminal(&self, attempt: AttemptId) -> Result<bool, ApiError> {
        let terminal: Option<bool> = sqlx::query_scalar(
            "SELECT state IN ('finished', 'cancelled', 'failed') FROM election_attempt WHERE id = $1",
        )
        .bind(uuid::Uuid::from(attempt))
        .fetch_optional(&self.db)
        .await
        .map_err(ApiError::internal)?;
        Ok(terminal.unwrap_or(true))
    }
}
