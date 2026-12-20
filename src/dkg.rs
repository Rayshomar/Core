//! Core's DKG coordinator interface and local share custody.

use std::{collections::HashMap, fmt, sync::Arc};

use alloy_primitives::Bytes;
use futures_util::stream::BoxStream;
use protocol::ballot::{Params as BallotParams, SingleChoice};
use protocol::encoding::{BlobRef, ElectionConfig};
use protocol::fhe::BallotShape;
use protocol::ids::AttemptId;
use sqlx::PgPool;
#[cfg(feature = "insecure-dev")]
use tokio::sync::Notify;
use tokio::sync::{Mutex, OnceCell, Semaphore};

use crate::clock::Clock;
use crate::error::ApiError;
use crate::secrets::{BoxFuture, OperatorSigner};

mod artifacts;
#[cfg(feature = "insecure-dev")]
pub(crate) mod ballots;
mod custody;
mod outputs;
mod rounds;
#[cfg(feature = "insecure-dev")]
pub(crate) use artifacts::Ipfs;
pub use custody::{Binding, Custody};
#[cfg(feature = "insecure-dev")]
pub(crate) use outputs::DecryptionMaterial;

/// TFHE-rs version pinned in Cargo.toml and in new signed DKG configurations.
pub(crate) const TFHE_VERSION: &str = "1.8.1";

/// Public DKG artifact transport ([DF-05], [DF-06]).
pub trait Artifacts: Send + Sync + fmt::Debug {
    /// Opens the byte stream at the reference's URI.
    fn fetch(&self, reference: &BlobRef) -> BoxStream<'_, Result<Bytes, ApiError>>;

    /// Uploads bytes and returns their IPFS URI.
    fn upload(&self, bytes: Arc<[u8]>) -> BoxFuture<'_, Result<String, ApiError>>;
}

type EvaluationKeySlot = Arc<OnceCell<Arc<outputs::EvaluationMaterial>>>;

// One stalled fetch can leave a slot free for another attempt [BS-19] [BS-24].
const EVALUATION_KEY_LOADS: usize = 2;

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
    evaluation_key_loads: Arc<Semaphore>,
    #[cfg(feature = "insecure-dev")]
    custody_read_probe: std::sync::Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
    #[cfg(feature = "insecure-dev")]
    ballot_committed: Notify,
    #[cfg(feature = "insecure-dev")]
    ballot_intake_probe: std::sync::Mutex<Option<ballots::BallotProbe>>,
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
            evaluation_key_loads: Arc::new(Semaphore::new(EVALUATION_KEY_LOADS)),
            #[cfg(feature = "insecure-dev")]
            custody_read_probe: std::sync::Mutex::new(None),
            #[cfg(feature = "insecure-dev")]
            ballot_committed: Notify::new(),
            #[cfg(feature = "insecure-dev")]
            ballot_intake_probe: std::sync::Mutex::new(None),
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
        Ok(self.evaluation_material(attempt).await?.key.clone())
    }

    async fn evaluation_material(
        &self,
        attempt: AttemptId,
    ) -> Result<Arc<outputs::EvaluationMaterial>, ApiError> {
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

/// Resolves the staged ballot shape from parameters authenticated by the signed configuration.
fn frozen_ballot_shape(
    config: &ElectionConfig,
    ballot: serde_json::Value,
) -> Result<BallotShape, ApiError> {
    let BallotParams::SingleChoice(params) = frozen_ballot_params(config, ballot)?;
    Ok(params.shape())
}

pub(crate) fn frozen_ballot_params(
    config: &ElectionConfig,
    ballot: serde_json::Value,
) -> Result<BallotParams, ApiError> {
    let ballot = BallotParams::SingleChoice(
        serde_json::from_value::<SingleChoice>(ballot).map_err(ApiError::internal)?,
    );
    if config.ballotTypeId != ballot.id() || !config.ballotParams.matches(&ballot.param_bytes()) {
        return Err(artifacts::invalid(
            "frozen ballot parameters do not match the signed configuration",
        ));
    }
    Ok(ballot)
}
