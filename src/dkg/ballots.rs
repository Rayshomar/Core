//! No-chain admission and the shared blocking ballot verifier.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use alloy_primitives::{B256, Bytes};
use protocol::board::BallotSubmission;
use protocol::encoding::ElectionConfig;
use protocol::fhe::{self, BallotShape, ElectionKeys, TfheParams};
use protocol::ids::AttemptId;
use serde_json::Value;
use tfhe::CompactPublicKey;
use tfhe::zk::CompactPkeCrs;
use tokio::sync::Semaphore;
use uuid::Uuid;

use super::{Coordinator, TFHE_VERSION, artifacts::invalid, frozen_ballot_shape};
use crate::bulletin::{BulletinBoard, DbBoard, Receipt};
use crate::error::ApiError;

// One verification at a time across intake and worker calls. TFHE-rs already parallelizes
// proof verification internally, and cold keys are large.
static VERIFY_SLOTS: Semaphore = Semaphore::const_new(1);

pub(super) struct BallotKeys {
    pub(super) shape: BallotShape,
    pub(super) ek: CompactPublicKey,
    pub(super) crs: CompactPkeCrs,
}

#[derive(sqlx::FromRow)]
pub(super) struct FrozenBallot {
    pub(super) params: Value,
    open: bool,
}

#[derive(Debug)]
pub(crate) enum VerifyError {
    Setup(ApiError),
    Invalid(fhe::Error),
    Panicked,
}

impl FrozenBallot {
    pub(super) fn shape(self, config: &ElectionConfig) -> Result<BallotShape, ApiError> {
        if config.tfheVersion != TFHE_VERSION || config.zkComputeLoad != 2 {
            return Err(invalid("unsupported signed ballot proof parameters"));
        }
        frozen_ballot_shape(config, self.params)
    }
}

impl Coordinator {
    pub(crate) fn ballot_board(&self, attempt: AttemptId) -> DbBoard {
        DbBoard::with_clock(
            self.db.clone(),
            self.signer.clone(),
            attempt,
            self.clock.clone(),
        )
    }

    pub(super) async fn frozen_ballot(&self, attempt: AttemptId) -> Result<FrozenBallot, ApiError> {
        sqlx::query_as(
            "SELECT e.ballot_params AS params, a.state = 'in_progress' AS open
             FROM election_attempt a JOIN election e ON e.id = a.election_id
             WHERE a.id = $1 AND e.target = 'none'",
        )
        .bind(Uuid::from(attempt))
        .fetch_optional(&self.db)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::NotFound("no such no-chain attempt".into()))
    }

    /// Admits an authenticated [DF-20] ballot after bounded proof verification [BS-21] [SM-03].
    /// The board append alone commits the receipt and the pending ballot.
    pub(super) async fn admit_ballot(
        self: &Arc<Self>,
        attempt: AttemptId,
        submission: BallotSubmission,
    ) -> Result<Receipt, ApiError> {
        let frozen = self.frozen_ballot(attempt).await?;
        if !frozen.open {
            return Err(ApiError::Conflict(
                "the attempt is not open for voting".into(),
            ));
        }
        let board = self.ballot_board(attempt);
        let (config, ballot) = board.precheck_ballot(&submission).await?;
        let tfhe = TfheParams::from_id(&config.config.tfheParams).map_err(ApiError::internal)?;
        let shape = frozen.shape(&config.config)?;
        let limit = fhe::ballot_size_limit(tfhe, &shape).map_err(ApiError::internal)?;
        if ballot.payload.len() as u64 > limit {
            return Err(ApiError::PayloadTooLarge);
        }
        self.verify_ballot(
            attempt,
            ballot.leaf,
            ballot.payloadHash,
            ballot.payload,
            || (),
        )
        .await
        .map_err(|error| match error {
            VerifyError::Setup(error) => error,
            VerifyError::Invalid(fhe::Error::TooLarge) => ApiError::PayloadTooLarge,
            VerifyError::Invalid(_) | VerifyError::Panicked => {
                ApiError::BadRequest("invalid ballot ciphertext or proof".into())
            }
        })?;
        Ok(board.submit_ballot(submission).await?)
    }

    /// Uses the keys and shape committed by the signed board [DF-05] [DF-23]. Verifies and
    /// expands only under the attempt's thread-local casting key [BT-09] and rebuilds proof
    /// metadata from the board and leaf [SM-03]. The protocol reader checks size, conformance,
    /// proof setting and canonical encoding [DF-02] [DF-03] [DF-24] [BS-25] [SM-04].
    ///
    /// Setup failures can be retried. A ballot-level failure or unwind is a rejection.
    pub(crate) async fn verify_ballot(
        self: &Arc<Self>,
        attempt: AttemptId,
        leaf: B256,
        hash: B256,
        ct: Bytes,
        before_verify: impl FnOnce() + Send + 'static,
    ) -> Result<(), VerifyError> {
        let slot = VERIFY_SLOTS.try_acquire().map_err(|_| {
            VerifyError::Setup(ApiError::ServiceUnavailable(
                "ballot verification is busy".into(),
            ))
        })?;
        let coordinator = Arc::clone(self);
        // Keep the permit until work ends even if the caller stops awaiting the result.
        tokio::spawn(async move {
            let material = coordinator
                .evaluation_material(attempt)
                .await
                .map_err(VerifyError::Setup)?;
            material
                .ballot_keys
                .get_or_try_init(|| coordinator.read_ballot_keys(attempt, &material))
                .await
                .map_err(VerifyError::Setup)?;
            tokio::task::spawn_blocking(move || {
                let _slot = slot;
                let keys = material.ballot_keys.get().expect("ballot keys initialized");
                let result = catch_unwind(AssertUnwindSafe(|| {
                    before_verify();
                    fhe::verify_ballot(
                        &material.context,
                        leaf,
                        hash,
                        &ct,
                        &keys.shape,
                        &ElectionKeys {
                            ek: &keys.ek,
                            evk: &material.key,
                            crs: &keys.crs,
                        },
                    )
                    .map(|_| ())
                }));
                match result {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(error @ (fhe::Error::InvalidShape | fhe::Error::NoCastingKey))) => {
                        Err(VerifyError::Setup(ApiError::internal(error)))
                    }
                    Ok(Err(error)) => Err(VerifyError::Invalid(error)),
                    Err(_) => Err(VerifyError::Panicked),
                }
            })
            .await
            .map_err(|error| VerifyError::Setup(ApiError::internal(error)))?
        })
        .await
        .map_err(|error| VerifyError::Setup(ApiError::internal(error)))?
    }
}
