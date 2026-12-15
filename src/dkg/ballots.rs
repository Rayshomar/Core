//! No-chain admission and the shared blocking ballot verifier.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use alloy_primitives::B256;
use protocol::ballot::Params;
use protocol::board::{Ballot, BallotSubmission};
use protocol::encoding::ElectionConfig;
use protocol::fhe::{self, BallotShape, ElectionKeys, TfheParams};
use protocol::ids::AttemptId;
use serde_json::Value;
use tfhe::CompactPublicKey;
use tfhe::zk::CompactPkeCrs;
use tokio::sync::Semaphore;
use uuid::Uuid;

use super::{
    Coordinator, TFHE_VERSION, artifacts::invalid, frozen_ballot_params,
    outputs::EvaluationMaterial,
};
use crate::bulletin::{BulletinBoard, DbBoard, Receipt};
use crate::error::ApiError;

// TFHE-rs already parallelizes proof verification internally. The worker queues for the shared
// compute slot once its keys are ready. The semaphore hands the slot to its waiters first.
static VERIFY_SLOTS: Semaphore = Semaphore::const_new(1);

pub(crate) type BallotProbe = Arc<dyn Fn(B256) + Send + Sync>;

pub(crate) struct BallotKeys {
    pub(super) shape: BallotShape,
    pub(crate) ek: CompactPublicKey,
    pub(crate) crs: CompactPkeCrs,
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
    DeadlinePassed,
}

impl FrozenBallot {
    pub(super) fn shape(self, config: &ElectionConfig) -> Result<BallotShape, ApiError> {
        let Params::SingleChoice(params) = self.params(config)?;
        Ok(params.shape())
    }

    pub(super) fn params(self, config: &ElectionConfig) -> Result<Params, ApiError> {
        if config.tfheVersion != TFHE_VERSION || config.zkComputeLoad != 2 {
            return Err(invalid("unsupported signed ballot proof parameters"));
        }
        frozen_ballot_params(config, self.params)
    }
}

impl Coordinator {
    /// Loads the signed configuration and EvK, plus the checked ballot keys for a nonempty tally.
    pub(crate) async fn tally_material(
        &self,
        attempt: AttemptId,
        nonempty: bool,
    ) -> Result<(Arc<EvaluationMaterial>, Params, bool), ApiError> {
        let material = self.evaluation_material(attempt).await?;
        let config = &material.configuration.config;
        let params = self.frozen_ballot(attempt).await?.params(config)?;
        let report_invalid = config.reportInvalid;
        if nonempty {
            if report_invalid {
                return Err(invalid("invalid-count tallies are unsupported"));
            }
            material
                .ballot_keys
                .get_or_try_init(|| self.read_ballot_keys(attempt, &material))
                .await?;
        }
        Ok((material, params, report_invalid))
    }

    /// Supplies a controlled proof probe for the intake conformance cases.
    #[doc(hidden)]
    pub fn set_ballot_intake_probe(&self, probe: impl Fn(B256) + Send + Sync + 'static) {
        *self.ballot_intake_probe.lock().unwrap() = Some(Arc::new(probe));
    }

    pub(crate) async fn wait_for_committed_ballot(&self) {
        self.ballot_committed.notified().await;
    }

    pub(crate) fn verification_remaining(&self, cutoff: u64) -> Option<u64> {
        cutoff.checked_sub(u64::try_from((self.clock)()).ok()?)
    }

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
        let probe = self.ballot_intake_probe.lock().unwrap().clone();
        self.verify_ballot(attempt, ballot, None, probe)
            .await
            .map_err(|error| match error {
                VerifyError::Setup(error) => error,
                VerifyError::Invalid(fhe::Error::TooLarge) => ApiError::PayloadTooLarge,
                VerifyError::Invalid(_) | VerifyError::Panicked => {
                    ApiError::BadRequest("invalid ballot ciphertext or proof".into())
                }
                VerifyError::DeadlinePassed => {
                    ApiError::Conflict("ballot verification deadline passed".into())
                }
            })?;
        let receipt = board.submit_ballot(submission).await?;
        self.ballot_committed.notify_one();
        Ok(receipt)
    }

    /// Queues committed ballots for the shared slot ahead of new intake work [BS-19].
    pub(crate) async fn verify_committed_ballot(
        self: &Arc<Self>,
        attempt: AttemptId,
        ballot: Ballot,
        cutoff: u64,
        probe: Option<BallotProbe>,
    ) -> Result<(), VerifyError> {
        self.verify_ballot(attempt, ballot, Some(cutoff), probe)
            .await
    }

    /// Uses the keys and shape committed by the signed board [DF-05] [DF-23]. Verifies and
    /// expands only under the attempt's thread-local casting key [BT-09] and rebuilds proof
    /// metadata from the board and leaf [SM-03]. The protocol reader checks size, conformance,
    /// proof setting and canonical encoding [DF-02] [DF-03] [DF-24] [BS-25] [SM-04].
    ///
    /// Setup failures can be retried. A ballot-level failure or unwind is a rejection.
    async fn verify_ballot(
        self: &Arc<Self>,
        attempt: AttemptId,
        ballot: Ballot,
        cutoff: Option<u64>,
        probe: Option<BallotProbe>,
    ) -> Result<(), VerifyError> {
        let check_cutoff = move |coordinator: &Self| {
            if cutoff.is_some_and(|cutoff| coordinator.verification_remaining(cutoff).is_none()) {
                return Err(VerifyError::DeadlinePassed);
            }
            Ok(())
        };
        check_cutoff(self)?;
        let material = self
            .evaluation_material(attempt)
            .await
            .map_err(VerifyError::Setup)?;
        material
            .ballot_keys
            .get_or_try_init(|| self.read_ballot_keys(attempt, &material))
            .await
            .map_err(VerifyError::Setup)?;
        check_cutoff(self)?;

        // [BS-19] Key I/O finishes before taking a proof slot so an attempt waiting on
        // artifacts cannot block a different attempt's ready proof.
        let slot = if cutoff.is_some() {
            VERIFY_SLOTS
                .acquire()
                .await
                .expect("proof permits stay open")
        } else {
            VERIFY_SLOTS.try_acquire().map_err(|_| {
                VerifyError::Setup(ApiError::ServiceUnavailable(
                    "ballot verification is busy".into(),
                ))
            })?
        };
        let coordinator = Arc::clone(self);
        // Keep the permit until work ends even if the caller stops awaiting the result.
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            check_cutoff(&coordinator)?;
            let keys = material.ballot_keys.get().expect("ballot keys initialized");
            let result = catch_unwind(AssertUnwindSafe(|| {
                if let Some(probe) = probe {
                    probe(ballot.leaf);
                }
                fhe::verify_ballot(
                    &material.context,
                    ballot.leaf,
                    ballot.payloadHash,
                    &ballot.payload,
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
    }
}
