//! Tally publication, gated decryption and result posting on the signed no-chain board.

use std::{fmt, io, panic::catch_unwind, sync::Arc, thread};

use alloy_primitives::Bytes;
use alloy_sol_types::SolValue;
use protocol::ballot::{Params, tally::CountedBallot};
use protocol::board::{Ballot, CipherTally, inline_strategy};
use protocol::encoding::BlobRef;
use protocol::fhe::ElectionKeys;
use protocol::finishing::{check_tally_reference, compute_tally, zero_tally};
use protocol::ids::AttemptId;
use sqlx::PgPool;
use tokio::sync::OnceCell;
use uuid::Uuid;

use super::scheduler::TallyHook;
use crate::bulletin::{BoardError, BulletinBoard};
use crate::dkg::Coordinator;
use crate::elections::transitions::Lifecycle;
use crate::error::ApiError;
use crate::registry::freeze::blob;
use crate::secrets::BoxFuture;

mod decryption;

/// Advances Finishing attempts using the no-chain board.
pub struct Finishing {
    db: PgPool,
    lifecycle: Lifecycle,
    coordinator: Arc<Coordinator>,
    listed_override: Option<bool>,
    check_reference: fn() -> bool,
    publication_enabled: OnceCell<bool>,
}

impl fmt::Debug for Finishing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Finishing").finish_non_exhaustive()
    }
}

impl Finishing {
    /// Constructs the worker over the lifecycle and the configured no-chain backend.
    pub fn new(db: PgPool, lifecycle: Lifecycle, coordinator: Arc<Coordinator>) -> Self {
        Self {
            db,
            lifecycle,
            coordinator,
            listed_override: None,
            check_reference: check_tally_reference,
            publication_enabled: OnceCell::new(),
        }
    }

    /// Supplies a deterministic platform and reference-check outcome for conformance tests.
    #[doc(hidden)]
    pub fn with_tally_checks(mut self, listed: bool, check_reference: fn() -> bool) -> Self {
        self.listed_override = Some(listed);
        self.check_reference = check_reference;
        self.publication_enabled = OnceCell::new();
        self
    }

    /// Core publishes only on a listed platform that reproduces the pinned reference
    /// [BT-16] [BT-17]. A process-level failure applies to every attempt.
    async fn publication_enabled(&self) -> bool {
        *self
            .publication_enabled
            .get_or_init(|| async {
                let check = self.check_reference;
                let listed_override = self.listed_override;
                let result = tokio::task::spawn_blocking(move || {
                    let info = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
                    let model = cpu_field(&info, "model name")
                        .next()
                        .unwrap_or(std::env::consts::ARCH);
                    let listed = listed_override.unwrap_or_else(|| listed_cpu(&info));
                    let reference =
                        listed.then(|| on_tally_pool(|| Ok(catch_unwind(check).unwrap_or(false))));
                    if matches!(reference, Some(Ok(true))) {
                        true
                    } else {
                        tracing::error!(
                            cpu = model,
                            listed,
                            ?reference,
                            os = std::env::consts::OS,
                            build = env!("CARGO_PKG_VERSION"),
                            revision = option_env!("CI_COMMIT_SHA").unwrap_or("unavailable"),
                            tfhe_version = crate::dkg::TFHE_VERSION,
                            "cipher tally publication blocked"
                        );
                        false
                    }
                })
                .await;
                match result {
                    Ok(enabled) => enabled,
                    Err(error) => {
                        tracing::error!(%error, "cipher tally reference check did not complete");
                        false
                    }
                }
            })
            .await
    }

    /// Computes from the frozen configuration and verified board ballots under single
    /// [BT-06] [BT-15]. Commits the counted list separately from the cipher tally and uses the
    /// same publication path for an empty list [DF-25] [TD-16].
    async fn publish(&self, attempt: AttemptId) -> Result<(), ApiError> {
        let finishing: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM election_attempt WHERE id = $1 AND state = 'finishing')",
        )
        .bind(Uuid::from(attempt))
        .fetch_one(&self.db)
        .await
        .map_err(ApiError::internal)?;
        if !finishing {
            return Ok(());
        }
        let source = self.coordinator.ballot_board(attempt);
        let Some(indices) = source.tally_indices().await? else {
            return Ok(());
        };
        if !self.publication_enabled().await {
            return Ok(());
        }

        let (material, params, report_invalid) = self
            .coordinator
            .tally_material(attempt, !indices.is_empty())
            .await?;
        let mut ballots = Vec::with_capacity(indices.len());
        for &index in &indices {
            ballots.push(source.recorded_ballot(index).await?);
        }
        let strategy = material.context.storage_strategy;
        let mut tally = tokio::task::spawn_blocking(move || {
            on_tally_pool(|| {
                let (bytes, hash) = if ballots.is_empty() {
                    let Params::SingleChoice(single) = &params;
                    let entries =
                        usize::from(single.params().candidates) + usize::from(report_invalid);
                    zero_tally(&material.context, entries, &material.key)
                } else {
                    let counted = checked_ballots(&ballots, inline_strategy(strategy))?;
                    let keys = material.ballot_keys.get().expect("ballot keys initialized");
                    compute_tally(
                        &material.context,
                        &params,
                        &counted,
                        &ElectionKeys {
                            ek: &keys.ek,
                            evk: &material.key,
                            crs: &keys.crs,
                        },
                    )
                }
                .map_err(ApiError::internal)?;

                let counted_list = blob(inline_strategy(strategy), &indices.abi_encode());
                Ok(CipherTally {
                    countedCount: u32::try_from(indices.len()).map_err(ApiError::internal)?,
                    countedListHash: counted_list.hash,
                    countedList: counted_list,
                    cipherTally: BlobRef {
                        strategy,
                        hash,
                        size: bytes.len() as u64,
                        uri: String::new(),
                    },
                    countedIndices: indices,
                    cipherTallyBytes: bytes,
                })
            })
        })
        .await
        .map_err(ApiError::internal)??;

        if strategy == 3 {
            let bytes = std::mem::take(&mut tally.cipherTallyBytes);
            tally.cipherTally.uri = self
                .coordinator
                .upload_artifact(Arc::from(bytes.as_ref()))
                .await?;
        }

        // The atomic append checks phase and counted indices again. If a concurrent worker
        // published first, the board has already moved out of Closed.
        match self.lifecycle.ballot_board(attempt).post_tally(tally).await {
            Ok(_) => tracing::info!(attempt_id = %attempt, "cipher tally published"),
            Err(BoardError::WrongPhase(_) | BoardError::PendingBallots) => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }
}

impl TallyHook for Finishing {
    fn finishing(&self, attempt: AttemptId) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Err(error) = self.publish(attempt).await {
                tracing::warn!(attempt_id = %attempt, ?error, "could not publish tally");
            }
        })
    }

    fn decryption(&self, attempt: AttemptId, core_posted: bool) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let board = self.coordinator.ballot_board(attempt);
            let result = async {
                if let Some(input) = board.finishing_input(core_posted).await? {
                    self.advance_decryption(attempt, &board, input).await?;
                }
                Ok::<_, ApiError>(())
            }
            .await;
            if let Err(error) = result {
                tracing::warn!(attempt_id = %attempt, ?error, "could not advance decryption");
            }
        })
    }
}

/// Checks size and Keccak against the signed inline reference before invoking TFHE [DF-05].
fn checked_ballots(ballots: &[Ballot], strategy: u8) -> Result<Vec<CountedBallot<'_>>, ApiError> {
    ballots
        .iter()
        .map(|ballot| {
            let reference = &ballot.data;
            let ct: &Bytes = &ballot.payload;
            if reference.strategy != strategy
                || !reference.uri.is_empty()
                || reference.hash != ballot.payloadHash
                || !reference.matches(ct)
            {
                return Err(ApiError::internal(io::Error::other(
                    "invalid committed ballot bytes",
                )));
            }
            Ok(CountedBallot {
                leaf: ballot.leaf,
                weight: ballot.weight,
                ct,
            })
        })
        .collect()
}

// The canonical computation runs its individual operations in one-thread pools. Its outer
// parallelism uses a separate pool so ballot proof verification can still use the global pool.
fn on_tally_pool<T: Send>(f: impl FnOnce() -> Result<T, ApiError> + Send) -> Result<T, ApiError> {
    let threads = thread::available_parallelism().map_or(1, |n| (n.get() - 1).max(1));
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .map_err(ApiError::internal)?
        .install(f)
}

fn cpu_field<'a>(info: &'a str, field: &'a str) -> impl Iterator<Item = &'a str> {
    info.lines().filter_map(move |line| {
        let (name, value) = line.split_once(':')?;
        (name.trim() == field).then(|| value.trim())
    })
}

fn listed_cpu(info: &str) -> bool {
    if !cfg!(all(
        target_arch = "x86_64",
        target_os = "linux",
        target_env = "gnu"
    )) {
        return false;
    }
    let required = [
        "pni", "ssse3", "sse4_1", "sse4_2", "popcnt", "cx16", "lahf_lm", "aes",
    ];
    let mut cpus = cpu_field(info, "flags").peekable();
    cpus.peek().is_some()
        && cpus.all(|flags| {
            required
                .iter()
                .all(|feature| flags.split_whitespace().any(|flag| flag == *feature))
                && !flags
                    .split_whitespace()
                    .any(|flag| flag.starts_with("avx") || matches!(flag, "fma" | "fma4"))
        })
}
