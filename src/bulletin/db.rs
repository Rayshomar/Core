//! The no-chain board (BA-10, data formats §6): a hash-chained log of `board_entry` rows, each
//! signed with Core's operator key, development and tests only.
//!
//! **Proposed** (until `src/Design.md` §7 states them, #35):
//! - `seq` counts from 0 per attempt without gaps, also under concurrent appends; `created_at` is
//!   the entry's `timestamp` in whole seconds; `kind` holds the snake_case name of its
//!   `BoardEntryKind` (`configuration`, `dkg_message`, `transition`, …).
//! - `signature` is the operator's EIP-191 signature over `entry_hash`; `submitter_signature` is
//!   the authority's signature exactly as submitted, NULL for Core's own entries ([DF-13]).
//! - The phase is derived from the log; the party list is the configuration entry's.

use std::sync::Arc;

use alloy_primitives::{Address, U256};
use futures_util::stream::{self, BoxStream};
use protocol::board::{BoardEntry, DkgMessage, Eligibility, PublishedKeys};
use protocol::encoding::{BlobRef, ElectionConfig, Party};
use protocol::ids::AttemptId;
use sqlx::PgPool;

use super::{
    BoardError, BoardEvent, BoardResult, BulletinBoard, Cursor, Phase, Receipt, Submitter,
};
use crate::secrets::{BoxFuture, OperatorSigner};

/// The no-chain board of one attempt.
#[derive(Clone, Debug)]
pub struct DbBoard {
    // shortcut: unread until the implementation (#35).
    #[allow(dead_code)]
    pool: PgPool,
    #[allow(dead_code)]
    signer: Arc<dyn OperatorSigner>,
    attempt: AttemptId,
}

impl DbBoard {
    /// The board of `attempt`, signing with `signer`.
    pub fn new(pool: PgPool, signer: Arc<dyn OperatorSigner>, attempt: AttemptId) -> Self {
        Self {
            pool,
            signer,
            attempt,
        }
    }

    /// The attempt's log from `from_seq` on, in order, with both signatures ([DF-14]).
    pub async fn log(&self, from_seq: u64) -> BoardResult<Vec<BoardEntry>> {
        let _ = from_seq;
        Err(BoardError::NotImplemented)
    }
}

fn not_implemented<'a, T: Send + 'a>() -> BoxFuture<'a, BoardResult<T>> {
    Box::pin(async { Err(BoardError::NotImplemented) })
}

impl BulletinBoard for DbBoard {
    fn chain_id(&self) -> U256 {
        U256::ZERO
    }

    fn address(&self) -> Address {
        self.attempt.board_id()
    }

    fn phase(&self) -> BoxFuture<'_, BoardResult<Phase>> {
        not_implemented()
    }

    fn initialize(
        &self,
        config: ElectionConfig,
        parties: Vec<Party>,
        t: u8,
        eligibility: Eligibility,
    ) -> BoxFuture<'_, BoardResult<Receipt>> {
        let _ = (config, parties, t, eligibility);
        not_implemented()
    }

    fn post_dkg_message(
        &self,
        message: DkgMessage,
        submitter: Submitter,
    ) -> BoxFuture<'_, BoardResult<Receipt>> {
        let _ = (message, submitter);
        not_implemented()
    }

    fn publish_keys(&self, keys: PublishedKeys) -> BoxFuture<'_, BoardResult<Receipt>> {
        let _ = keys;
        not_implemented()
    }

    fn unlock(&self) -> BoxFuture<'_, BoardResult<Receipt>> {
        not_implemented()
    }

    fn stop(&self) -> BoxFuture<'_, BoardResult<Receipt>> {
        not_implemented()
    }

    fn close(&self) -> BoxFuture<'_, BoardResult<Receipt>> {
        not_implemented()
    }

    fn cancel(&self) -> BoxFuture<'_, BoardResult<Receipt>> {
        not_implemented()
    }

    fn abort(&self, reason: String, blame: BlobRef) -> BoxFuture<'_, BoardResult<Receipt>> {
        let _ = (reason, blame);
        not_implemented()
    }

    fn fail(&self, reason: String) -> BoxFuture<'_, BoardResult<Receipt>> {
        let _ = reason;
        not_implemented()
    }

    fn events(&self, from: Option<Cursor>) -> BoxStream<'_, BoardResult<(Cursor, BoardEvent)>> {
        let _ = from;
        Box::pin(stream::once(async { Err(BoardError::NotImplemented) }))
    }
}
