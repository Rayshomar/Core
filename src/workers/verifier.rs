//! Pending #41 verifier interface for ballot conformance.

use std::sync::Arc;

use alloy_primitives::{B256, Bytes};
use futures_util::future::BoxFuture;
use protocol::board::Ballot;
use sqlx::PgPool;

use crate::dkg::Coordinator;
use crate::elections::transitions::Lifecycle;
use crate::error::ApiError;

/// Fetches the bytes of a committed ballot.
pub type FetchBallot =
    Arc<dyn Fn(Ballot) -> BoxFuture<'static, Result<Bytes, ApiError>> + Send + Sync>;

/// Probe called within the unwind boundary of blocking ballot verification.
pub type VerifyProbe = Arc<dyn Fn(B256) + Send + Sync>;

/// Verifies pending ballots and posts final statuses [BS-19] [SM-36].
pub struct Verifier;

impl Verifier {
    /// Creates a worker over the attempt boards and the public-key cache.
    pub fn new(_db: PgPool, _lifecycle: Lifecycle, _keys: Arc<Coordinator>) -> Self {
        todo!("pending #41")
    }

    /// Supplies a controlled fetch for conformance cases.
    pub fn with_fetch(self, _fetch: FetchBallot) -> Self {
        todo!("pending #41")
    }

    /// Supplies a controlled verification probe for conformance cases.
    pub fn with_probe(self, _probe: VerifyProbe) -> Self {
        todo!("pending #41")
    }

    /// Processes pending ballots for the currently eligible attempts.
    pub async fn tick(&self) -> Result<(), ApiError> {
        todo!("pending #41")
    }
}
