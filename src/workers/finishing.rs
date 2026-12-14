//! No-chain Finishing worker interface pending #42.

use std::sync::Arc;

use protocol::ids::AttemptId;
use sqlx::PgPool;

use super::scheduler::TallyHook;
use crate::dkg::Coordinator;
use crate::elections::transitions::Lifecycle;
use crate::secrets::BoxFuture;

/// Advances Finishing attempts using the no-chain board.
#[derive(Debug)]
pub struct Finishing;

impl Finishing {
    /// Constructs the worker over the lifecycle and the configured no-chain backend.
    pub fn new(_db: PgPool, _lifecycle: Lifecycle, _coordinator: Arc<Coordinator>) -> Self {
        todo!("pending #42")
    }

    /// Supplies a deterministic platform and reference-check outcome for conformance tests.
    #[doc(hidden)]
    pub fn with_tally_checks(self, _listed: bool, _check_reference: fn() -> bool) -> Self {
        todo!("pending #42")
    }
}

impl TallyHook for Finishing {
    fn finishing(&self, _attempt: AttemptId) -> BoxFuture<'_, ()> {
        todo!("pending #42")
    }
}
