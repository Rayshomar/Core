//! Core's local DKG secret storage (BA-07, ADR-0066 point 4).

use std::sync::Arc;

use alloy_primitives::{B256, FixedBytes, U256, keccak256};
use alloy_sol_types::SolValue;
use protocol::{encoding::session_id, ids::AttemptId};
use sqlx::{PgConnection, PgPool};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::bulletin::{DbBoard, Phase};
use crate::elections::transitions::{AttemptState, turn};
use crate::error::ApiError;
use crate::secrets::{Kek, SecretError};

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

/// Backup-excluded, KEK-wrapped custody for the no-chain DKG ([SM-02], [SM-06], [SM-07], [SM-08]).
#[derive(Clone)]
pub struct Custody {
    db: PgPool,
    kek: Arc<dyn Kek>,
}

#[derive(Clone, Copy)]
enum SecretKind {
    Share,
    Snapshot,
}

impl SecretKind {
    fn aad(self, binding: &Binding, kek_id: &str) -> Vec<u8> {
        let domain = match self {
            Self::Share => "rayshomar/core/dsk-share/v1",
            Self::Snapshot => "rayshomar/core/dkg-snapshot/v1",
        };
        (
            domain,
            FixedBytes::from(*Uuid::from(binding.attempt).as_bytes()),
            binding.session,
            binding.party,
            binding.backend.as_str(),
            kek_id,
        )
            .abi_encode()
    }
}

type Envelope = (Vec<u8>, Vec<u8>, String);

#[derive(sqlx::FromRow)]
struct ShareRow {
    party_index: i16,
    data: Option<Vec<u8>>,
    hash: Vec<u8>,
    kek_id: String,
}

impl Custody {
    /// Uses an external KEK loaded through the configured secret backend.
    pub fn new(db: PgPool, kek: Arc<dyn Kek>) -> Self {
        Self { db, kek }
    }

    /// Persists an opaque finalized share with any inner unsealing secret in the same wrap.
    /// An identical retry preserves the authenticated row. The same commit removes the snapshot.
    pub async fn save_share(&self, binding: &Binding, share: &[u8]) -> Result<(), ApiError> {
        let _turn = turn().await?;
        let mut tx = self.db.begin().await.map_err(ApiError::internal)?;
        self.save_final_share(&mut tx, binding, share).await?;
        tx.commit().await.map_err(ApiError::internal)
    }

    pub(super) async fn save_final_share(
        &self,
        tx: &mut PgConnection,
        binding: &Binding,
        share: &[u8],
    ) -> Result<(), ApiError> {
        require_finalizable(tx, binding).await?;
        let attempt = Uuid::from(binding.attempt);

        if let Some(existing) = self.read_share(tx, binding).await? {
            if !bool::from(existing.as_slice().ct_eq(share)) {
                return Err(ApiError::Conflict(
                    "a different Core share is already stored".into(),
                ));
            }
        } else {
            // Authenticate any restart state before replacing it with a final share.
            self.read_snapshot(tx, binding).await?;
            let party = i16::try_from(binding.party).map_err(ApiError::internal)?;
            let (wrapped, hash, kek_id) = self.wrap(SecretKind::Share, binding, share)?;
            sqlx::query(
                "INSERT INTO core_secret.dsk_share (attempt_id, party_index, data, hash, kek_id)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(attempt)
            .bind(party)
            .bind(wrapped)
            .bind(hash.as_slice())
            .bind(kek_id)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::internal)?;
        }

        delete_snapshot(tx, attempt).await
    }

    /// Reopens the authenticated share for a live attempt. The caller enforces the tally gate.
    pub async fn load_share(
        &self,
        binding: &Binding,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ApiError> {
        let _turn = turn().await?;
        let mut tx = self.db.begin().await.map_err(ApiError::internal)?;
        let share = match context(&mut tx, binding).await? {
            Context::Ceremony | Context::Live => self.read_share(&mut tx, binding).await?,
            Context::Terminal => None,
        };
        tx.commit().await.map_err(ApiError::internal)?;
        Ok(share)
    }

    /// Reads Core's authenticated share only while the already-validated tally still needs
    /// the operator partial and the decryption window is open [TD-04] [TD-11] [SM-05].
    #[cfg(feature = "insecure-dev")]
    pub(super) async fn load_tally_share(
        &self,
        binding: &Binding,
        board: &DbBoard,
        tally_hash: B256,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ApiError> {
        let _turn = turn().await?;
        let mut tx = self.db.begin().await.map_err(ApiError::internal)?;
        let share = if matches!(context(&mut tx, binding).await?, Context::Live)
            && board.can_open_partial_share(&mut tx, tally_hash).await?
        {
            self.read_share(&mut tx, binding).await?
        } else {
            None
        };
        tx.commit().await.map_err(ApiError::internal)?;
        Ok(share)
    }

    /// Persists the local DKG restart state before any share is durable. The coordinator
    /// serializes its round advancement and keeps the serialized state in zeroizing memory.
    pub async fn save_snapshot(&self, binding: &Binding, snapshot: &[u8]) -> Result<(), ApiError> {
        let _turn = turn().await?;
        let mut tx = self.db.begin().await.map_err(ApiError::internal)?;
        self.save_round_snapshot(&mut tx, binding, snapshot).await?;
        tx.commit().await.map_err(ApiError::internal)
    }

    /// Writes a snapshot under the coordinator's attempt and board locks.
    pub(super) async fn save_round_snapshot(
        &self,
        tx: &mut PgConnection,
        binding: &Binding,
        snapshot: &[u8],
    ) -> Result<(), ApiError> {
        require_finalizable(tx, binding).await?;
        let attempt = Uuid::from(binding.attempt);
        let share_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM core_secret.dsk_share WHERE attempt_id = $1)",
        )
        .bind(attempt)
        .fetch_one(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
        if share_exists {
            return Err(ApiError::Conflict("Core's share is already stored".into()));
        }
        let existing = self.read_snapshot(tx, binding).await?;
        if !existing.is_some_and(|bytes| bool::from(bytes.as_slice().ct_eq(snapshot))) {
            let (wrapped, hash, kek_id) = self.wrap(SecretKind::Snapshot, binding, snapshot)?;
            sqlx::query(
                "INSERT INTO core_secret.dkg_snapshot (attempt_id, data, hash, kek_id)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (attempt_id) DO UPDATE
                 SET data = excluded.data, hash = excluded.hash, kek_id = excluded.kek_id",
            )
            .bind(attempt)
            .bind(wrapped)
            .bind(hash.as_slice())
            .bind(kek_id)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::internal)?;
        }
        Ok(())
    }

    /// Reopens the authenticated local DKG restart state while the ceremony is open.
    pub async fn load_snapshot(
        &self,
        binding: &Binding,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ApiError> {
        let _turn = turn().await?;
        let mut tx = self.db.begin().await.map_err(ApiError::internal)?;
        let snapshot = match context(&mut tx, binding).await? {
            Context::Ceremony => self.read_snapshot(&mut tx, binding).await?,
            _ => None,
        };
        tx.commit().await.map_err(ApiError::internal)?;
        Ok(snapshot)
    }

    /// Removes attempt secrets in the lifecycle transaction under its attempt lock [SM-08].
    pub(crate) async fn shred(tx: &mut PgConnection, attempt: Uuid) -> Result<(), ApiError> {
        sqlx::query(
            "UPDATE core_secret.dsk_share SET data = NULL, destroyed_at = now()
             WHERE attempt_id = $1 AND destroyed_at IS NULL",
        )
        .bind(attempt)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
        delete_snapshot(tx, attempt).await
    }

    pub(super) async fn read_share(
        &self,
        tx: &mut PgConnection,
        binding: &Binding,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ApiError> {
        let row: Option<ShareRow> = sqlx::query_as(
            "SELECT party_index, data, hash, kek_id FROM core_secret.dsk_share WHERE attempt_id = $1",
        )
        .bind(Uuid::from(binding.attempt))
        .fetch_optional(tx)
        .await
        .map_err(ApiError::internal)?;
        row.map(|row| {
            if u16::try_from(row.party_index).ok() != Some(binding.party) {
                return Err(ApiError::internal(SecretError::Unwrap));
            }
            let data = row
                .data
                .ok_or_else(|| ApiError::internal(SecretError::Unwrap))?;
            self.unwrap(SecretKind::Share, binding, (data, row.hash, row.kek_id))
        })
        .transpose()
    }

    /// The coordinator calls this after verifying the signed session under the attempt lock.
    pub(super) async fn read_snapshot(
        &self,
        tx: &mut PgConnection,
        binding: &Binding,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ApiError> {
        let row: Option<Envelope> = sqlx::query_as(
            "SELECT data, hash, kek_id FROM core_secret.dkg_snapshot WHERE attempt_id = $1",
        )
        .bind(Uuid::from(binding.attempt))
        .fetch_optional(tx)
        .await
        .map_err(ApiError::internal)?;
        row.map(|envelope| self.unwrap(SecretKind::Snapshot, binding, envelope))
            .transpose()
    }

    fn wrap(
        &self,
        kind: SecretKind,
        binding: &Binding,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, B256, String), ApiError> {
        let kek_id = self.kek.kek_id();
        let data = self
            .kek
            .wrap(plaintext, &kind.aad(binding, &kek_id))
            .map_err(|_| ApiError::internal(std::io::Error::other("KEK wrap failed")))?;
        let hash = keccak256(&data);
        Ok((data, hash, kek_id))
    }

    fn unwrap(
        &self,
        kind: SecretKind,
        binding: &Binding,
        (data, hash, kek_id): Envelope,
    ) -> Result<Zeroizing<Vec<u8>>, ApiError> {
        if kek_id != self.kek.kek_id() || hash != keccak256(&data).as_slice() {
            return Err(ApiError::internal(SecretError::Unwrap));
        }
        self.kek
            .unwrap(&data, &kind.aad(binding, &kek_id))
            .map_err(|_| ApiError::internal(SecretError::Unwrap))
    }
}

#[derive(PartialEq, Eq)]
enum Context {
    Ceremony,
    Live,
    Terminal,
}

/// Validates the frozen context with locks in attempt, board, session order.
async fn context(tx: &mut PgConnection, binding: &Binding) -> Result<Context, ApiError> {
    let attempt = Uuid::from(binding.attempt);
    let row: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT a.state::text, a.backend_id
         FROM election_attempt a JOIN election e ON e.id = a.election_id
         WHERE a.id = $1 AND e.target = 'none' FOR NO KEY UPDATE OF a",
    )
    .bind(attempt)
    .fetch_optional(&mut *tx)
    .await
    .map_err(ApiError::internal)?;
    let (state, backend) =
        row.ok_or_else(|| ApiError::NotFound("no such no-chain attempt".into()))?;
    let state = AttemptState::parse(&state)?;
    if state.is_terminal() {
        return Ok(Context::Terminal);
    }
    let (phase, configuration) = DbBoard::custody_state(tx, attempt).await?;
    if AttemptState::of_phase(phase).is_some_and(AttemptState::is_terminal) {
        return Ok(Context::Terminal);
    }
    let config = configuration.ok_or_else(invalid_binding)?;
    if session_id(U256::ZERO, binding.attempt.board_id()) != binding.session
        || backend.as_deref() != Some(binding.backend.as_str())
        || config.config.backendId != binding.backend
        || config.parties.len() != usize::from(binding.party)
        || !config
            .parties
            .last()
            .is_some_and(|party| party.leaf.is_zero())
    {
        return Err(invalid_binding());
    }

    let session: Option<bool> = sqlx::query_scalar(
        "SELECT status = 'open' FROM dkg_session
         WHERE attempt_id = $1 AND session_id = $2 AND backend = $3 AND status <> 'aborted'
         FOR SHARE",
    )
    .bind(attempt)
    .bind(binding.session.as_slice())
    .bind(&binding.backend)
    .fetch_optional(tx)
    .await
    .map_err(ApiError::internal)?;
    let open = session.ok_or_else(invalid_binding)?;
    if state == AttemptState::Starting && phase == Phase::Locked && open {
        Ok(Context::Ceremony)
    } else {
        Ok(Context::Live)
    }
}

async fn require_finalizable(tx: &mut PgConnection, binding: &Binding) -> Result<(), ApiError> {
    if context(tx, binding).await? != Context::Ceremony {
        return Err(ApiError::Conflict(
            "the Core DKG cannot store secrets in this phase".into(),
        ));
    }
    Ok(())
}

fn invalid_binding() -> ApiError {
    ApiError::Conflict("the Core DKG secret binding does not match the frozen session".into())
}

async fn delete_snapshot(tx: &mut PgConnection, attempt: Uuid) -> Result<(), ApiError> {
    sqlx::query("DELETE FROM core_secret.dkg_snapshot WHERE attempt_id = $1")
        .bind(attempt)
        .execute(tx)
        .await
        .map_err(ApiError::internal)?;
    Ok(())
}
