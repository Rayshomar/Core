//! Coordinator for managed Starting attempts on the signed no-chain board.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{B256, Bytes};
use alloy_sol_types::SolValue;
use dkg::{Backend, BoardMessages, Message, Params, State};
use futures_util::{StreamExt, stream};
use protocol::ballot::{Params as BallotParams, SingleChoice};
use protocol::board::{
    BROADCAST, BoardEntry, Configuration, DkgMessage, Transition, TransitionAction, inline_strategy,
};
use protocol::encoding::{BlobRef, BoardEntryKind, session_id};
use protocol::fhe::{BallotShape, TfheParams, crs_max_bits};
use protocol::ids::AttemptId;
use serde::Serialize;
use serde_json::Value;
use sqlx::PgConnection;
use tokio::time::{Instant, timeout_at};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::outputs::FinishError;
use super::{Binding, Coordinator, TFHE_VERSION, artifacts};
use crate::bulletin::{BoardError, BulletinBoard, DbBoard, RoundState, RoundWindow};
use crate::elections::transitions::{self, Actor, AttemptState, DKG_ABORTED, DkgHook};
use crate::error::ApiError;
use crate::registry::freeze::blob;
use crate::secrets::BoxFuture;

// Gives the signed round deadline priority over a slow artifact store, even with many
// references in the round. A later reconciliation can retry within the signed window.
const ROUND_IO_BUDGET: Duration = Duration::from_secs(10);
const ROUND_IO_CONCURRENCY: usize = 8;

pub(super) struct RoundFetches {
    window: RoundWindow,
    entries: BTreeMap<B256, FetchedSlot>,
}

struct FetchedSlot {
    tried_at: Instant,
    verified: Option<Arc<Message>>,
}

pub(super) enum Step {
    Continue,
    Wait,
    Changed,
}

pub(super) struct Session {
    pub(super) binding: Binding,
    pub(super) params: Params,
    pub(super) shape: BallotShape,
    pub(super) storage_strategy: u8,
    duration: u32,
}

#[derive(Serialize)]
struct Conflict {
    party: u16,
    leaf: B256,
    first_entry: B256,
    conflicting_entry: B256,
}

fn internal(message: &'static str) -> ApiError {
    ApiError::internal(std::io::Error::other(message))
}

impl DkgHook for Coordinator {
    fn backend_id(&self) -> Option<&str> {
        Some(self.backend.backend_id())
    }

    fn started(&self, attempt: AttemptId) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Err(error) = self.reconcile_starting(attempt).await {
                tracing::warn!(%attempt, %error, "could not start the DKG");
            }
        })
    }

    fn reconcile_starting(&self, attempt: AttemptId) -> BoxFuture<'_, Result<bool, ApiError>> {
        Box::pin(async move {
            let board = DbBoard::with_clock(
                self.db.clone(),
                self.signer.clone(),
                attempt,
                self.clock.clone(),
            );
            let io_deadline = Instant::now() + ROUND_IO_BUDGET;
            loop {
                // Lifecycle and custody take the attempt lock before the board append lock.
                // Commit each step so the next round's signed messages are durable before posting.
                let _turn = transitions::turn().await?;
                let mut tx = self.db.begin().await.map_err(ApiError::internal)?;
                let step = self.step(&mut tx, &board, attempt, io_deadline).await?;
                tx.commit().await.map_err(ApiError::internal)?;
                match step {
                    Step::Continue => {}
                    Step::Wait => return Ok(false),
                    Step::Changed => {
                        self.round_fetches.lock().await.remove(&attempt);
                        return Ok(true);
                    }
                }
            }
        })
    }
}

impl Coordinator {
    /// Advances a signed round only after authenticating every backend slot ([KG-10], [KG-12]).
    async fn step(
        &self,
        tx: &mut PgConnection,
        board: &DbBoard,
        attempt: AttemptId,
        io_deadline: Instant,
    ) -> Result<Step, ApiError> {
        let ballot: Option<Value> = sqlx::query_scalar(
            "SELECT e.ballot_params FROM election_attempt a JOIN election e ON a.election_id = e.id
             WHERE a.id = $1 AND a.state = 'starting' AND e.target = 'none'
             FOR NO KEY UPDATE OF a",
        )
        .bind(Uuid::from(attempt))
        .fetch_optional(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
        let Some(ballot) = ballot else {
            return Ok(Step::Wait);
        };
        let Some((rounds, log)) = board.dkg_history(tx).await? else {
            return Ok(Step::Wait);
        };
        let head = log
            .last()
            .expect("a locked board has a configuration")
            .entry_hash;
        let config =
            Configuration::abi_decode_validate(&log[0].payload).map_err(ApiError::internal)?;
        let session = Session::from_board(board, attempt, &config, ballot)?;
        // A deployment may temporarily lack the frozen backend. Never substitute a backend.
        if self.backend.backend_id() != session.binding.backend {
            return Err(internal("the attempt's frozen DKG backend is unavailable"));
        }
        let window = match rounds {
            RoundState::NotStarted => {
                if board.lock_dkg_head(tx, head).await? {
                    session.open(tx, board, 0).await?;
                }
                return Ok(Step::Continue);
            }
            RoundState::Open(window) => window,
            RoundState::Closed(round) if round.checked_add(1) == Some(self.backend.rounds()) => {
                return match self
                    .finish(tx, board, &session, &config.config, &log, head)
                    .await
                {
                    Ok(step) => Ok(step),
                    Err(FinishError::Retry(error)) => Err(error),
                    Err(FinishError::Permanent(reason)) => {
                        tracing::warn!(%attempt, reason, "DKG finalization cannot complete");
                        session.abort(tx, board, head, None).await
                    }
                };
            }
            RoundState::Closed(_) => return Err(internal("the signed DKG rounds are incomplete")),
        };
        let round_entries = round_entries(&log, window)?;
        let posted_core_slots: BTreeSet<_> = round_entries
            .iter()
            .filter(|(_, message)| message.leaf.is_zero())
            .map(|(_, message)| message.to)
            .collect();
        let snapshot = self.secrets.read_snapshot(tx, &session.binding).await?;
        let state = match snapshot {
            Some(snapshot) => serde_json::from_slice::<State>(&snapshot).ok(),
            None if window.round == 0
                && posted_core_slots.is_empty()
                && !self.expired(window)? =>
            {
                let result = dkg::dkg_init(
                    &session.params,
                    &*self.backend,
                    session.binding.party,
                    &|digest| {
                        self.signer
                            .sign_hash(digest)
                            .map_or_else(|_| Vec::new(), |s| s.to_vec())
                    },
                );
                let (state, _) = match result {
                    Ok(initialized) => initialized,
                    Err(dkg::Error::InvalidSignature | dkg::Error::Randomness) => {
                        return self.wait_or_abort(tx, board, &session, window, head).await;
                    }
                    Err(error) => {
                        tracing::warn!(%attempt, %error, "DKG initialization failed");
                        return session.abort(tx, board, head, None).await;
                    }
                };
                if !board.lock_dkg_head(tx, head).await? {
                    return Ok(Step::Continue);
                }
                self.save(tx, &session.binding, &state).await?;
                return Ok(Step::Continue);
            }
            None => None,
        };
        let Some(state) = state.filter(|state| {
            state.party() == session.binding.party
                && state.params().session_id == session.binding.session
                && state.params().config_hash == session.params.config_hash
                && state.params().crs_max_bits == session.params.crs_max_bits
                && state.current_round() == Some(window.round)
        }) else {
            return session.abort(tx, board, head, None).await;
        };
        if !self.expired(window)? {
            let uploads: Vec<_> = state
                .outgoing()
                .iter()
                .filter(|message| !posted_core_slots.contains(&message.to))
                .map(|message| self.prepare_outgoing(&session, message, io_deadline))
                .collect();
            let mut outgoing = stream::iter(uploads)
                .buffer_unordered(ROUND_IO_CONCURRENCY)
                .collect::<Vec<_>>()
                .await
                .into_iter()
                .flatten()
                .collect::<Vec<_>>();
            outgoing.sort_unstable_by_key(|entry| entry.to);
            if !outgoing.is_empty() {
                if !board.lock_dkg_head(tx, head).await? {
                    return Ok(Step::Continue);
                }
                for entry in outgoing {
                    match board.post_core_dkg(tx, entry).await {
                        Ok(()) => {}
                        // Re-read admissions before deciding which slots missed the deadline.
                        Err(BoardError::OutsideWindow) if self.expired(window)? => break,
                        Err(error) => return Err(error.into()),
                    }
                }
                return Ok(Step::Continue);
            }
        }
        let expected = match session.slots(&*self.backend, window.round) {
            Ok(slots) => slots,
            Err(error) => {
                tracing::warn!(%attempt, round = window.round, %error, "invalid DKG routes");
                return session.abort(tx, board, head, None).await;
            }
        };
        let slots: Vec<_> = round_entries
            .into_iter()
            .filter(|(_, message)| expected.contains(&(message.leaf, message.to)))
            .map(|(entry, message)| (entry.entry_hash, message))
            .collect();
        let mut authenticated: BTreeMap<_, (B256, Arc<Message>)> = BTreeMap::new();
        for (entry_hash, message) in self
            .authenticate(&session, window, slots, io_deadline)
            .await?
        {
            let slot = (message.from, message.to);
            if let Some((first_hash, first)) = authenticated.get(&slot) {
                if first.payload != message.payload {
                    let evidence = Conflict {
                        party: message.from,
                        leaf: session.params.parties[usize::from(message.from - 1)].leaf,
                        first_entry: *first_hash,
                        conflicting_entry: entry_hash,
                    };
                    return session.abort(tx, board, head, Some(evidence)).await;
                }
            } else {
                authenticated.insert(slot, (entry_hash, message));
            }
        }
        if authenticated.len() != expected.len() {
            return self.wait_or_abort(tx, board, &session, window, head).await;
        }
        if state.outgoing().iter().any(|message| {
            authenticated
                .get(&(message.from, message.to))
                .is_none_or(|(_, logged)| logged.as_ref() != message)
        }) {
            return session.abort(tx, board, head, None).await;
        }
        let inbox = authenticated
            .into_values()
            .map(|(_, message)| message)
            .filter(|message| message.to == BROADCAST || message.to == session.binding.party)
            .map(Arc::unwrap_or_clone)
            .collect();
        let (state, advanced, dependency_error) = self.advance(state, inbox).await?;
        if let Err(error) = advanced {
            tracing::warn!(%attempt, round = window.round, %error, "DKG advance failed");
            return if dependency_error {
                self.wait_or_abort(tx, board, &session, window, head).await
            } else {
                session.abort(tx, board, head, None).await
            };
        }
        if !board.lock_dkg_head(tx, head).await? {
            return Ok(Step::Continue);
        }
        self.save(tx, &session.binding, &state).await?;
        self.round_fetches.lock().await.remove(&attempt);
        board
            .record_dkg_round(tx, TransitionAction::CloseDkgRound, window.round)
            .await?;
        if let Some(next) = state.current_round() {
            session.open(tx, board, next).await?;
            Ok(Step::Continue)
        } else {
            sqlx::query("UPDATE dkg_session SET round_deadline = NULL, updated_at = now() WHERE attempt_id = $1")
                .bind(Uuid::from(attempt))
                .execute(tx)
                .await
                .map_err(ApiError::internal)?;
            Ok(Step::Continue)
        }
    }

    fn expired(&self, window: RoundWindow) -> Result<bool, ApiError> {
        Ok(u64::try_from((self.clock)()).map_err(ApiError::internal)? > window.deadline)
    }

    async fn wait_or_abort(
        &self,
        tx: &mut PgConnection,
        board: &DbBoard,
        session: &Session,
        window: RoundWindow,
        head: B256,
    ) -> Result<Step, ApiError> {
        if self.expired(window)? {
            session.abort(tx, board, head, None).await
        } else {
            Ok(Step::Wait)
        }
    }

    async fn save(
        &self,
        tx: &mut PgConnection,
        binding: &Binding,
        state: &State,
    ) -> Result<(), ApiError> {
        let snapshot = Zeroizing::new(serde_json::to_vec(state).map_err(ApiError::internal)?);
        self.secrets
            .save_round_snapshot(tx, binding, &snapshot)
            .await
    }

    async fn advance(
        &self,
        mut state: State,
        inbox: Vec<Message>,
    ) -> Result<(State, Result<dkg::Round, dkg::Error>, bool), ApiError> {
        let signer = self.signer.clone();
        let backend = self.backend.clone();
        let artifacts = self.artifacts.clone();
        let handle = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            let dependency_error = Cell::new(false);
            let sign = |digest| {
                signer.sign_hash(digest).map_or_else(
                    |_| {
                        dependency_error.set(true);
                        Vec::new()
                    },
                    |sig| sig.to_vec(),
                )
            };
            let publish = |bytes: &[u8]| {
                handle.block_on(async {
                    artifacts::upload(&*artifacts, Arc::from(bytes))
                        .await
                        .map_err(|_| {
                            dependency_error.set(true);
                            dkg::Error::Artifact
                        })
                })
            };
            let result =
                dkg::dkg_round_with_publisher(&mut state, &*backend, &inbox, &sign, &publish);
            (state, result, dependency_error.get())
        })
        .await
        .map_err(ApiError::internal)
    }

    async fn prepare_outgoing(
        &self,
        session: &Session,
        message: &Message,
        deadline: Instant,
    ) -> Option<DkgMessage> {
        if session.storage_strategy == 3 && Instant::now() >= deadline {
            return None;
        }
        timeout_at(deadline, self.board_message(session, message))
            .await
            .ok()?
            .ok()
    }

    async fn board_message(
        &self,
        session: &Session,
        message: &Message,
    ) -> Result<DkgMessage, ApiError> {
        let bytes = message.board_payload();
        let mut data = blob(session.storage_strategy, &bytes);
        let payload = if data.strategy == 3 {
            data.uri = artifacts::upload(&*self.artifacts, bytes.into()).await?;
            Bytes::new()
        } else {
            bytes.into()
        };
        Ok(DkgMessage {
            sessionId: message.session_id,
            round: message.round,
            leaf: B256::ZERO,
            to: message.to,
            data,
            payload,
        })
    }

    /// Fetches within one round I/O budget and authenticates off the executor, including slots
    /// for other recipients. Later ticks reuse authenticated slots from the same signed window
    /// and give untried slots priority ([DF-05], [DF-06], [KG-10], [KG-12]).
    async fn authenticate(
        &self,
        session: &Session,
        window: RoundWindow,
        entries: Vec<(B256, DkgMessage)>,
        io_deadline: Instant,
    ) -> Result<Vec<(B256, Arc<Message>)>, ApiError> {
        let attempt = session.binding.attempt;
        let mut fetched = {
            let mut active = self.round_fetches.lock().await;
            let previous = active.remove(&attempt);
            let now = u64::try_from((self.clock)()).map_err(ApiError::internal)?;
            active.retain(|_, round| round.window.deadline >= now);
            previous
                .filter(|progress| progress.window == window)
                .map_or_else(BTreeMap::new, |progress| progress.entries)
        };
        let order: Vec<_> = entries.iter().map(|(hash, _)| *hash).collect();
        let mut pending = entries
            .into_iter()
            .filter(|(hash, _)| fetched.get(hash).is_none_or(|slot| slot.verified.is_none()))
            .collect::<Vec<_>>();
        pending.sort_by_key(|(hash, _)| fetched.get(hash).map(|slot| slot.tried_at));
        let batch = stream::iter(pending)
            .map(|(hash, entry)| async move {
                let tried_at = Instant::now();
                if entry.data.strategy == 3 && tried_at >= io_deadline {
                    return None;
                }
                let bytes = self.round_message_bytes(session, &entry, io_deadline).await;
                Some((hash, entry, tried_at, bytes))
            })
            .buffer_unordered(ROUND_IO_CONCURRENCY)
            .filter_map(std::future::ready)
            .collect::<Vec<_>>()
            .await;
        let params = session.params.clone();
        let backend = self.backend.clone();
        let fetched = tokio::task::spawn_blocking(move || {
            let verifier = BoardMessages::new(&params, window.round).map_err(ApiError::internal)?;
            for (hash, entry, tried_at, bytes) in batch {
                let verified = bytes
                    .and_then(|bytes| verifier.verify(&*backend, &entry, &bytes).ok())
                    .map(Arc::new);
                fetched.insert(hash, FetchedSlot { tried_at, verified });
            }
            Ok::<_, ApiError>(fetched)
        })
        .await
        .map_err(ApiError::internal)??;
        // Use signed entry order for equivocation evidence, independent of fetch completion order.
        let verified = order
            .into_iter()
            .filter_map(|hash| Some((hash, fetched.get(&hash)?.verified.clone()?)))
            .collect();
        if session.storage_strategy == 3 && !self.expired(window)? {
            self.round_fetches.lock().await.insert(
                attempt,
                RoundFetches {
                    window,
                    entries: fetched,
                },
            );
        }
        Ok(verified)
    }

    async fn round_message_bytes(
        &self,
        session: &Session,
        entry: &DkgMessage,
        io_deadline: Instant,
    ) -> Option<Bytes> {
        let limit = dkg::board_payload_limit(self.backend.payload_limit(
            entry.round,
            entry.to,
            &session.params,
        ));
        if entry.data.strategy != session.storage_strategy
            || entry.data.size > limit as u64
            || entry.payload.len() > limit
        {
            return None;
        }
        if entry.data.strategy == 3 && entry.payload.is_empty() {
            let fetch = artifacts::fetch(&*self.artifacts, &entry.data, limit as u64);
            timeout_at(io_deadline, fetch).await.ok()?.ok()
        } else if entry.data.strategy != 3 && entry.data.uri.is_empty() {
            Some(entry.payload.clone())
        } else {
            None
        }
    }
}

fn round_entries(
    log: &[BoardEntry],
    window: RoundWindow,
) -> Result<Vec<(&BoardEntry, DkgMessage)>, ApiError> {
    let open = log
        .iter()
        .rposition(|entry| {
            entry.kind == u8::from(BoardEntryKind::Transition)
                && Transition::abi_decode(&entry.payload)
                    .is_ok_and(|t| t.action == u8::from(TransitionAction::OpenDkgRound))
        })
        .ok_or_else(|| internal("signed opening of DKG round is missing"))?;
    let mut messages = Vec::new();
    for entry in &log[open + 1..] {
        if entry.kind == u8::from(BoardEntryKind::DkgMessage)
            && (window.opened_at..=window.deadline).contains(&entry.timestamp)
        {
            let message =
                DkgMessage::abi_decode_validate(&entry.payload).map_err(ApiError::internal)?;
            if message.round == window.round {
                messages.push((entry, message));
            }
        }
    }
    Ok(messages)
}

impl Session {
    fn from_board(
        board: &DbBoard,
        attempt: AttemptId,
        config: &Configuration,
        ballot: Value,
    ) -> Result<Self, ApiError> {
        let ballot: SingleChoice = serde_json::from_value(ballot).map_err(ApiError::internal)?;
        let tfhe = TfheParams::from_id(&config.config.tfheParams).map_err(ApiError::internal)?;
        if config.config.tfheVersion != TFHE_VERSION {
            return Err(internal("the attempt's frozen TFHE version is unavailable"));
        }
        let shape = ballot.shape();
        let capacity = crs_max_bits(tfhe, &shape).map_err(ApiError::internal)?;
        let ballot = BallotParams::SingleChoice(ballot);
        if config.config.ballotTypeId != ballot.id()
            || !config.config.ballotParams.matches(&ballot.param_bytes())
        {
            return Err(internal(
                "frozen ballot parameters do not match the signed configuration",
            ));
        }
        let session = session_id(board.chain_id(), board.address());
        let party = u16::try_from(config.parties.len()).map_err(ApiError::internal)?;
        let params = Params::from_config(
            session,
            &config.config,
            config.parties.clone(),
            config.t,
            u32::try_from(capacity).map_err(ApiError::internal)?,
        );
        Ok(Self {
            binding: Binding {
                attempt,
                session,
                party,
                backend: params.backend_id.clone(),
            },
            params,
            shape,
            storage_strategy: config.config.storageStrategy,
            duration: config.config.deadlines.dkgRoundSecs,
        })
    }

    fn slots(
        &self,
        backend: &dyn Backend,
        round: u16,
    ) -> Result<BTreeSet<(B256, u16)>, dkg::Error> {
        let mut expected = BTreeSet::new();
        for from in 1..=self.binding.party {
            let leaf = self.params.parties[usize::from(from - 1)].leaf;
            for to in dkg::round_recipients(&self.params, backend, round, from)? {
                expected.insert((leaf, to));
            }
        }
        Ok(expected)
    }

    async fn open(
        &self,
        tx: &mut PgConnection,
        board: &DbBoard,
        round: u16,
    ) -> Result<(), ApiError> {
        let opened = board
            .record_dkg_round(tx, TransitionAction::OpenDkgRound, round)
            .await?;
        let deadline = i64::try_from(opened)
            .map_err(ApiError::internal)?
            .checked_add(i64::from(self.duration))
            .ok_or_else(|| internal("DKG deadline overflow"))?;
        let id = Uuid::from(self.binding.attempt);
        let updated = sqlx::query(
            "INSERT INTO dkg_session (id, attempt_id, session_id, backend, round, round_deadline, status, created_at)
             VALUES ($1, $2, $3, $4, $5, to_timestamp($6), 'open', to_timestamp($7))
             ON CONFLICT (attempt_id) DO UPDATE SET round = excluded.round,
                 round_deadline = excluded.round_deadline, updated_at = now()
             WHERE dkg_session.session_id = excluded.session_id AND dkg_session.backend = excluded.backend
               AND dkg_session.status = 'open'",
        )
        .bind(Uuid::now_v7())
        .bind(id)
        .bind(self.binding.session.as_slice())
        .bind(&self.binding.backend)
        .bind(i32::from(round))
        .bind(deadline)
        .bind(i64::try_from(opened).map_err(ApiError::internal)?)
        .execute(tx)
        .await
        .map_err(ApiError::internal)?;
        if updated.rows_affected() != 1 {
            return Err(internal(
                "the DKG session mirror does not match the signed board",
            ));
        }
        Ok(())
    }

    async fn abort(
        &self,
        tx: &mut PgConnection,
        board: &DbBoard,
        head: B256,
        evidence: Option<Conflict>,
    ) -> Result<Step, ApiError> {
        if !board.lock_dkg_head(tx, head).await? {
            return Ok(Step::Continue);
        }
        let id = Uuid::from(self.binding.attempt);
        let evidence = evidence
            .map(serde_json::to_value)
            .transpose()
            .map_err(ApiError::internal)?;
        let reference = match &evidence {
            Some(evidence) => blob(
                inline_strategy(self.storage_strategy),
                &serde_json::to_vec(evidence).map_err(ApiError::internal)?,
            ),
            None => BlobRef::default(),
        };
        board.abort_dkg(tx, DKG_ABORTED.into(), reference).await?;
        if let Some(evidence) = evidence {
            sqlx::query(
                "UPDATE dkg_session SET blame = $2 WHERE attempt_id = $1 AND status = 'open'",
            )
            .bind(id)
            .bind(evidence)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::internal)?;
        }
        transitions::record(
            tx,
            id,
            AttemptState::Starting,
            AttemptState::Failed,
            Actor::Core,
            Some(DKG_ABORTED),
            Some(DKG_ABORTED),
        )
        .await?;
        Ok(Step::Changed)
    }
}
