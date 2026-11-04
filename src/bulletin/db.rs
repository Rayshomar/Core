//! The no-chain board (BA-10, data formats §6): a hash-chained log of `board_entry` rows, each
//! signed with Core's operator key, development and tests only.
//!
//! **Proposed** (until `src/Design.md` §7 states them, #35):
//! - `seq` counts from 0 per attempt without gaps, also under concurrent appends: each append is
//!   one transaction holding a transaction-level advisory lock on the attempt; `created_at` is the
//!   entry's `timestamp`, Core's clock in whole seconds; `kind` holds the snake_case name of its
//!   `BoardEntryKind` (`configuration`, `dkg_message`, `transition`, …).
//! - `signature` is the operator's EIP-191 signature over `entry_hash`; `submitter_signature` is
//!   the authority's signature exactly as submitted, NULL for Core's own entries ([DF-13]).
//! - The phase and the party list are derived from the board's own log, never from
//!   `election_attempt`, so the DB stays rebuildable from the board (P2).
//! - The configuration entry always has `testElection = true` ([DF-15]).
//! - Event streams read the log by `seq`; an append wakes the streams of the same `DbBoard` (and
//!   its clones) at once, and every stream also re-reads the log each [`POLL`].
//! - A DKG message is a duplicate when the log has one with the same `(round, leaf, to)`, read
//!   from the payload bytes ([`DKG_KEY`]), never from the signature ([DF-22]).
//! - A served page ([`DbBoard::page`]) holds entries up to the head read first, so the head and
//!   the entries agree under concurrent appends.

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::SolValue;
use futures_util::stream::{self, BoxStream};
use protocol::board::{
    Attestation, BallotSubmission, BallotVerification, BoardEntry, CipherTally, Configuration,
    DkgMessage, Eligibility, PartialDecryption, PublishedKeys, Transition, TransitionAction,
    verify_submitter,
};
use protocol::encoding::{
    BlobRef, BoardEntryKind, ElectionConfig, Party, board_entry_hash, session_id,
};
use protocol::ids::AttemptId;
use sqlx::{PgConnection, PgPool};
use tokio::sync::watch;
use uuid::Uuid;

use super::{
    BoardError, BoardEvent, BoardResult, BulletinBoard, Cursor, Phase, Receipt, Submitter,
};
use crate::clock::{Clock, system_clock};
use crate::secrets::{BoxFuture, OperatorSigner};

/// How often an event stream re-reads the log without a wake-up: appends through another
/// `DbBoard` of the attempt, or by another Core-API instance.
const POLL: Duration = Duration::from_secs(1);

/// How many entries an event stream reads at once.
const PAGE: i64 = 256;

/// Where `abi.encode(DkgMessage)` holds `round`, `leaf` and `to`: after the tuple's offset word and
/// `sessionId`, one 32-byte word each.
const DKG_KEY: std::ops::Range<usize> = 64..160;

/// The stored `kind` of each entry kind (Proposed).
const KINDS: [(BoardEntryKind, &str); 9] = [
    (BoardEntryKind::Configuration, "configuration"),
    (BoardEntryKind::Ballot, "ballot"),
    (BoardEntryKind::BallotVerification, "ballot_verification"),
    (BoardEntryKind::DkgMessage, "dkg_message"),
    (BoardEntryKind::CipherTally, "cipher_tally"),
    (BoardEntryKind::TallyAttestation, "tally_attestation"),
    (BoardEntryKind::PartialDecryption, "partial_decryption"),
    (BoardEntryKind::Result, "result"),
    (BoardEntryKind::Transition, "transition"),
];

fn kind_name(kind: BoardEntryKind) -> &'static str {
    KINDS
        .iter()
        .find(|(k, _)| *k == kind)
        .map_or("", |(_, n)| n)
}

fn kind_code(name: &str) -> Option<u8> {
    KINDS
        .iter()
        .find(|(_, n)| *n == name)
        .map(|(k, _)| u8::from(*k))
}

fn internal(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> BoardError {
    BoardError::Internal(e.into())
}

/// The no-chain board of one attempt.
#[derive(Clone)]
pub struct DbBoard {
    pool: PgPool,
    signer: Arc<dyn OperatorSigner>,
    attempt: AttemptId,
    /// Bumped after every committed append, to wake this board's event streams.
    appended: Arc<watch::Sender<()>>,
    /// The entries' `timestamp`.
    clock: Clock,
}

impl fmt::Debug for DbBoard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbBoard")
            .field("attempt", &self.attempt)
            .finish_non_exhaustive()
    }
}

/// What the guards of an append need, derived from the log.
struct State {
    phase: Phase,
    keys_published: bool,
    /// The configuration entry's party list.
    parties: Vec<Party>,
    /// `seq` and `entry_hash` of the last entry.
    head: Option<(u64, B256)>,
    /// The [`DKG_KEY`] bytes of every DKG message.
    dkg_keys: HashSet<Vec<u8>>,
}

/// `seq` and `entry_hash` of the last entry of `attempt`'s log.
async fn head(conn: &mut PgConnection, attempt: Uuid) -> BoardResult<Option<(u64, B256)>> {
    let head: Option<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT seq, entry_hash FROM board_entry WHERE attempt_id = $1
         ORDER BY seq DESC LIMIT 1",
    )
    .bind(attempt)
    .fetch_optional(&mut *conn)
    .await
    .map_err(internal)?;
    head.map(|(seq, hash)| {
        Ok((
            u64::try_from(seq).map_err(internal)?,
            B256::try_from(&hash[..]).map_err(internal)?,
        ))
    })
    .transpose()
}

/// At most `limit` entries of `attempt`'s log from `from_seq` on (all with `None`).
async fn entries(
    pool: &PgPool,
    attempt: Uuid,
    from_seq: u64,
    limit: Option<i64>,
) -> BoardResult<Vec<BoardEntry>> {
    type Row = (
        i64,
        Vec<u8>,
        String,
        Vec<u8>,
        i64,
        Vec<u8>,
        Vec<u8>,
        Option<Vec<u8>>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT seq, prev_hash, kind, payload, extract(epoch FROM created_at)::bigint,
                entry_hash, signature, submitter_signature
         FROM board_entry WHERE attempt_id = $1 AND seq >= $2 ORDER BY seq LIMIT $3",
    )
    .bind(attempt)
    .bind(i64::try_from(from_seq).unwrap_or(i64::MAX))
    .bind(limit)
    .fetch_all(pool)
    .await
    .map_err(internal)?;
    rows.into_iter()
        .map(|(seq, prev, kind, payload, ts, hash, sig, submitter)| {
            Ok(BoardEntry {
                seq: u64::try_from(seq).map_err(internal)?,
                prev_hash: B256::try_from(&prev[..]).map_err(internal)?,
                kind: kind_code(&kind).ok_or_else(|| internal("unknown board entry kind"))?,
                payload: payload.into(),
                timestamp: u64::try_from(ts).map_err(internal)?,
                entry_hash: B256::try_from(&hash[..]).map_err(internal)?,
                signature: sig.into(),
                submitter_signature: submitter.map(Bytes::from),
            })
        })
        .collect()
}

/// A page of an attempt's served log ([DF-14]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogPage {
    /// `coreOperator` of the configuration entry, which signs every entry; `None` while the log
    /// is empty.
    pub operator: Option<Address>,
    /// `seq` and `entry_hash` of the last entry; `None` while the log is empty.
    pub head: Option<(u64, B256)>,
    /// The entries, in order, none after `head`.
    pub entries: Vec<BoardEntry>,
}

impl State {
    /// Reads the state of `attempt`'s log: its configuration and transitions, its DKG message
    /// keys and its head.
    async fn read(conn: &mut PgConnection, attempt: Uuid) -> BoardResult<Self> {
        let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(
            "SELECT kind, payload FROM board_entry
             WHERE attempt_id = $1 AND kind IN ('configuration', 'transition') ORDER BY seq",
        )
        .bind(attempt)
        .fetch_all(&mut *conn)
        .await
        .map_err(internal)?;
        let dkg_keys: Vec<(Vec<u8>,)> = sqlx::query_as(
            "SELECT substring(payload FROM $2 FOR $3) FROM board_entry
             WHERE attempt_id = $1 AND kind = 'dkg_message'",
        )
        .bind(attempt)
        .bind(DKG_KEY.start as i32 + 1)
        .bind(DKG_KEY.len() as i32)
        .fetch_all(&mut *conn)
        .await
        .map_err(internal)?;

        let mut state = Self {
            phase: Phase::Uninitialized,
            keys_published: false,
            parties: Vec::new(),
            head: head(conn, attempt).await?,
            dkg_keys: dkg_keys.into_iter().map(|(k,)| k).collect(),
        };
        for (kind, payload) in rows {
            if kind == kind_name(BoardEntryKind::Configuration) {
                state.parties = Configuration::abi_decode(&payload)
                    .map_err(internal)?
                    .parties;
                state.phase = Phase::Locked;
                continue;
            }
            let action = Transition::abi_decode(&payload).map_err(internal)?.action;
            match TransitionAction::try_from(action).map_err(internal)? {
                TransitionAction::PublishKeys => state.keys_published = true,
                TransitionAction::Unlock => state.phase = Phase::Open,
                TransitionAction::Stop | TransitionAction::Close => state.phase = Phase::Closed,
                TransitionAction::Cancel => state.phase = Phase::Cancelled,
                TransitionAction::Abort | TransitionAction::Fail => state.phase = Phase::Failed,
                TransitionAction::PartialVerification => {}
            }
        }
        Ok(state)
    }

    /// Refuses the call unless the phase is one of `allowed`.
    fn expect(&self, allowed: &[Phase]) -> BoardResult<()> {
        if allowed.contains(&self.phase) {
            Ok(())
        } else {
            Err(BoardError::WrongPhase(self.phase))
        }
    }
}

impl DbBoard {
    /// The board of `attempt`, signing with `signer`, on the system clock.
    pub fn new(pool: PgPool, signer: Arc<dyn OperatorSigner>, attempt: AttemptId) -> Self {
        Self::with_clock(pool, signer, attempt, system_clock())
    }

    /// The board of `attempt`, signing with `signer`, its entries' timestamps from `clock`.
    pub fn with_clock(
        pool: PgPool,
        signer: Arc<dyn OperatorSigner>,
        attempt: AttemptId,
        clock: Clock,
    ) -> Self {
        Self {
            pool,
            signer,
            attempt,
            appended: Arc::new(watch::Sender::new(())),
            clock,
        }
    }

    fn id(&self) -> Uuid {
        self.attempt.into()
    }

    /// The attempt's log from `from_seq` on, in order, with both signatures ([DF-14]).
    pub async fn log(&self, from_seq: u64) -> BoardResult<Vec<BoardEntry>> {
        entries(&self.pool, self.id(), from_seq, None).await
    }

    /// At most `limit` entries of `attempt`'s log from `from_seq` on, with its operator and head
    /// ([DF-14]); reads only, so it needs no signer.
    pub async fn page(
        pool: &PgPool,
        attempt: AttemptId,
        from_seq: u64,
        limit: u32,
    ) -> BoardResult<LogPage> {
        let attempt = Uuid::from(attempt);
        let mut conn = pool.acquire().await.map_err(internal)?;
        let head = head(&mut conn, attempt).await?;
        let Some((last, _)) = head else {
            return Ok(LogPage {
                operator: None,
                head,
                entries: Vec::new(),
            });
        };
        let operator = match entries(pool, attempt, 0, Some(1)).await?.first() {
            Some(e) => Some(Configuration::abi_decode(&e.payload).map_err(internal)?),
            None => None,
        }
        .map(|c| c.config.coreOperator);
        // Nothing after the head read above, so the page and the head agree.
        let limit = i64::from(limit)
            .min(i64::try_from(last.saturating_add(1).saturating_sub(from_seq)).map_err(internal)?);
        Ok(LogPage {
            operator,
            head,
            entries: entries(pool, attempt, from_seq, Some(limit)).await?,
        })
    }

    /// Appends one entry if `guard` accepts the log's state: one transaction, serialized per
    /// attempt, so a refusal appends nothing and `seq` has no gaps.
    async fn append(
        &self,
        kind: BoardEntryKind,
        payload: Vec<u8>,
        submitter_signature: Option<Bytes>,
        guard: impl FnOnce(&State) -> BoardResult<()> + Send,
    ) -> BoardResult<Receipt> {
        let mut tx = self.pool.begin().await.map_err(internal)?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))")
            .bind(self.id())
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        let state = State::read(&mut tx, self.id()).await?;
        guard(&state)?;

        let (seq, prev_hash) = state.head.map_or((0, B256::ZERO), |(s, h)| (s + 1, h));
        let timestamp = u64::try_from((self.clock)()).map_err(internal)?;
        let entry_hash = board_entry_hash(seq, prev_hash, kind.into(), &payload, timestamp);
        let signature = self.signer.sign_eip191(entry_hash).map_err(internal)?;
        sqlx::query(
            "INSERT INTO board_entry (attempt_id, seq, prev_hash, kind, payload, created_at,
                                      entry_hash, signature, submitter_signature)
             VALUES ($1, $2, $3, $4, $5, to_timestamp($6), $7, $8, $9)",
        )
        .bind(self.id())
        .bind(i64::try_from(seq).map_err(internal)?)
        .bind(prev_hash.as_slice())
        .bind(kind_name(kind))
        .bind(&payload)
        .bind(i64::try_from(timestamp).map_err(internal)?)
        .bind(entry_hash.as_slice())
        .bind(&signature[..])
        .bind(submitter_signature.map(|s| s.to_vec()))
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        self.appended.send_modify(|_| ());

        Ok(Receipt {
            seq,
            entry_hash,
            // The new entry is the head when the receipt is issued.
            head_hash: entry_hash,
            signature: signature.to_vec().into(),
        })
    }

    /// Appends the transition `action` if `guard` accepts the log's state.
    fn transition(
        &self,
        action: TransitionAction,
        reason: String,
        data: Vec<u8>,
        guard: impl FnOnce(&State) -> BoardResult<()> + Send + 'static,
    ) -> BoxFuture<'_, BoardResult<Receipt>> {
        let payload = Transition {
            action: action.into(),
            reason,
            data: data.into(),
        }
        .abi_encode();
        Box::pin(self.append(BoardEntryKind::Transition, payload, None, guard))
    }

    /// shortcut: only the phase guard, so the phase tests of `tests/board_suite` run over every
    /// operation; #146–#148 replace each call with the operation's rules.
    fn not_built(&self, allowed: &'static [Phase]) -> BoxFuture<'_, BoardResult<Receipt>> {
        Box::pin(async move {
            let phase = self.phase().await?;
            Err(if allowed.contains(&phase) {
                BoardError::NotImplemented
            } else {
                BoardError::WrongPhase(phase)
            })
        })
    }
}

/// The event an entry carries.
fn event(entry: &BoardEntry) -> BoardResult<BoardEvent> {
    let payload = &entry.payload[..];
    match BoardEntryKind::try_from(entry.kind) {
        Ok(BoardEntryKind::Configuration) => Configuration::abi_decode(payload)
            .map(|c| BoardEvent::Configured(Box::new(c)))
            .map_err(internal),
        Ok(BoardEntryKind::DkgMessage) => DkgMessage::abi_decode(payload)
            .map(BoardEvent::DkgMessage)
            .map_err(internal),
        Ok(BoardEntryKind::Transition) => Transition::abi_decode(payload)
            .map(BoardEvent::Transition)
            .map_err(internal),
        _ => Err(internal("board entry kind without an event in this slice")),
    }
}

impl BulletinBoard for DbBoard {
    fn chain_id(&self) -> U256 {
        U256::ZERO
    }

    fn address(&self) -> Address {
        self.attempt.board_id()
    }

    fn phase(&self) -> BoxFuture<'_, BoardResult<Phase>> {
        Box::pin(async move {
            let mut conn = self.pool.acquire().await.map_err(internal)?;
            Ok(State::read(&mut conn, self.id()).await?.phase)
        })
    }

    fn initialize(
        &self,
        config: ElectionConfig,
        parties: Vec<Party>,
        t: u8,
        eligibility: Eligibility,
    ) -> BoxFuture<'_, BoardResult<Receipt>> {
        let operator = self.signer.address();
        let core_last = parties.last().is_some_and(|p| p.leaf.is_zero());
        let threshold = (2..=parties.len()).contains(&usize::from(t));
        let own_operator = config.coreOperator == operator;
        let payload = Configuration {
            config,
            parties,
            t,
            eligibility,
            testElection: true,
        }
        .abi_encode();
        Box::pin(
            self.append(BoardEntryKind::Configuration, payload, None, move |s| {
                s.expect(&[Phase::Uninitialized])?;
                if !core_last {
                    return Err(BoardError::InvalidPayload("Core-API is not the last party"));
                }
                if !threshold {
                    return Err(BoardError::InvalidPayload("t is not in 2..=n"));
                }
                if !own_operator {
                    return Err(BoardError::InvalidPayload(
                        "coreOperator is not this operator",
                    ));
                }
                Ok(())
            }),
        )
    }

    fn post_dkg_message(
        &self,
        message: DkgMessage,
        submitter: Submitter,
    ) -> BoxFuture<'_, BoardResult<Receipt>> {
        let payload = message.abi_encode();
        let own_session = session_id(self.chain_id(), self.address());
        let submitter_signature = match &submitter {
            Submitter::Operator => None,
            Submitter::Party { signature } => Some(signature.clone()),
        };
        let checked = payload.clone();
        Box::pin(self.append(
            BoardEntryKind::DkgMessage,
            payload,
            submitter_signature,
            move |s| {
                s.expect(&[Phase::Locked])?;
                if message.sessionId != own_session {
                    return Err(BoardError::InvalidPayload("session_id of another board"));
                }
                match submitter {
                    // Core-API's own message: leaf zero, and only through this path ([SM-32]).
                    Submitter::Operator if message.leaf.is_zero() => {}
                    Submitter::Operator => return Err(BoardError::NotAParty),
                    Submitter::Party { signature } => {
                        let party = s
                            .parties
                            .iter()
                            .find(|p| !message.leaf.is_zero() && p.leaf == message.leaf)
                            .ok_or(BoardError::NotAParty)?;
                        if !verify_submitter(party, &checked, &signature) {
                            return Err(BoardError::InvalidSignature);
                        }
                    }
                }
                // Checked after the sender, so only a party learns what the log holds.
                if s.dkg_keys.contains(&checked[DKG_KEY]) {
                    return Err(BoardError::Duplicate);
                }
                Ok(())
            },
        ))
    }

    fn publish_keys(&self, keys: PublishedKeys) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.transition(
            TransitionAction::PublishKeys,
            String::new(),
            keys.abi_encode(),
            |s| s.expect(&[Phase::Locked]),
        )
    }

    fn unlock(&self) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.transition(TransitionAction::Unlock, String::new(), Vec::new(), |s| {
            s.expect(&[Phase::Locked])?;
            if s.keys_published {
                Ok(())
            } else {
                Err(BoardError::WrongPhase(s.phase))
            }
        })
    }

    fn stop(&self) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.transition(TransitionAction::Stop, String::new(), Vec::new(), |s| {
            s.expect(&[Phase::Open])
        })
    }

    fn close(&self) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.transition(TransitionAction::Close, String::new(), Vec::new(), |s| {
            s.expect(&[Phase::Open])
        })
    }

    fn cancel(&self) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.transition(TransitionAction::Cancel, String::new(), Vec::new(), |s| {
            s.expect(&[Phase::Locked, Phase::Open])
        })
    }

    fn abort(&self, reason: String, blame: BlobRef) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.transition(TransitionAction::Abort, reason, blame.abi_encode(), |s| {
            s.expect(&[Phase::Locked])
        })
    }

    fn fail(&self, reason: String) -> BoxFuture<'_, BoardResult<Receipt>> {
        // shortcut: only the phases; the deadline and partial conditions come with #38.
        self.transition(TransitionAction::Fail, reason, Vec::new(), |s| {
            s.expect(&[Phase::Closed, Phase::Tallying])
        })
    }

    fn submit_ballot(&self, _: BallotSubmission) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.not_built(&[Phase::Open])
    }

    fn post_verification(&self, _: BallotVerification) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.not_built(&[Phase::Open, Phase::Closed])
    }

    fn post_tally(&self, _: CipherTally) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.not_built(&[Phase::Closed])
    }

    fn attest(&self, _: Attestation, _: Bytes) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.not_built(&[Phase::Tallying])
    }

    fn post_partial(
        &self,
        _: PartialDecryption,
        _: Submitter,
    ) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.not_built(&[Phase::Tallying])
    }

    fn post_partial_verification(&self, _: B256, _: bool) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.not_built(&[Phase::Tallying])
    }

    fn post_result(&self, _: Bytes) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.not_built(&[Phase::Tallying])
    }

    fn events(&self, from: Option<Cursor>) -> BoxStream<'_, BoardResult<(Cursor, BoardEvent)>> {
        // A cursor is the big-endian `seq` of the last event delivered.
        let next = match from {
            None => Some(0),
            Some(c) => <[u8; 8]>::try_from(c.as_bytes())
                .ok()
                .and_then(|b| u64::from_be_bytes(b).checked_add(1)),
        };
        let Some(next) = next else {
            return Box::pin(stream::once(async {
                Err(BoardError::InvalidPayload("cursor"))
            }));
        };
        let start = (
            next,
            VecDeque::<BoardEntry>::new(),
            self.appended.subscribe(),
            false,
        );
        Box::pin(stream::unfold(
            start,
            move |(mut next, mut buffer, mut woken, mut wait)| async move {
                loop {
                    if let Some(entry) = buffer.pop_front() {
                        let cursor = Cursor::from_bytes(entry.seq.to_be_bytes().to_vec());
                        let item = event(&entry).map(|e| (cursor, e));
                        return Some((item, (next, buffer, woken, false)));
                    }
                    if wait {
                        tokio::select! {
                            _ = woken.changed() => {}
                            _ = tokio::time::sleep(POLL) => {}
                        }
                    }
                    // Marked seen before the read, so an append after it still wakes the wait.
                    woken.borrow_and_update();
                    match entries(&self.pool, self.id(), next, Some(PAGE)).await {
                        Ok(entries) => {
                            wait = entries.is_empty();
                            if let Some(last) = entries.last() {
                                next = last.seq + 1;
                            }
                            buffer.extend(entries);
                        }
                        Err(e) => return Some((Err(e), (next, buffer, woken, true))),
                    }
                }
            },
        ))
    }
}
