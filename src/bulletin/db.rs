//! The no-chain board (BA-10, data formats §6): a hash-chained log of `board_entry` rows, each
//! signed with Core's operator key, development and tests only.
//!
//! **Proposed** (until `src/Design.md` §7 states them, #35):
//! - `seq` counts from 0 per attempt without gaps, also under concurrent appends: each append is
//!   one transaction holding a transaction-level advisory lock on the attempt; `created_at` is the
//!   entry's `timestamp`, Core's clock in whole seconds; `kind` holds the snake_case name of its
//!   `BoardEntryKind` (`configuration`, `dkg_message`, `transition`, …).
//! - `signature` is the operator's EIP-191 signature over `entry_hash`; `submitter_signature` is
//!   the authority's, voter's or verifier's signature exactly as submitted ([DF-13], [DF-20]).
//! - Phase, configuration, ballot and decryption guards use the board log. Appends project to
//!   the scheduler's mirrors in the same transaction (P2).
//! - The configuration entry always has `testElection = true` ([DF-15]).
//! - Event streams read the log by `seq`; an append wakes the streams of the same `DbBoard` (and
//!   its clones) at once, and every stream also re-reads the log each [`POLL`].
//! - A DKG message is a duplicate when the log has one with the same `(round, leaf, to)`, read
//!   from the payload bytes ([`DKG_KEY`]), never from the signature ([DF-22]).
//! - A served page ([`DbBoard::page`]) holds entries up to the head read first, so the head and
//!   the entries agree under concurrent appends.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::SolValue;
use futures_util::stream::{self, BoxStream};
use protocol::board::{
    Attestation, AttestationSubject, Ballot, BallotSubmission, BallotVerification, BoardEntry,
    CipherTally, Configuration, DkgMessage, ElectionResult, Eligibility, PartialDecryption,
    PartialVerification, PublishedKeys, Transition, TransitionAction, inline_strategy,
    verify_attestation, verify_submitter,
};
use protocol::encoding::{
    BlobRef, BoardEntryKind, ElectionConfig, Party, board_entry_hash, session_id,
};
use protocol::finishing::DEV_PARTIAL_LIMIT;
use protocol::ids::AttemptId;
#[cfg(feature = "insecure-dev")]
use protocol::signature::{eth_signed_message_hash, recover};
use sqlx::{PgConnection, PgPool};
use tokio::sync::watch;
use uuid::{Builder, Uuid};

use super::{
    ATTESTATION_TIMEOUT, BoardError, BoardEvent, BoardResult, BulletinBoard, Cursor,
    INVALID_PARTIALS, Phase, Receipt, Submitter, THRESHOLD_NOT_REACHED, VERIFICATION_TIMEOUT,
};
use crate::clock::{Clock, system_clock};
use crate::secrets::{BoxFuture, OperatorSigner};

mod ballots;
mod dkg;
pub(crate) use dkg::{RoundState, RoundWindow};
#[cfg(feature = "insecure-dev")]
mod finishing;
#[cfg(feature = "insecure-dev")]
pub(crate) use finishing::FinishingInput;
mod tally;
#[cfg(test)]
mod test_support;

/// How often an event stream re-reads the log without a wake-up: appends through another
/// `DbBoard` of the attempt, or by another Core-API instance.
const POLL: Duration = Duration::from_secs(1);

/// How many entries an event stream reads at once.
const PAGE: i64 = 256;

/// The `single` re-voting policy code (`ElectionConfig.sol`).
const SINGLE: u8 = 1;

/// Where `abi.encode(DkgMessage)` holds `round`, `leaf` and `to`: after the tuple's offset word and
/// `sessionId`, one 32-byte word each.
const DKG_KEY: std::ops::Range<usize> = 64..160;

/// The leaf of `abi.encode(PartialDecryption)`, after the tuple offset and `sessionId`.
const PARTIAL_LEAF: std::ops::Range<usize> = 64..96;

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

/// Stable UUIDv7 for entries that create a mirror row, including on replay (P2).
fn mirror_id(entry: &BoardEntry) -> BoardResult<Uuid> {
    let mut random_bytes = [0; 10];
    random_bytes.copy_from_slice(&entry.entry_hash[..10]);
    let millis = entry
        .timestamp
        .checked_mul(1_000)
        .ok_or_else(|| internal("board timestamp overflows milliseconds"))?;
    Ok(Builder::from_unix_timestamp_millis(millis, &random_bytes).into_uuid())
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

struct PostedTally {
    guard: Option<tally::Guard>,
    timestamp: u64,
    #[cfg(feature = "insecure-dev")]
    seq: u64,
}

/// What the guards of an append need, derived from the log.
struct State {
    phase: Phase,
    keys_published: bool,
    rounds: RoundState,
    configuration: Option<Configuration>,
    /// `seq` and `entry_hash` of the last entry.
    head: Option<(u64, B256)>,
    /// The [`DKG_KEY`] bytes of every DKG message.
    dkg_keys: HashSet<Vec<u8>>,
    /// The cipher tally and its post time.
    tally: Option<PostedTally>,
    /// Distinct approved verifiers of the posted tally ([TD-04], [TD-15]).
    tally_attesters: HashSet<Address>,
    /// Set by the attestation that opens the window ([TD-04], [TD-05]).
    decryption_deadline: Option<u64>,
    /// Partials counted by configured party leaf, including Core's zero leaf ([TD-13], [SM-34]).
    partial_parties: HashSet<B256>,
    partial_findings: HashMap<B256, bool>,
    /// Distinct verifiers of results and their counts by attested hash ([SM-22], [SM-23]).
    result_attesters: HashSet<Address>,
    result_attestation_counts: HashMap<B256, usize>,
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
    entries_in(
        &mut *pool.acquire().await.map_err(internal)?,
        attempt,
        from_seq,
        limit,
        None,
    )
    .await
}

async fn entries_through(
    pool: &PgPool,
    attempt: Uuid,
    from_seq: u64,
    through: u64,
    limit: i64,
) -> BoardResult<Vec<BoardEntry>> {
    entries_in(
        &mut *pool.acquire().await.map_err(internal)?,
        attempt,
        from_seq,
        Some(limit),
        Some(i64::try_from(through).map_err(internal)?),
    )
    .await
}

async fn entries_in(
    conn: &mut PgConnection,
    attempt: Uuid,
    from_seq: u64,
    limit: Option<i64>,
    through: Option<i64>,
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
         FROM board_entry WHERE attempt_id = $1 AND seq BETWEEN $2 AND $4
         ORDER BY seq LIMIT $3",
    )
    .bind(attempt)
    .bind(i64::try_from(from_seq).unwrap_or(i64::MAX))
    .bind(limit)
    .bind(through.unwrap_or(i64::MAX))
    .fetch_all(conn)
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
    /// Reads non-ballot guards from the log. Tally windows use the admission metadata on the
    /// immutable entry, so this read never loads the inline count list or cipher tally.
    async fn read(conn: &mut PgConnection, attempt: Uuid) -> BoardResult<Self> {
        let rows: Vec<(String, Vec<u8>, i64, i64)> = sqlx::query_as(
            "SELECT kind, CASE WHEN kind = 'partial_decryption' THEN substring(payload FROM $2 FOR $3)
                               WHEN kind = 'dkg_message' THEN substring(payload FROM $4 FOR $5)
                               WHEN kind = 'cipher_tally' THEN coalesce(tally_guard, ''::bytea)
                               WHEN kind = 'result' THEN ''::bytea
                               ELSE payload END, extract(epoch FROM created_at)::bigint, seq
             FROM board_entry WHERE attempt_id = $1 AND kind IN
                 ('configuration', 'transition', 'dkg_message', 'cipher_tally',
                  'tally_attestation', 'partial_decryption', 'result')
             ORDER BY seq",
        )
        .bind(attempt)
        .bind(PARTIAL_LEAF.start as i32 + 1)
        .bind(PARTIAL_LEAF.len() as i32)
        .bind(DKG_KEY.start as i32 + 1)
        .bind(DKG_KEY.len() as i32)
        .fetch_all(&mut *conn)
        .await
        .map_err(internal)?;

        let mut state = Self {
            phase: Phase::Uninitialized,
            keys_published: false,
            rounds: RoundState::default(),
            configuration: None,
            head: head(conn, attempt).await?,
            dkg_keys: HashSet::new(),
            tally: None,
            tally_attesters: HashSet::new(),
            decryption_deadline: None,
            partial_parties: HashSet::new(),
            partial_findings: HashMap::new(),
            result_attesters: HashSet::new(),
            result_attestation_counts: HashMap::new(),
        };
        for (kind, payload, timestamp, _seq) in rows {
            match kind.as_str() {
                "configuration" => {
                    state.configuration =
                        Some(Configuration::abi_decode(&payload).map_err(internal)?);
                    state.phase = Phase::Locked;
                }
                "transition" => {
                    let transition = Transition::abi_decode(&payload).map_err(internal)?;
                    match TransitionAction::try_from(transition.action).map_err(internal)? {
                        TransitionAction::PublishKeys => state.keys_published = true,
                        TransitionAction::Unlock => state.phase = Phase::Open,
                        TransitionAction::Stop | TransitionAction::Close => {
                            state.phase = Phase::Closed
                        }
                        TransitionAction::Cancel => state.phase = Phase::Cancelled,
                        TransitionAction::Abort | TransitionAction::Fail => {
                            state.phase = Phase::Failed
                        }
                        TransitionAction::PartialVerification => {
                            let finding = PartialVerification::abi_decode(&transition.data)
                                .map_err(internal)?;
                            state.partial_findings.insert(finding.leaf, finding.valid);
                        }
                        action @ (TransitionAction::OpenDkgRound
                        | TransitionAction::CloseDkgRound) => {
                            let duration = state.configuration()?.config.deadlines.dkgRoundSecs;
                            state.rounds.apply(
                                action,
                                &transition.data,
                                u64::try_from(timestamp).map_err(internal)?,
                                duration,
                            )?;
                        }
                    }
                }
                "dkg_message" => {
                    state.dkg_keys.insert(payload);
                }
                "cipher_tally" => {
                    state.tally = Some(PostedTally {
                        guard: tally::Guard::decode(&payload)?,
                        timestamp: u64::try_from(timestamp).map_err(internal)?,
                        #[cfg(feature = "insecure-dev")]
                        seq: u64::try_from(_seq).map_err(internal)?,
                    });
                    state.phase = Phase::Tallying;
                }
                "tally_attestation" => {
                    let attestation = Attestation::abi_decode(&payload).map_err(internal)?;
                    state.record_attestation(
                        attestation,
                        u64::try_from(timestamp).map_err(internal)?,
                    )?;
                }
                "partial_decryption" => {
                    state
                        .partial_parties
                        .insert(B256::try_from(payload.as_slice()).map_err(internal)?);
                }
                "result" => state.phase = Phase::Finished,
                _ => return Err(internal("unexpected kind in board state")),
            }
        }
        Ok(state)
    }

    /// Replays an admitted attestation. Only the *q*-th distinct verifier of a large enough
    /// tally sets the decryption deadline ([TD-04], [TD-05]).
    fn record_attestation(&mut self, attestation: Attestation, timestamp: u64) -> BoardResult<()> {
        match AttestationSubject::try_from(attestation.subject).map_err(internal)? {
            AttestationSubject::Tally if self.tally_attesters.insert(attestation.verifier) => {
                let tally = self.posted_tally()?;
                let config = &self.configuration()?.config;
                let policy = &config.verifierPolicy;
                if self.tally_attesters.len() == usize::from(policy.q)
                    && tally
                        .guard
                        .as_ref()
                        .is_some_and(|guard| guard.count >= policy.minCounted)
                {
                    self.decryption_deadline =
                        Some(timestamp + u64::from(config.deadlines.decryptionWindowSecs));
                }
            }
            AttestationSubject::Result if self.result_attesters.insert(attestation.verifier) => {
                *self
                    .result_attestation_counts
                    .entry(attestation.attestedHash)
                    .or_default() += 1;
            }
            _ => {}
        }
        Ok(())
    }

    fn verification_deadline(&self) -> BoardResult<u64> {
        Ok(verification_deadline(&self.configuration()?.config))
    }

    fn attestation_deadline(&self) -> BoardResult<u64> {
        Ok(self.posted_tally()?.timestamp
            + u64::from(self.configuration()?.config.deadlines.attestationWindowSecs))
    }

    fn result_deadline(&self) -> BoardResult<u64> {
        let decryption_deadline = self.decryption_deadline.ok_or(BoardError::WindowNotOpen)?;
        Ok(
            decryption_deadline
                + u64::from(self.configuration()?.config.deadlines.resultWindowSecs),
        )
    }

    /// The no-chain scheduler and the board use the same accepted entries and deadlines
    /// ([SM-23]). The q-th attestation is selected in log order, even if timestamps move backward.
    fn tally_failure(&self, now: u64) -> BoardResult<Option<&'static str>> {
        if self.phase != Phase::Tallying {
            return Ok(None);
        }
        let Some(decryption_deadline) = self.decryption_deadline else {
            return Ok((now > self.attestation_deadline()?).then_some(ATTESTATION_TIMEOUT));
        };
        if now <= decryption_deadline {
            return Ok(None);
        }

        let configuration = self.configuration()?;
        if self.partial_parties.len() < usize::from(configuration.t) {
            return Ok(Some(THRESHOLD_NOT_REACHED));
        }

        let quorum = usize::from(configuration.config.verifierPolicy.q);
        let attested = self
            .result_attestation_counts
            .values()
            .any(|&count| count >= quorum);
        Ok((now > self.result_deadline()? && !attested).then_some(INVALID_PARTIALS))
    }

    /// A failure requires its own missed deadline and the corresponding condition in the log
    /// ([BS-24], [SM-23]). The partial verification findings do not change either count.
    fn check_failure(&self, reason: &str, now: u64, pending: bool) -> BoardResult<()> {
        self.expect(&[Phase::Closed, Phase::Tallying])?;
        let allowed = if self.phase == Phase::Closed && reason == VERIFICATION_TIMEOUT {
            now > self.verification_deadline()? && pending
        } else {
            self.tally_failure(now)? == Some(reason)
        };
        if allowed {
            Ok(())
        } else {
            Err(BoardError::FailNotAllowed)
        }
    }

    fn posted_tally(&self) -> BoardResult<&PostedTally> {
        self.tally
            .as_ref()
            .ok_or_else(|| internal("posted tally missing from board log"))
    }

    fn configuration(&self) -> BoardResult<&Configuration> {
        self.configuration
            .as_ref()
            .ok_or_else(|| internal("board configuration missing"))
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

    /// Reads and authenticates the ballot against the genesis entry without taking the append
    /// lock. The append rechecks the guards against the board's state and clock.
    #[cfg(feature = "insecure-dev")]
    pub(crate) async fn precheck_ballot(
        &self,
        submission: &BallotSubmission,
    ) -> BoardResult<(Configuration, Ballot)> {
        let config = self.signed_configuration().await?;
        let ballot = ballots::authenticate(self.address(), &config, submission)?;
        let timestamp = u64::try_from((self.clock)()).map_err(internal)?;
        Self::check_ballot_window(&config.config, timestamp)?;
        ballots::preflight(
            &self.pool,
            self.id(),
            ballot.leaf,
            config.config.maxBallotsPerLeaf,
        )
        .await?;
        Ok((config, ballot))
    }

    #[cfg(feature = "insecure-dev")]
    async fn signed_configuration(&self) -> BoardResult<Configuration> {
        let mut genesis = entries_through(&self.pool, self.id(), 0, 0, 1).await?;
        let entry = genesis
            .pop()
            .ok_or_else(|| internal("board configuration missing"))?;
        protocol::board::BoardLogVerifier::new(self.signer.address(), Some(self.address()))
            .verify_entry(&entry)
            .map_err(|_| internal("invalid signed ballot configuration"))?;
        Configuration::abi_decode_validate(&entry.payload).map_err(internal)
    }

    /// The signed cutoff for the worker [BS-19]. The append checks phase and time again.
    #[cfg(feature = "insecure-dev")]
    pub(crate) async fn verification_cutoff(&self) -> BoardResult<Option<u64>> {
        let config = self.signed_configuration().await?.config;
        Ok((config.revotePolicy == SINGLE).then(|| verification_deadline(&config)))
    }

    /// Gets a bounded page of pending indices from the application mirror [SM-36].
    #[cfg(feature = "insecure-dev")]
    pub(crate) async fn pending_indices(&self, after: i64, limit: i64) -> BoardResult<Vec<i64>> {
        sqlx::query_scalar(
            "SELECT board_index FROM ballot WHERE attempt_id = $1 AND status = 'on_chain'
             AND board_index > $2 ORDER BY board_index LIMIT $3",
        )
        .bind(self.id())
        .bind(after)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)
    }

    /// Reads a ballot's committed leaf, reference and bytes from its operator-signed entry.
    #[cfg(feature = "insecure-dev")]
    pub(crate) async fn recorded_ballot(&self, index: u64) -> BoardResult<Ballot> {
        let seq = ballots::entry_seq(&self.pool, self.id(), index).await?;
        let entry = entries_through(&self.pool, self.id(), seq, seq, 1)
            .await?
            .pop()
            .ok_or_else(|| internal("committed ballot entry missing"))?;
        let hash = board_entry_hash(
            seq,
            entry.prev_hash,
            entry.kind,
            &entry.payload,
            entry.timestamp,
        );
        if entry.kind != u8::from(BoardEntryKind::Ballot)
            || hash != entry.entry_hash
            || recover(eth_signed_message_hash(hash), &entry.signature)
                != Some(self.signer.address())
        {
            return Err(internal("invalid signed ballot entry"));
        }
        let ballot = Ballot::abi_decode_validate(&entry.payload).map_err(internal)?;
        if ballot.index != index || ballot.boardId != self.address() {
            return Err(internal("signed ballot index or board does not match"));
        }
        Ok(ballot)
    }

    /// Reads the finalized list under the same board guards as `post_tally` [BT-15].
    /// Releases the append lock before the worker reads ciphertexts or computes the tally.
    #[cfg(feature = "insecure-dev")]
    pub(crate) async fn tally_indices(&self) -> BoardResult<Option<Vec<u64>>> {
        let attempt = self.id();
        let mut tx = self.pool.begin().await.map_err(internal)?;
        Self::lock_appends(&mut tx, attempt).await?;
        let state = State::read(&mut tx, attempt).await?;
        if state.phase != Phase::Closed || state.configuration()?.config.revotePolicy != SINGLE {
            return Ok(None);
        }
        ballots::refresh(&mut tx, attempt).await?;
        let indices = if ballots::has_pending(&mut tx, attempt).await? {
            None
        } else {
            Some(ballots::counted_indices(&mut tx, attempt).await?)
        };
        tx.commit().await.map_err(internal)?;
        Ok(indices)
    }

    fn check_ballot_window(config: &ElectionConfig, timestamp: u64) -> BoardResult<()> {
        if !(config.startTime..config.endTime).contains(&timestamp) {
            return Err(BoardError::OutsideWindow);
        }
        if config.revotePolicy != SINGLE {
            return Err(BoardError::RevotePolicy);
        }
        Ok(())
    }

    /// Locks out appends until the custody transaction has validated and stored its secret.
    pub(crate) async fn custody_state(
        tx: &mut PgConnection,
        attempt: Uuid,
    ) -> BoardResult<(Phase, Option<Configuration>)> {
        Self::lock_appends(tx, attempt).await?;
        let state = State::read(tx, attempt).await?;
        Ok((state.phase, state.configuration))
    }

    async fn lock_appends(tx: &mut PgConnection, attempt: Uuid) -> BoardResult<()> {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))")
            .bind(attempt)
            .execute(tx)
            .await
            .map_err(internal)?;
        Ok(())
    }

    pub(crate) async fn scheduled_tally_failure(
        pool: &PgPool,
        attempt: Uuid,
        now: i64,
    ) -> BoardResult<Option<&'static str>> {
        let mut conn = pool.acquire().await.map_err(internal)?;
        let state = State::read(&mut conn, attempt).await?;
        state.tally_failure(u64::try_from(now).map_err(internal)?)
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

    /// Appends a prepared payload if `guard` accepts the log state and timestamp.
    async fn append(
        &self,
        kind: BoardEntryKind,
        payload: Vec<u8>,
        submitter_signature: Option<Bytes>,
        guard: impl FnOnce(&State, u64) -> BoardResult<()> + Send,
    ) -> BoardResult<Receipt> {
        self.append_with(kind, submitter_signature, move |_, state, timestamp| {
            let checked = guard(state, timestamp);
            Box::pin(async move {
                checked?;
                Ok(payload)
            })
        })
        .await
    }

    /// Builds and appends one entry in a transaction serialized per attempt. Guards and the
    /// receipt use the same timestamp. A refused call leaves the log and ballot mirror
    /// unchanged. Restoring derived ballot guards can commit independently of a refused ballot.
    async fn append_with(
        &self,
        kind: BoardEntryKind,
        submitter_signature: Option<Bytes>,
        build: impl for<'a> FnOnce(
            &'a mut PgConnection,
            &'a State,
            u64,
        ) -> BoxFuture<'a, BoardResult<Vec<u8>>>
        + Send,
    ) -> BoardResult<Receipt> {
        let mut tx = self.pool.begin().await.map_err(internal)?;
        Self::lock_appends(&mut tx, self.id()).await?;
        let state = State::read(&mut tx, self.id()).await?;
        let timestamp = u64::try_from((self.clock)()).map_err(internal)?;
        let payload: Bytes = match build(&mut tx, &state, timestamp).await {
            Ok(bytes) => bytes.into(),
            Err(refusal @ (BoardError::CapReached | BoardError::RevotePolicy))
                if kind == BoardEntryKind::Ballot =>
            {
                // Ballot admission only reads the guard rows after rebuilding them. Keep the
                // recovery transaction even when those reads refuse the requested append.
                tx.commit().await.map_err(internal)?;
                return Err(refusal);
            }
            Err(error) => return Err(error),
        };
        let receipt = self
            .insert_entry(
                &mut tx,
                &state,
                kind,
                payload,
                submitter_signature,
                timestamp,
            )
            .await?;
        tx.commit().await.map_err(internal)?;
        self.appended.send_modify(|_| ());
        Ok(receipt)
    }

    /// Inserts an admitted entry and its mirrors under the board append lock.
    async fn insert_entry(
        &self,
        tx: &mut PgConnection,
        state: &State,
        kind: BoardEntryKind,
        payload: Bytes,
        submitter_signature: Option<Bytes>,
        timestamp: u64,
    ) -> BoardResult<Receipt> {
        let (seq, prev_hash) = state.head.map_or((0, B256::ZERO), |(s, h)| (s + 1, h));
        let log_seq = i64::try_from(seq).map_err(internal)?;
        let tally_guard = if kind == BoardEntryKind::CipherTally {
            Some(tally::Guard::validate_payload(&payload)?.encode())
        } else {
            None
        };
        let entry_hash = board_entry_hash(seq, prev_hash, kind.into(), &payload, timestamp);
        let signature = self.signer.sign_eip191(entry_hash).map_err(internal)?;
        sqlx::query(
            "INSERT INTO board_entry (attempt_id, seq, prev_hash, kind, payload, created_at,
                                      entry_hash, signature, submitter_signature, tally_guard)
             VALUES ($1, $2, $3, $4, $5, to_timestamp($6), $7, $8, $9, $10)",
        )
        .bind(self.id())
        .bind(log_seq)
        .bind(prev_hash.as_slice())
        .bind(kind_name(kind))
        .bind(payload.as_ref())
        .bind(i64::try_from(timestamp).map_err(internal)?)
        .bind(entry_hash.as_slice())
        .bind(&signature[..])
        .bind(submitter_signature.as_ref().map(AsRef::<[u8]>::as_ref))
        .bind(tally_guard.as_ref().map(<[u8; 36]>::as_slice))
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        let entry = BoardEntry {
            seq,
            prev_hash,
            kind: kind.into(),
            payload,
            timestamp,
            entry_hash,
            signature: signature.to_vec().into(),
            submitter_signature,
        };
        match kind {
            BoardEntryKind::Ballot => {
                ballots::index_ballot(tx, self.id(), &entry.payload).await?;
                ballots::mirror_ballot(tx, self.id(), &entry).await?;
                ballots::checkpoint(tx, self.id(), log_seq).await?;
            }
            BoardEntryKind::BallotVerification => {
                ballots::mirror_verification(tx, self.id(), &entry).await?;
                ballots::checkpoint(tx, self.id(), log_seq).await?;
            }
            BoardEntryKind::CipherTally => tally::mirror_tally(tx, self.id(), &entry).await?,
            BoardEntryKind::TallyAttestation => {
                tally::mirror_attestation(tx, self.id(), &entry).await?
            }
            BoardEntryKind::PartialDecryption => {
                tally::mirror_partial(tx, self.id(), &entry, &state.configuration()?.parties)
                    .await?
            }
            BoardEntryKind::Result => {
                if let Some(guard) = state.posted_tally()?.guard.as_ref() {
                    tally::mirror_result(
                        tx,
                        self.id(),
                        &entry,
                        &state.configuration()?.config,
                        guard.count,
                    )
                    .await?;
                }
            }
            BoardEntryKind::DkgMessage if state.managed_dkg()? => {
                dkg::mirror_message(tx, self.id(), state.configuration()?, &entry).await?;
            }
            BoardEntryKind::Transition => {
                tally::mirror_partial_verification(
                    tx,
                    self.id(),
                    &entry,
                    &state.configuration()?.parties,
                )
                .await?
            }
            _ => {}
        }

        Ok(Receipt {
            seq,
            entry_hash,
            // The new entry is the head when the receipt is issued.
            head_hash: entry_hash,
            signature: entry.signature,
        })
    }

    /// Appends the transition `action` if `guard` accepts the log's state.
    fn transition(
        &self,
        action: TransitionAction,
        reason: String,
        data: Vec<u8>,
        guard: impl FnOnce(&State, u64) -> BoardResult<()> + Send + 'static,
    ) -> BoxFuture<'_, BoardResult<Receipt>> {
        let payload = Transition {
            action: action.into(),
            reason,
            data: data.into(),
        }
        .abi_encode();
        Box::pin(self.append(BoardEntryKind::Transition, payload, None, guard))
    }
}

fn verification_deadline(config: &ElectionConfig) -> u64 {
    config
        .endTime
        .saturating_add(u64::from(config.deadlines.verificationWindowSecs))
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
        Ok(BoardEntryKind::Ballot) => Ballot::abi_decode(payload)
            .map(|b| BoardEvent::Ballot(Box::new(b)))
            .map_err(internal),
        Ok(BoardEntryKind::BallotVerification) => BallotVerification::abi_decode(payload)
            .map(BoardEvent::BallotVerification)
            .map_err(internal),
        Ok(BoardEntryKind::CipherTally) => CipherTally::decode_logged(payload)
            .map(|(tally, _)| BoardEvent::CipherTally(Box::new(tally)))
            .map_err(internal),
        Ok(BoardEntryKind::TallyAttestation) => Attestation::abi_decode(payload)
            .map(BoardEvent::Attestation)
            .map_err(internal),
        Ok(BoardEntryKind::PartialDecryption) => PartialDecryption::abi_decode(payload)
            .map(BoardEvent::PartialDecryption)
            .map_err(internal),
        Ok(BoardEntryKind::Result) => ElectionResult::abi_decode(payload)
            .map(BoardEvent::Result)
            .map_err(internal),
        Ok(BoardEntryKind::Transition) => Transition::abi_decode(payload)
            .map(BoardEvent::Transition)
            .map_err(internal),
        Err(_) => Err(internal("unknown board entry kind")),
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
            self.append(BoardEntryKind::Configuration, payload, None, move |s, _| {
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
        let own_session = session_id(self.chain_id(), self.address());
        let submitter_signature = match &submitter {
            Submitter::Operator => None,
            Submitter::Party { signature } => Some(signature.clone()),
        };
        Box::pin(self.append_with(
            BoardEntryKind::DkgMessage,
            submitter_signature,
            move |_, state, now| {
                Box::pin(
                    async move { state.check_dkg_message(&message, submitter, own_session, now) },
                )
            },
        ))
    }

    fn publish_keys(&self, keys: PublishedKeys) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.transition(
            TransitionAction::PublishKeys,
            String::new(),
            keys.abi_encode(),
            |s, _| s.expect_unmanaged_dkg(),
        )
    }

    fn unlock(&self) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.transition(
            TransitionAction::Unlock,
            String::new(),
            Vec::new(),
            |s, _| {
                s.expect_unmanaged_dkg()?;
                if s.keys_published {
                    Ok(())
                } else {
                    Err(BoardError::WrongPhase(s.phase))
                }
            },
        )
    }

    fn stop(&self) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.transition(TransitionAction::Stop, String::new(), Vec::new(), |s, _| {
            s.expect(&[Phase::Open])
        })
    }

    fn close(&self) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.transition(
            TransitionAction::Close,
            String::new(),
            Vec::new(),
            |s, timestamp| {
                s.expect(&[Phase::Open])?;
                if timestamp < s.configuration()?.config.endTime {
                    return Err(BoardError::OutsideWindow);
                }
                Ok(())
            },
        )
    }

    fn cancel(&self) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.transition(
            TransitionAction::Cancel,
            String::new(),
            Vec::new(),
            |s, timestamp| {
                s.expect(&[Phase::Locked, Phase::Open])?;
                if timestamp >= s.configuration()?.config.endTime {
                    return Err(BoardError::OutsideWindow);
                }
                Ok(())
            },
        )
    }

    fn abort(&self, reason: String, blame: BlobRef) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.transition(
            TransitionAction::Abort,
            reason,
            blame.abi_encode(),
            |s, _| s.expect(&[Phase::Locked]),
        )
    }

    fn fail(&self, reason: String) -> BoxFuture<'_, BoardResult<Receipt>> {
        let attempt = self.id();
        Box::pin(
            self.append_with(BoardEntryKind::Transition, None, move |conn, s, now| {
                Box::pin(async move {
                    let pending = if s.phase == Phase::Closed && reason == VERIFICATION_TIMEOUT {
                        ballots::refresh(conn, attempt).await?;
                        ballots::has_pending(conn, attempt).await?
                    } else {
                        false
                    };
                    s.check_failure(&reason, now, pending)?;
                    Ok(Transition {
                        action: TransitionAction::Fail.into(),
                        reason,
                        data: Bytes::new(),
                    }
                    .abi_encode())
                })
            }),
        )
    }

    /// Verifies the voter and applies the window and re-voting rules before appending
    /// ([BS-03], [BS-04], [BS-13], [BS-14], [BS-15], [BS-16], [BS-23], [DF-20], [DF-21], [SM-35]).
    ///
    /// **Proposed:** `RevotePolicy` also means the configured policy is unsupported.
    /// shortcut: only `single` accepts submissions until #61 implements `last_counts`.
    fn submit_ballot(&self, submission: BallotSubmission) -> BoxFuture<'_, BoardResult<Receipt>> {
        let board_id = self.address();
        let attempt = self.id();
        Box::pin(self.append_with(
            BoardEntryKind::Ballot,
            Some(submission.signature.clone()),
            move |conn, s, timestamp| {
                Box::pin(async move {
                    s.expect(&[Phase::Open])?;
                    let c = s.configuration()?;
                    let mut ballot = ballots::authenticate(board_id, c, &submission)?;
                    Self::check_ballot_window(&c.config, timestamp)?;

                    ballots::refresh(conn, attempt).await?;
                    ballot.index =
                        ballots::admit(conn, attempt, ballot.leaf, c.config.maxBallotsPerLeaf)
                            .await?;
                    Ok(ballot.abi_encode())
                })
            },
        ))
    }

    /// Appends a batch of write-once status changes atomically before the cutoff
    /// ([BS-19], [BS-24], [SM-36]).
    fn post_verification(&self, batch: BallotVerification) -> BoxFuture<'_, BoardResult<Receipt>> {
        let attempt = self.id();
        Box::pin(self.append_with(
            BoardEntryKind::BallotVerification,
            None,
            move |conn, s, now| {
                Box::pin(async move {
                    s.expect(&[Phase::Open, Phase::Closed])?;
                    if now > s.verification_deadline()? {
                        return Err(BoardError::DeadlinePassed);
                    }
                    ballots::refresh(conn, attempt).await?;
                    ballots::verify(conn, attempt, &batch).await?;
                    Ok(batch.abi_encode())
                })
            },
        ))
    }

    /// Commits the verified ballot indices and validates the tally's data commitments ([TD-05], [DF-05]).
    fn post_tally(&self, tally: CipherTally) -> BoxFuture<'_, BoardResult<Receipt>> {
        let attempt = self.id();
        Box::pin(
            self.append_with(BoardEntryKind::CipherTally, None, move |conn, s, _| {
                Box::pin(async move {
                    s.expect(&[Phase::Closed])?;
                    ballots::refresh(conn, attempt).await?;
                    if ballots::has_pending(conn, attempt).await? {
                        return Err(BoardError::PendingBallots);
                    }
                    let strategy = s.configuration()?.config.storageStrategy;
                    if tally.cipherTally.strategy != strategy
                        || tally.countedList.strategy != inline_strategy(strategy)
                    {
                        return Err(BoardError::InvalidPayload("tally storage strategy"));
                    }
                    if tally.countedIndices != ballots::counted_indices(conn, attempt).await? {
                        return Err(BoardError::InvalidPayload(
                            "counted list differs from the verified ballot indices",
                        ));
                    }
                    Ok(tally.abi_encode())
                })
            }),
        )
    }

    /// Checks the session, approved verifier and its signature, uniqueness by verifier and
    /// subject, and the subject's deadline ([TD-04], [TD-15], [DF-13], [DF-22], [SM-22]).
    fn attest(
        &self,
        attestation: Attestation,
        signature: Bytes,
    ) -> BoxFuture<'_, BoardResult<Receipt>> {
        let own_session = session_id(self.chain_id(), self.address());
        Box::pin(self.append_with(
            BoardEntryKind::TallyAttestation,
            Some(signature.clone()),
            move |_, s, now| {
                Box::pin(async move {
                    s.expect(&[Phase::Tallying])?;
                    let subject = AttestationSubject::try_from(attestation.subject)
                        .map_err(|_| BoardError::InvalidPayload("unknown attestation subject"))?;
                    if attestation.sessionId != own_session {
                        return Err(BoardError::InvalidPayload("session_id of another board"));
                    }
                    let config = &s.configuration()?.config;
                    if attestation.verifier == config.coreOperator
                        || !config
                            .verifierPolicy
                            .verifiers
                            .contains(&attestation.verifier)
                    {
                        return Err(BoardError::NotAVerifier);
                    }
                    let payload = attestation.abi_encode();
                    if !verify_attestation(attestation.verifier, &payload, &signature) {
                        return Err(BoardError::InvalidSignature);
                    }
                    let (attesters, deadline) = match subject {
                        AttestationSubject::Tally => {
                            let tally = s.posted_tally()?;
                            if tally.guard.as_ref().map(|guard| guard.hash)
                                != Some(attestation.attestedHash)
                            {
                                return Err(BoardError::NotThePostedTally);
                            }
                            (&s.tally_attesters, s.attestation_deadline()?)
                        }
                        AttestationSubject::Result => (&s.result_attesters, s.result_deadline()?),
                    };
                    if attesters.contains(&attestation.verifier) {
                        return Err(BoardError::Duplicate);
                    }
                    if now > deadline {
                        return Err(BoardError::DeadlinePassed);
                    }
                    Ok(payload)
                })
            },
        ))
    }

    /// Enforces the log-derived window ([TD-04], [TD-05]), Core first ([TD-11], [SM-21]),
    /// and one signed partial per configured authority or an operator partial with leaf zero
    /// ([DF-13], [SM-32], [TD-12], [SM-33]). Each party counts once ([TD-13], [SM-34]).
    /// Inline bytes must match the signed reference ([DF-05]). Managed development partials
    /// and submitter signatures are bounded before encoding and signature verification [DF-26].
    fn post_partial(
        &self,
        partial: PartialDecryption,
        submitter: Submitter,
    ) -> BoxFuture<'_, BoardResult<Receipt>> {
        let own_session = session_id(self.chain_id(), self.address());
        let signature = match submitter {
            Submitter::Operator => None,
            Submitter::Party { signature } => Some(signature),
        };
        Box::pin(self.append_with(
            BoardEntryKind::PartialDecryption,
            signature.clone(),
            move |_, s, now| {
                Box::pin(async move {
                    s.expect(&[Phase::Tallying])?;
                    if partial.sessionId != own_session {
                        return Err(BoardError::InvalidPayload("session_id of another board"));
                    }
                    let config = s.configuration()?;
                    if config.config.backendId == ::dkg::INSECURE_DEV_BACKEND_ID {
                        if partial.data.size > DEV_PARTIAL_LIMIT as u64
                            || partial.payload.len() > DEV_PARTIAL_LIMIT
                        {
                            return Err(BoardError::InvalidPayload(
                                "partial exceeds the development backend limit",
                            ));
                        }
                        if signature
                            .as_ref()
                            .is_some_and(|sig| sig.len() > ::dkg::MAX_DKG_SIGNATURE_BYTES)
                        {
                            return Err(BoardError::InvalidSignature);
                        }
                    }
                    let payload = partial.abi_encode();
                    match (partial.leaf.is_zero(), signature) {
                        (true, None) => {}
                        (false, Some(signature)) => {
                            let party = config
                                .parties
                                .iter()
                                .find(|p| p.leaf == partial.leaf)
                                .ok_or(BoardError::NotAParty)?;
                            if !verify_submitter(party, &payload, &signature) {
                                return Err(BoardError::InvalidSignature);
                            }
                        }
                        _ => return Err(BoardError::NotAParty),
                    }
                    let deadline = s.decryption_deadline.ok_or(BoardError::WindowNotOpen)?;
                    if now > deadline {
                        return Err(BoardError::DeadlinePassed);
                    }
                    if !partial.leaf.is_zero() && !s.partial_parties.contains(&B256::ZERO) {
                        return Err(BoardError::CorePartialFirst);
                    }
                    if s.partial_parties.contains(&partial.leaf) {
                        return Err(BoardError::Duplicate);
                    }
                    if partial.data.strategy != config.config.storageStrategy {
                        return Err(BoardError::InvalidPayload("partial storage strategy"));
                    }
                    if !partial.has_valid_data() {
                        return Err(BoardError::InvalidPayload(
                            "partial bytes do not match the reference",
                        ));
                    }
                    Ok(payload)
                })
            },
        ))
    }

    fn post_partial_verification(
        &self,
        leaf: B256,
        valid: bool,
    ) -> BoxFuture<'_, BoardResult<Receipt>> {
        self.transition(
            TransitionAction::PartialVerification,
            String::new(),
            PartialVerification { leaf, valid }.abi_encode(),
            move |s, _| {
                s.expect(&[Phase::Tallying])?;
                if !s.partial_parties.contains(&leaf) {
                    return Err(BoardError::InvalidPayload("no partial for this party"));
                }
                if s.partial_findings.get(&leaf) == Some(&valid) {
                    return Err(BoardError::Duplicate);
                }
                Ok(())
            },
        )
    }

    fn post_result(&self, result: Bytes) -> BoxFuture<'_, BoardResult<Receipt>> {
        let result_hash = keccak256(&result);
        let payload = ElectionResult {
            resultHash: result_hash,
            result,
        }
        .abi_encode();
        Box::pin(
            self.append(BoardEntryKind::Result, payload, None, move |s, _| {
                s.expect(&[Phase::Tallying])?;
                let q = usize::from(s.configuration()?.config.verifierPolicy.q);
                if s.result_attestation_counts
                    .get(&result_hash)
                    .is_none_or(|&count| count < q)
                {
                    return Err(BoardError::NotAttested);
                }
                Ok(())
            }),
        )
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
