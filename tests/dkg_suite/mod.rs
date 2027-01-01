//! Pending #40 against the scheduler, signed DbBoard and PostgreSQL. The small backend uses
//! real DKG approvals and routing without generating TFHE keys.

// The optimized Core CI target selects this suite with the dkg_suite filter.
#[cfg(feature = "insecure-dev")]
mod agent;
#[cfg(feature = "insecure-dev")]
mod ballots;
mod custody;
#[cfg(feature = "insecure-dev")]
mod finishing;
#[cfg(feature = "insecure-dev")]
mod native;
mod review;

use std::collections::HashMap;
use std::sync::atomic::AtomicUsize;

use ::dkg::{Backend, Message, Outgoing, Params, Received, Round, State, dkg_init, dkg_round};
use futures_util::StreamExt;
use protocol::ballot::single_choice::SingleChoiceJson;
use protocol::ballot::{SingleChoice, Weighting};
use protocol::board::{BROADCAST, BoardEntry, Configuration, verify_log_for_board};
use protocol::encoding::{board_entry_hash, config_hash, session_id};
use protocol::fhe::{ObjectKind, TfheParams, crs_max_bits};
use rayshomar_core::dkg::{Artifacts, Binding, Coordinator, Custody};
use rayshomar_core::error::ApiError;
use rayshomar_core::secrets::{DevBackend, Kek, SecretBackend};
use zeroize::Zeroizing;

use super::*;
use crate::board_suite::{self as fixtures, Who};

const BACKEND: &str = "conformance/v1";
const URI: &str = "ipfs://bafkreiffuws2ljnfuws2ljnfuws2ljnfuws2ljnfuws2ljnfuws2ljnfuu";
const ROUND_SECS: i64 = 3600;

#[derive(Debug)]
struct ShortDkg;

#[derive(Debug, Default)]
struct CheckedRounds {
    last_round: AtomicUsize,
}

impl Backend for CheckedRounds {
    fn backend_id(&self) -> &str {
        ShortDkg.backend_id()
    }

    fn rounds(&self) -> u16 {
        ShortDkg.rounds()
    }

    fn recipients(&self, round: u16, party: u16, params: &Params) -> Vec<u16> {
        ShortDkg.recipients(round, party, params)
    }

    fn advance(&self, state: &State, inbox: &[Received<'_>]) -> Result<Vec<Outgoing>, dkg::Error> {
        if state.current_round() == Some(1) {
            self.last_round.fetch_add(1, Ordering::SeqCst);
        }
        ShortDkg.advance(state, inbox)
    }
}

impl Backend for ShortDkg {
    fn backend_id(&self) -> &str {
        BACKEND
    }

    fn rounds(&self) -> u16 {
        2
    }

    fn recipients(&self, round: u16, party: u16, params: &Params) -> Vec<u16> {
        match (round, party) {
            (0, _) => vec![BROADCAST],
            // This slot is required even though Core never decrypts it.
            (1, 1) => vec![2],
            (1, party) if usize::from(party) == params.parties.len() => vec![BROADCAST],
            _ => vec![],
        }
    }

    fn advance(&self, state: &State, _: &[Received<'_>]) -> Result<Vec<Outgoing>, dkg::Error> {
        Ok(match (state.current_round(), state.party()) {
            (Some(0), 1) => vec![Outgoing::Private {
                recipient: 2,
                payload: Zeroizing::new(b"share fixture for authority 2".to_vec()),
            }],
            (Some(0), 3) => vec![Outgoing::Broadcast(b"public round-one fixture".to_vec())],
            _ => vec![],
        })
    }
}

#[derive(Debug, Default)]
struct Store {
    chunks: Mutex<HashMap<String, Vec<Bytes>>>,
    hold: Mutex<Option<HeldFetch>>,
    upload_hold: Mutex<Option<HeldUpload>>,
    fetches: AtomicUsize,
    active_fetches: AtomicUsize,
    peak_fetches: AtomicUsize,
    polled: AtomicUsize,
}

struct ActiveFetch<'a>(&'a AtomicUsize);

impl Drop for ActiveFetch<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Clone, Debug)]
struct HeldFetch {
    uri: String,
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

#[derive(Clone, Debug)]
struct HeldUpload {
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl Store {
    fn set(&self, uri: &str, chunks: Vec<Bytes>) {
        self.chunks.lock().unwrap().insert(uri.into(), chunks);
    }

    #[cfg(feature = "insecure-dev")]
    fn hold(&self, uri: &str) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *self.hold.lock().unwrap() = Some(HeldFetch {
            uri: uri.into(),
            entered: entered.clone(),
            release: release.clone(),
        });
        (entered, release)
    }

    fn hold_upload(&self) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *self.upload_hold.lock().unwrap() = Some(HeldUpload {
            entered: entered.clone(),
            release: release.clone(),
        });
        (entered, release)
    }
}

impl Artifacts for Store {
    fn fetch(&self, reference: &BlobRef) -> BoxStream<'_, Result<Bytes, ApiError>> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let active = self.active_fetches.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_fetches.fetch_max(active, Ordering::SeqCst);
        let active = ActiveFetch(&self.active_fetches);
        let chunks = self.chunks.lock().unwrap().get(&reference.uri).cloned();
        let hold = self
            .hold
            .lock()
            .unwrap()
            .clone()
            .filter(|hold| hold.uri == reference.uri);
        stream::once(async move {
            if let Some(hold) = hold {
                hold.entered.notify_one();
                hold.release.notified().await;
            }
            chunks.unwrap_or_default()
        })
        .flat_map(stream::iter)
        .map(move |chunk| {
            let _active = &active;
            self.polled.fetch_add(1, Ordering::SeqCst);
            Ok(chunk)
        })
        .boxed()
    }

    fn upload(&self, bytes: Arc<[u8]>) -> BoxFuture<'_, Result<String, ApiError>> {
        let chunk = Bytes::copy_from_slice(&bytes);
        let uri = artifact_uri(keccak256(&bytes));
        let hold = self.upload_hold.lock().unwrap().clone();
        Box::pin(async move {
            if let Some(hold) = hold {
                hold.entered.notify_one();
                hold.release.notified().await;
            }
            self.set(&uri, vec![chunk]);
            Ok(uri)
        })
    }
}

fn artifact_uri(hash: B256) -> String {
    let multihash = cid::multihash::Multihash::wrap(0x1b, hash.as_slice()).unwrap();
    format!("ipfs://{}", cid::Cid::new_v1(0x55, multihash))
}

fn reference(bytes: &[u8], off_chain: bool) -> BlobRef {
    BlobRef {
        strategy: if off_chain { 3 } else { 1 },
        hash: keccak256(bytes),
        size: bytes.len() as u64,
        uri: if off_chain { URI.into() } else { String::new() },
    }
}

async fn kek(byte: u8) -> Arc<dyn Kek> {
    let key = format!("0x{}", alloy_primitives::hex::encode([byte; 32]));
    DevBackend::from_lookup(move |_| Some(key.clone()))
        .kek(&"env:CONFORMANCE_KEK".parse().unwrap())
        .await
        .unwrap()
}

struct Ceremony {
    db: PgPool,
    cast: Cast,
    attempt: AttemptId,
    start: i64,
    now: Arc<AtomicI64>,
    clock: Clock,
    board: DbBoard,
    kek: Arc<dyn Kek>,
    artifacts: Arc<Store>,
}

impl Ceremony {
    async fn new(db: &PgPool) -> Self {
        let cast = Cast::new().await;
        let (attempt, _) = registered_election(db, &cast, 1).await;
        let election = election_of(db, attempt.into()).await;
        let credential = fixtures::p256_public(&cast.f.p256);
        sqlx::query(
            "UPDATE participant SET credential = $2 WHERE election_id = $1 AND external_id = 'a1'",
        )
        .bind(election)
        .bind(credential)
        .execute(db)
        .await
        .unwrap();
        let (start, _) = times(db, attempt).await;
        let now = Arc::new(AtomicI64::new(start));
        let clock: Clock = {
            let now = now.clone();
            Arc::new(move || now.load(Ordering::SeqCst))
        };
        let board =
            DbBoard::with_clock(db.clone(), cast.f.operator.clone(), attempt, clock.clone());
        Self {
            db: db.clone(),
            cast,
            attempt,
            start,
            now,
            clock,
            board,
            kek: kek(47).await,
            artifacts: Arc::new(Store::default()),
        }
    }

    fn custody(&self) -> Custody {
        Custody::new(self.db.clone(), self.kek.clone())
    }

    async fn initialize_unmanaged(&self) {
        let election = rules::Election::new(&self.cast, rules::Rules::default());
        let config = ElectionConfig {
            startTime: self.start as u64,
            endTime: (self.start + ROUND_SECS) as u64,
            tfheParams: TfheParams::V1.id().into(),
            ..election.config
        };
        self.board
            .initialize(config, election.parties, election.t, election.eligibility)
            .await
            .unwrap();
    }

    fn process(
        &self,
        backend: Arc<dyn Backend + Send + Sync>,
    ) -> (Arc<Coordinator>, Lifecycle, Scheduler) {
        let signer = self.cast.f.operator.clone();
        let coordinator = Arc::new(Coordinator::new(
            self.db.clone(),
            signer.clone(),
            self.clock.clone(),
            self.custody(),
            backend,
            self.artifacts.clone(),
        ));
        let boards: Boards = {
            let db = self.db.clone();
            let clock = self.clock.clone();
            let signer = signer.clone();
            Arc::new(move |attempt| {
                Arc::new(DbBoard::with_clock(
                    db.clone(),
                    signer.clone(),
                    attempt,
                    clock.clone(),
                ))
            })
        };
        let lifecycle = Lifecycle::new(
            self.db.clone(),
            boards,
            coordinator.clone(),
            signer.address(),
            B256::ZERO,
        );
        let scheduler = Scheduler::new(
            self.db.clone(),
            lifecycle.clone(),
            self.clock.clone(),
            Arc::new(NoTally),
        );
        (coordinator, lifecycle, scheduler)
    }

    async fn log(&self) -> Vec<BoardEntry> {
        let log = self.board.log(0).await.unwrap();
        verify_log_for_board(&log, self.cast.f.operator.address(), self.board.address()).unwrap();
        log
    }

    async fn configuration(&self) -> Configuration {
        let log = self.log().await;
        Configuration::abi_decode(&log[0].payload).unwrap()
    }

    async fn params(&self) -> Params {
        self.params_with_candidates(2).await
    }

    async fn params_with_candidates(&self, candidates: u16) -> Params {
        let Configuration {
            config, parties, t, ..
        } = self.configuration().await;
        let ballot = SingleChoice::try_from(SingleChoiceJson {
            candidates,
            allow_blank: false,
            weighting: Weighting::None,
        })
        .unwrap();
        let bits = crs_max_bits(TfheParams::V1, &ballot.shape()).unwrap();
        Params::from_config(
            self.session_id(),
            &config,
            parties,
            t,
            u32::try_from(bits).unwrap(),
        )
    }

    fn session_id(&self) -> B256 {
        session_id(self.board.chain_id(), self.board.address())
    }

    fn at(&self, seconds_after_start: i64) {
        self.now
            .store(self.start + seconds_after_start, Ordering::SeqCst);
    }

    fn sign(&self, who: Who, digest: B256) -> Vec<u8> {
        match who {
            Who::K1 => self.cast.f.k1.sign_hash(digest).unwrap().to_vec(),
            Who::P256 => {
                use p256::ecdsa::{Signature, signature::hazmat::PrehashSigner};
                let signature: Signature =
                    self.cast.f.p256.sign_prehash(digest.as_slice()).unwrap();
                signature
                    .normalize_s()
                    .unwrap_or(signature)
                    .to_bytes()
                    .to_vec()
            }
            _ => panic!("a test authority must sign"),
        }
    }

    fn approval(&self, params: &Params, backend: &dyn Backend, who: Who) -> (State, Message) {
        let party = match who {
            Who::P256 => self.cast.f.p256_party(),
            Who::K1 => self.cast.f.k1_party(),
            _ => panic!("expected an authority"),
        };
        let index = params
            .parties
            .iter()
            .position(|p| p.kind == party.kind && p.credential == party.credential)
            .unwrap()
            + 1;
        dkg_init(params, backend, index.try_into().unwrap(), &|digest| {
            self.sign(who, digest)
        })
        .unwrap()
    }

    fn entry(&self, params: &Params, message: &Message, off_chain: bool) -> DkgMessage {
        let bytes = message.board_payload();
        DkgMessage {
            sessionId: message.session_id,
            round: message.round,
            leaf: params.parties[usize::from(message.from - 1)].leaf,
            to: message.to,
            data: reference(&bytes, off_chain),
            payload: if off_chain {
                Bytes::new()
            } else {
                bytes.into()
            },
        }
    }

    async fn post(&self, params: &Params, who: Who, message: &Message) {
        let entry = self.entry(params, message, false);
        self.board
            .post_dkg_message(entry.clone(), self.cast.f.by(who, &entry))
            .await
            .unwrap();
    }

    async fn round(
        &self,
        params: &Params,
        backend: &dyn Backend,
        round: u16,
        to: u16,
    ) -> Vec<Message> {
        messages(&self.log().await, round)
            .into_iter()
            .filter(|entry| entry.to == BROADCAST || entry.to == to)
            .map(|entry| Message::from_board(params, backend, &entry, &entry.payload).unwrap())
            .collect()
    }
}

fn messages(log: &[BoardEntry], round: u16) -> Vec<DkgMessage> {
    log.iter()
        .filter(|entry| entry.kind == u8::from(BoardEntryKind::DkgMessage))
        .map(|entry| DkgMessage::abi_decode(&entry.payload).unwrap())
        .filter(|entry| entry.round == round)
        .collect()
}

fn transitions(log: &[BoardEntry]) -> impl Iterator<Item = (u64, Transition)> {
    log.iter()
        .filter(|entry| entry.kind == u8::from(BoardEntryKind::Transition))
        .map(|entry| (entry.seq, Transition::abi_decode(&entry.payload).unwrap()))
}

async fn append_publication_fixture(c: &Ceremony, keys: &PublishedKeys, prev: &BoardEntry) {
    append_transition_fixture(
        c,
        TransitionAction::PublishKeys,
        keys.abi_encode().into(),
        prev,
    )
    .await;
}

// Seed signed history independently of the live coordinator or the generic board operations.
async fn append_transition_fixture(
    c: &Ceremony,
    action: TransitionAction,
    data: Bytes,
    prev: &BoardEntry,
) {
    let payload = Transition {
        action: action.into(),
        reason: String::new(),
        data,
    }
    .abi_encode();
    let seq = prev.seq + 1;
    let now = c.now.load(Ordering::SeqCst);
    let hash = board_entry_hash(
        seq,
        prev.entry_hash,
        BoardEntryKind::Transition.into(),
        &payload,
        now as u64,
    );
    let signature = c.cast.f.operator.sign_eip191(hash).unwrap();
    sqlx::query(
        "INSERT INTO board_entry (attempt_id, seq, prev_hash, kind, payload, created_at, entry_hash, signature)
         VALUES ($1, $2, $3, 'transition', $4, to_timestamp($5), $6, $7)",
    )
    .bind(Uuid::from(c.attempt))
    .bind(seq as i64)
    .bind(prev.entry_hash.as_slice())
    .bind(payload)
    .bind(now)
    .bind(hash.as_slice())
    .bind(signature.as_slice())
    .execute(&c.db)
    .await
    .unwrap();
}

async fn session(db: &PgPool, attempt: AttemptId) -> (Vec<u8>, String, i32, Option<i64>, String) {
    // fetch_one also fails on a missing session. The schema already makes this row unique.
    sqlx::query_as(
        "SELECT session_id, backend, round, EXTRACT(EPOCH FROM round_deadline)::bigint, status::text
         FROM dkg_session WHERE attempt_id = $1",
    )
    .bind(Uuid::from(attempt))
    .fetch_one(db)
    .await
    .unwrap()
}

/// #157. [KG-10] [KG-12] A concurrent/restarted scheduler preserves the frozen approval,
/// deadline and signed messages. The next round opens only after all expected approvals.
#[sqlx::test(migrations = "db/migrations")]
async fn starting_uses_frozen_configuration_and_resumes_once(db: PgPool) {
    let c = Ceremony::new(&db).await;
    let (_, lifecycle, scheduler) = c.process(Arc::new(ShortDkg));
    scheduler.tick().await.unwrap();
    let params = c.params().await;
    let configuration = c.configuration().await;
    assert_eq!(params.backend_id, BACKEND);
    assert_eq!(params.tfhe_params, TfheParams::V1.id());
    assert_eq!(params.parties.last(), Some(&c.cast.f.core_party()));
    assert_eq!(params.parties.len(), 3);
    let mut authority_leaves = [c.cast.f.p256_party(), c.cast.f.k1_party()].map(|p| {
        leaf(
            Role::Authority,
            CredentialKind::try_from(p.kind).unwrap(),
            &p.credential,
            0,
        )
    });
    authority_leaves.sort();
    assert_eq!(
        params.parties[..2]
            .iter()
            .map(|p| p.leaf)
            .collect::<Vec<_>>(),
        authority_leaves
    );
    assert_eq!(params.t, 2);
    assert_eq!(params.verifier_policy.q, 2);
    assert_eq!(params.verifier_policy.minCounted, 1);
    assert_eq!(
        params.verifier_policy.verifiers,
        c.cast
            .verifiers
            .iter()
            .map(|v| v.address())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        configuration.config.deadlines.dkgRoundSecs,
        ROUND_SECS as u32
    );
    assert_eq!(
        params.config_hash,
        config_hash(&configuration.config, &configuration.parties, 2)
    );
    let expected = (
        c.session_id().to_vec(),
        BACKEND.into(),
        0,
        Some(c.start + ROUND_SECS),
        "open".into(),
    );
    assert_eq!(session(&db, c.attempt).await, expected);
    let core = c.round(&params, &ShortDkg, 0, 3).await;
    assert_eq!(core.len(), 1);
    assert_eq!(core[0].from, 3);
    dkg::verify_round_zero(&params, &core[0]).unwrap();
    let initial_log = c.log().await;
    assert!(
        initial_log
            .iter()
            .take_while(|entry| entry.kind != u8::from(BoardEntryKind::DkgMessage))
            .any(|entry| entry.kind == u8::from(BoardEntryKind::Transition))
    );

    let (_, first) = c.approval(&params, &ShortDkg, Who::P256);
    let (_, second) = c.approval(&params, &ShortDkg, Who::K1);
    c.post(&params, Who::P256, &first).await;
    let prefix = c.log().await;
    drop((lifecycle, scheduler));
    c.at(5);
    sqlx::query("UPDATE election SET dkg_round_secs = 7200 WHERE current_attempt_id = $1")
        .bind(Uuid::from(c.attempt))
        .execute(&db)
        .await
        .unwrap();
    let (_, restarted, tick_a) = c.process(Arc::new(ShortDkg));
    let (_, _, tick_b) = c.process(Arc::new(ShortDkg));
    restarted.reconcile_all().await.unwrap();
    let (a, b) = tokio::join!(tick_a.tick(), tick_b.tick());
    a.unwrap();
    b.unwrap();
    assert_eq!(session(&db, c.attempt).await, expected);
    assert_eq!(
        c.log()
            .await
            .iter()
            .map(|e| e.entry_hash)
            .collect::<Vec<_>>(),
        prefix.iter().map(|e| e.entry_hash).collect::<Vec<_>>()
    );

    c.at(7);
    c.post(&params, Who::K1, &second).await;
    let (a, b) = tokio::join!(tick_a.tick(), tick_b.tick());
    a.unwrap();
    b.unwrap();
    let log = c.log().await;
    assert_eq!(messages(&log, 0).len(), 3);
    let round_one = messages(&log, 1);
    assert_eq!(round_one.len(), 1);
    assert_eq!(round_one[0].leaf, B256::ZERO);
    let mut newest_round_entries = log
        .iter()
        .rev()
        .filter(|entry| entry.kind == u8::from(BoardEntryKind::DkgMessage));
    let first_round_one = newest_round_entries.next().unwrap();
    let last_round_zero = newest_round_entries.next().unwrap();
    assert!(
        transitions(&log).any(|(seq, _)| last_round_zero.seq < seq && seq < first_round_one.seq)
    );
    assert_eq!(
        session(&db, c.attempt).await,
        (
            expected.0,
            expected.1,
            1,
            Some(c.start + 7 + ROUND_SECS),
            "open".into()
        )
    );
    assert_eq!(c.board.phase().await.unwrap(), Phase::Locked);
}

/// #157. [KG-10] [KG-12] [DF-05] [DF-06] A signed board reference does not make
/// missing bytes, wrong commitments, or an invalid ceremony signature usable.
#[sqlx::test(migrations = "db/migrations")]
async fn bad_or_missing_round_inputs_abort_at_the_original_deadline(db: PgPool) {
    for fault in [
        "missing",
        "unavailable",
        "wrong_hash",
        "bad_signature",
        "late",
    ] {
        let c = Ceremony::new(&db).await;
        sqlx::query(
            "UPDATE election SET storage_strategy = 'offchain'
                     WHERE current_attempt_id = $1",
        )
        .bind(Uuid::from(c.attempt))
        .execute(&db)
        .await
        .unwrap();
        let (_, engine, tick) = c.process(Arc::new(ShortDkg));
        tick.tick().await.unwrap();
        let params = c.params().await;
        let (_, mut message) = c.approval(&params, &ShortDkg, Who::P256);
        let (_, other) = c.approval(&params, &ShortDkg, Who::K1);
        let mut valid = c.entry(&params, &other, true);
        valid.data.uri = artifact_uri(valid.data.hash);
        c.artifacts
            .set(&valid.data.uri, vec![other.board_payload().into()]);
        c.board
            .post_dkg_message(valid.clone(), c.cast.f.by(Who::K1, &valid))
            .await
            .unwrap();
        if fault == "bad_signature" {
            message.signature[0] ^= 1;
        }
        let mut entry = c.entry(&params, &message, true);
        match fault {
            "wrong_hash" => {
                // The bytes decode and the ceremony signature verifies. Only the board's
                // commitment differs, so a parser or signature failure cannot mask this gate.
                let bytes = message.board_payload();
                let mut different = bytes.clone();
                different[0] ^= 1;
                entry.data.hash = keccak256(different);
                c.artifacts.set(URI, vec![bytes.into()]);
            }
            "bad_signature" | "late" => c.artifacts.set(URI, vec![message.board_payload().into()]),
            _ => {
                c.artifacts.chunks.lock().unwrap().remove(URI);
            }
        }
        if fault == "late" {
            c.at(ROUND_SECS + 1);
            assert!(
                c.board
                    .post_dkg_message(entry.clone(), c.cast.f.by(Who::P256, &entry))
                    .await
                    .is_err()
            );
        } else if fault != "missing" {
            // Admission may reject bad content early. A retained entry must never close the round.
            let _ = c
                .board
                .post_dkg_message(entry.clone(), c.cast.f.by(Who::P256, &entry))
                .await;
            c.at(ROUND_SECS - 1);
            tick.tick().await.unwrap();
            let phase = c.board.phase().await.unwrap();
            if fault == "unavailable" {
                assert_eq!(phase, Phase::Locked, "unavailable bytes count as missing");
            } else {
                assert!(matches!(phase, Phase::Locked | Phase::Failed), "{fault}");
            }
        }
        drop((engine, tick));
        c.at(ROUND_SECS + 1);
        let (_, engine, tick) = c.process(Arc::new(ShortDkg));
        tick.tick().await.unwrap();
        assert_board_state(
            &db,
            c.attempt,
            &c.board,
            AttemptState::Failed,
            Phase::Failed,
            Some("dkg_aborted"),
        )
        .await;
        let log = c.log().await;
        assert!(messages(&log, 1).is_empty(), "{fault}");
        let aborts: Vec<_> = transitions(&log)
            .filter(|(_, t)| t.action == u8::from(TransitionAction::Abort))
            .collect();
        assert_eq!(aborts.len(), 1, "{fault}");
        assert_eq!(aborts[0].1.reason, "dkg_aborted");
        assert_eq!(session(&db, c.attempt).await.4, "aborted");
        engine.reconcile_all().await.unwrap();
        tick.tick().await.unwrap();
        assert_eq!(c.log().await.len(), log.len());
    }
}

/// #157. [KG-12] The coordinator checks every backend slot, including a private message
/// for an authority that is outside Core's local inbox.
#[sqlx::test(migrations = "db/migrations")]
async fn a_private_slot_for_another_party_blocks_round_closure(db: PgPool) {
    let c = Ceremony::new(&db).await;
    let backend = Arc::new(CheckedRounds::default());
    let (_, _, tick) = c.process(backend.clone());
    tick.tick().await.unwrap();
    let params = c.params().await;
    let (mut parties, approvals): (Vec<_>, Vec<_>) = [Who::P256, Who::K1]
        .into_iter()
        .map(|who| c.approval(&params, &ShortDkg, who))
        .unzip();
    for (who, message) in [Who::P256, Who::K1].into_iter().zip(&approvals) {
        c.post(&params, who, message).await;
    }
    tick.tick().await.unwrap();
    let mut slot = None;
    for (who, authority) in [Who::P256, Who::K1].into_iter().zip(&mut parties) {
        let inbox = c.round(&params, &ShortDkg, 0, authority.party()).await;
        let Round::Continue(outgoing) =
            dkg_round(authority, &ShortDkg, &inbox, &|d| c.sign(who, d)).unwrap()
        else {
            panic!("there is a second round");
        };
        for message in outgoing {
            slot = Some((who, message));
        }
    }
    let (who, slot) = slot.expect("the backend requires a private message");
    let mirror = session(&db, c.attempt).await;
    c.at(20);
    tick.tick().await.unwrap();
    assert_eq!(session(&db, c.attempt).await, mirror);
    assert_eq!(backend.last_round.load(Ordering::SeqCst), 0);
    c.post(&params, who, &slot).await;
    tick.tick().await.unwrap();
    assert_eq!(backend.last_round.load(Ordering::SeqCst), 1);
}

/// #157. [KG-10] [KG-12] Two authenticated approvals for one slot are evidence of
/// equivocation if they appear in the signed history that Core recovers.
#[sqlx::test(migrations = "db/migrations")]
async fn equivocation_in_signed_history_records_attributable_blame(db: PgPool) {
    let c = Ceremony::new(&db).await;
    let (_, _, tick) = c.process(Arc::new(ShortDkg));
    tick.tick().await.unwrap();
    let params = c.params().await;
    let (_, first) = c.approval(&params, &ShortDkg, Who::P256);
    let (_, second) = c.approval(&params, &ShortDkg, Who::P256);
    let (_, honest) = c.approval(&params, &ShortDkg, Who::K1);
    assert_ne!(first.payload, second.payload);
    c.post(&params, Who::P256, &first).await;
    c.post(&params, Who::K1, &honest).await;

    // Board admission prevents this duplicate slot. Seed independently signed history to
    // exercise conflict evidence on recovery, with the original entry and its signatures intact.
    let entry = c.entry(&params, &second, false);
    let log = c.log().await;
    let prev = log.last().unwrap();
    let seq = prev.seq + 1;
    let payload = entry.abi_encode();
    let hash = board_entry_hash(
        seq,
        prev.entry_hash,
        BoardEntryKind::DkgMessage.into(),
        &payload,
        c.start as u64,
    );
    let signature = c.cast.f.operator.sign_eip191(hash).unwrap();
    let submitter = c.cast.f.sign(Who::P256, &entry);
    sqlx::query("INSERT INTO board_entry
                 (attempt_id, seq, prev_hash, kind, payload, created_at, entry_hash, signature, submitter_signature)
                 VALUES ($1, $2, $3, 'dkg_message', $4, to_timestamp($5), $6, $7, $8)")
        .bind(Uuid::from(c.attempt)).bind(seq as i64).bind(prev.entry_hash.as_slice())
        .bind(payload).bind(c.start).bind(hash.as_slice()).bind(signature.as_slice()).bind(submitter.as_ref())
        .execute(&db).await.unwrap();

    c.at(ROUND_SECS + 1);
    tick.tick().await.unwrap();
    assert_board_state(
        &db,
        c.attempt,
        &c.board,
        AttemptState::Failed,
        Phase::Failed,
        Some("dkg_aborted"),
    )
    .await;
    let blame: Value = sqlx::query_scalar("SELECT blame FROM dkg_session WHERE attempt_id = $1")
        .bind(Uuid::from(c.attempt))
        .fetch_one(&db)
        .await
        .unwrap();
    assert!(attributes_blame(
        &blame,
        first.from,
        &entry.leaf.to_string()
    ));
    let log = c.board.log(0).await.unwrap();
    let (_, abort) = transitions(&log)
        .find(|(_, t)| t.action == u8::from(TransitionAction::Abort))
        .unwrap();
    let reference = BlobRef::abi_decode(&abort.data).unwrap();
    assert!(!reference.hash.is_zero());
    assert!(reference.size > 0);
    assert!(messages(&log, 1).is_empty());
}

fn attributes_blame(evidence: &Value, party: u16, leaf: &str) -> bool {
    match evidence {
        Value::Array(values) => values
            .iter()
            .any(|value| attributes_blame(value, party, leaf)),
        Value::Object(object) => object
            .values()
            .any(|value| attributes_blame(value, party, leaf)),
        Value::Number(index) => index.as_u64() == Some(u64::from(party)),
        Value::String(value) => value == leaf,
        _ => false,
    }
}

/// #158. [DF-05] [DF-06] [DF-23] A stream that exceeds the signed size stops being
/// read immediately. Short and equal-length corrupt streams, and matching malformed bytes,
/// never enter the worker cache.
#[sqlx::test(migrations = "db/migrations")]
async fn evk_load_enforces_size_hash_and_safe_decoding(db: PgPool) {
    for (size, chunks, polls) in [
        (
            4,
            vec![
                b"g".as_slice(),
                b"ood!".as_slice(),
                b"never read".as_slice(),
            ],
            2,
        ),
        (4, vec![b"go".as_slice()], 1),
        (4, vec![b"g".as_slice(), b"bad".as_slice()], 2),
        (4, vec![b"good".as_slice()], 1),
        (ObjectKind::Evk.size_limit() + 1, vec![b"g".as_slice()], 0),
    ] {
        let c = Ceremony::new(&db).await;
        c.initialize_unmanaged().await;
        let mut keys = fixtures::keys();
        keys.evk = BlobRef {
            size,
            ..reference(b"good", true)
        };
        c.board.publish_keys(keys).await.unwrap();
        c.board.unlock().await.unwrap();
        c.artifacts.set(
            URI,
            chunks.into_iter().map(Bytes::copy_from_slice).collect(),
        );
        let (worker, _, _) = c.process(Arc::new(ShortDkg));
        assert!(
            worker.evaluation_key(c.attempt).await.is_err(),
            "size {size}"
        );
        assert_eq!(c.artifacts.polled.load(Ordering::SeqCst), polls);
        if polls > 0 {
            c.artifacts.set(URI, vec![Bytes::from_static(b"bad")]);
            assert!(worker.evaluation_key(c.attempt).await.is_err());
            assert_eq!(
                c.artifacts.fetches.load(Ordering::SeqCst),
                2,
                "failed loads cannot populate the cache"
            );
        }
    }
}

#[cfg(feature = "insecure-dev")]
mod verifier;
