//! Finishing worker conformance with real development DKG, signed board and custody.

use dkg::insecure_dev::InsecureDev;
use dkg::insecure_dev::decryption::{Partial, Tally, partial_decrypt, verify_partial};
use dkg::{ArtifactRef, Finalized, dkg_round_with_publisher};
use protocol::ballot::Params as BallotParams;
use protocol::board::{ElectionResult, PartialVerification};
use protocol::encoding::Deadlines;
use protocol::fhe::{ElectionContext, read_evk, safe_serialize};
use rayshomar_core::elections::transitions::DkgHook;
use rayshomar_core::secrets::SecretError;
use rayshomar_core::workers::finishing::Finishing;
use tfhe::prelude::*;
use tfhe::{FheUint2, FheUint4, with_server_key_as_context};

use super::*;

const AUTHORITY_PASSPHRASE: &[u8] = b"finishing conformance authority";

pub(super) fn tally_wire(entries: &[Bytes]) -> Bytes {
    ("rayshomar/tally/v1", entries.to_vec())
        .abi_encode_params()
        .into()
}

pub(super) async fn posted_tallies(c: &Ceremony) -> Vec<CipherTally> {
    entries(c, BoardEntryKind::CipherTally).await
}

async fn entries<T>(c: &Ceremony, kind: BoardEntryKind) -> Vec<T>
where
    T: SolValue + From<<T::SolType as alloy_sol_types::SolType>::RustType>,
{
    c.log()
        .await
        .iter()
        .filter(|entry| entry.kind == u8::from(kind))
        .map(|entry| T::abi_decode(&entry.payload).unwrap())
        .collect()
}

fn result_wire(counts: [u64; 2]) -> Bytes {
    (
        "rayshomar/result/single_choice/v1",
        counts.to_vec(),
        false,
        0u64,
    )
        .abi_encode_params()
        .into()
}

#[derive(Debug)]
struct OpenProbe {
    inner: Arc<dyn Kek>,
    opens: AtomicUsize,
}

impl Kek for OpenProbe {
    fn kek_id(&self) -> String {
        self.inner.kek_id()
    }

    fn wrap(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, SecretError> {
        self.inner.wrap(plaintext, aad)
    }

    fn unwrap(&self, wrapped: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, SecretError> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        self.inner.unwrap(wrapped, aad)
    }
}

struct Authority {
    who: Who,
    party: u16,
    finalized: Finalized,
}

struct Attempt {
    c: Ceremony,
    probe: Arc<OpenProbe>,
    config: Configuration,
    ctx: ElectionContext,
    shape: protocol::fhe::BallotShape,
    authorities: Vec<Authority>,
    entries: Vec<Vec<u8>>,
    posted_at: i64,
    tally_hash: B256,
}

impl Attempt {
    async fn with_posted_tally(db: &PgPool, counted: usize, wrong_width: bool) -> Self {
        let attempt = Self::prepare(Ceremony::new(db).await, counted, wrong_width).await;
        attempt.post_tally(counted).await;
        attempt
    }

    async fn off_chain_ceremony(db: &PgPool) -> Ceremony {
        let c = Ceremony::new(db).await;
        sqlx::query(
            "UPDATE election SET storage_strategy = 'offchain' WHERE current_attempt_id = $1",
        )
        .bind(Uuid::from(c.attempt))
        .execute(db)
        .await
        .unwrap();
        c
    }

    async fn prepare(mut c: Ceremony, counted: usize, wrong_width: bool) -> Self {
        let db = &c.db;
        let probe = Arc::new(OpenProbe {
            inner: c.kek.clone(),
            opens: AtomicUsize::new(0),
        });
        c.kek = probe.clone();
        let election = election_of(db, c.attempt.into()).await;
        let mut voters = Vec::new();
        for (index, signer) in c.cast.voters.iter().enumerate().skip(1) {
            let id = common::try_participant(
                db,
                election,
                &format!("v{}", index + 1),
                "voter",
                Some(("secp256k1", signer.address().as_slice())),
            )
            .await
            .unwrap();
            voters.push((index, id));
        }
        let voter_one: Uuid = sqlx::query_scalar(
            "SELECT id FROM participant WHERE election_id = $1 AND external_id = 'v1'",
        )
        .bind(election)
        .fetch_one(db)
        .await
        .unwrap();
        voters.insert(0, (0, voter_one));

        // Four independent verifiers allow both a wrong and an exact result hash to reach q = 2.
        c.cast.verifiers.push(c.cast.f.k1_other.clone());
        let verifiers: Vec<_> = c.cast.verifiers.iter().map(|v| v.address()).collect();
        sqlx::query("UPDATE election SET min_counted = 2, verifier_set = $2 WHERE id = $1")
            .bind(election)
            .bind(sqlx::types::Json(verifiers))
            .execute(db)
            .await
            .unwrap();

        let backend = InsecureDev;
        let (coordinator, _, scheduler) = c.process(Arc::new(InsecureDev));
        scheduler.tick().await.unwrap();
        let params = c.params().await;
        let config = c.configuration().await;
        let off_chain = config.config.storageStrategy == 3;
        let mut states = Vec::new();
        for who in [Who::P256, Who::K1] {
            let (state, approval) = c.approval(&params, &backend, who);
            let mut entry = c.entry(&params, &approval, off_chain);
            if off_chain {
                entry.data.uri = artifact_uri(entry.data.hash);
                c.artifacts
                    .set(&entry.data.uri, vec![approval.board_payload().into()]);
            }
            c.board
                .post_dkg_message(entry.clone(), c.cast.f.by(who, &entry))
                .await
                .unwrap();
            states.push((who, state));
        }
        // Off-chain DKG IO gets a fresh budget on each pass. Key generation can
        // use the first pass before the dealer has time to upload its messages.
        tokio::time::timeout(Duration::from_secs(180), async {
            while c.board.phase().await.unwrap() == Phase::Locked {
                coordinator.reconcile_starting(c.attempt).await.unwrap();
            }
        })
        .await
        .expect("fixture DKG did not complete");
        assert_eq!(c.board.phase().await.unwrap(), Phase::Open);
        let mut authorities = Vec::new();
        let fetch = |reference: &ArtifactRef| {
            let stored = c.artifacts.chunks.lock().unwrap();
            let bytes: Arc<[u8]> = Arc::from(stored[&reference.uri][0].as_ref());
            assert!(reference.matches(&bytes));
            Ok(bytes)
        };
        for (who, mut state) in states {
            let party = state.party();
            for round in 0..backend.rounds() {
                let inbox: Vec<_> = messages(&c.log().await, round)
                    .into_iter()
                    .filter(|entry| entry.to == BROADCAST || entry.to == party)
                    .map(|entry| {
                        let fetched;
                        let bytes = if entry.data.strategy == 3 {
                            fetched = fetch(&ArtifactRef {
                                hash: entry.data.hash,
                                size: entry.data.size,
                                uri: entry.data.uri.clone(),
                            })
                            .unwrap();
                            &fetched[..]
                        } else {
                            &entry.payload
                        };
                        Message::from_board(&params, &backend, &entry, bytes).unwrap()
                    })
                    .collect();
                dkg_round_with_publisher(
                    &mut state,
                    &backend,
                    &inbox,
                    &|digest| c.sign(who, digest),
                    &|_| panic!("only the Core dealer uploads the EvK"),
                )
                .unwrap();
            }
            authorities.push(Authority {
                who,
                party,
                finalized: backend
                    .finalize(state, AUTHORITY_PASSPHRASE, &fetch)
                    .unwrap(),
            });
        }
        let ballot = SingleChoice::try_from(SingleChoiceJson {
            candidates: 2,
            allow_blank: false,
            weighting: Weighting::None,
        })
        .unwrap();
        let shape = ballot.shape();
        let ballot = BallotParams::SingleChoice(ballot);
        let public = &authorities[0].finalized.public;
        let ctx = ElectionContext {
            chain_id: c.board.chain_id(),
            bbsc_address: c.board.address(),
            attempt: 1,
            ballot_type: ballot.id().into(),
            params_hash: ballot.params_hash(),
            ek_hash: keccak256(&public.ek),
            evk_hash: keccak256(&public.evk),
            crs_hash: keccak256(&public.crs),
            tfhe_params: TfheParams::V1,
            revote_policy: config.config.revotePolicy,
            storage_strategy: config.config.storageStrategy,
            tally_width: config.config.tallyWidth,
        };
        assert_eq!(ctx.tally_width, 2);
        // The tally worker's proof inputs and FHE computation have their own integration cases.
        // Set up the gate with an independently prepared aggregate and signed verdicts.
        for (index, id) in voters.into_iter().take(counted) {
            let proof: Vec<Vec<u8>> = sqlx::query_scalar(
                "SELECT proof FROM eligibility WHERE participant_id = $1 AND attempt_id = $2",
            )
            .bind(id)
            .bind(Uuid::from(c.attempt))
            .fetch_one(db)
            .await
            .unwrap();
            let voter = rules::Actor::Voter(index);
            let proof = proof.iter().map(|bytes| B256::from_slice(bytes)).collect();
            let mut submission = rules::draft(&c.cast, voter, proof, &[index as u8]);
            let metadata = ballot_metadata(ctx.chain_id, ctx.bbsc_address, c.cast.leaf(voter));
            let digest = no_chain_ballot_signature_hash(&metadata, keccak256(&submission.bytes));
            submission.signature = c.cast.voters[index]
                .sign_hash(digest)
                .unwrap()
                .to_vec()
                .into();
            c.board.submit_ballot(submission).await.unwrap();
        }
        let posted_at = config.config.endTime as i64 + 1;
        c.now.store(posted_at, Ordering::SeqCst);
        scheduler.tick().await.unwrap();
        let verdicts: Vec<_> = (0..counted as u64)
            .map(|i| (i, BallotStatus::Verified, 0))
            .collect();
        if !verdicts.is_empty() {
            c.board
                .post_verification(rules::batch(&verdicts))
                .await
                .unwrap();
        }
        scheduler.tick().await.unwrap();
        assert_eq!(outcome(db, c.attempt).await.0, "finishing");

        let totals: [u8; 2] = match counted {
            0 => [0, 0],
            1 => [1, 0],
            2 => [1, 1],
            _ => panic!("fixture count"),
        };
        let evk = read_evk(&ctx, &public.evk).unwrap();
        let entries: Vec<_> = with_server_key_as_context(evk, || {
            totals.map(|value| {
                if wrong_width {
                    safe_serialize(&FheUint4::try_encrypt_trivial(value).unwrap()).unwrap()
                } else {
                    safe_serialize(&FheUint2::try_encrypt_trivial(value).unwrap()).unwrap()
                }
            })
        })
        .into();
        let tally_hash = keccak256(tally_payload(&entries));
        assert!(share_is_live(&c).await);
        probe.opens.store(0, Ordering::SeqCst);
        Self {
            c,
            probe,
            config,
            ctx,
            shape,
            authorities,
            entries,
            posted_at,
            tally_hash,
        }
    }

    async fn post_tally(&self, counted: usize) {
        let payload = tally_payload(&self.entries);
        let off_chain = self.config.config.storageStrategy == 3;
        let mut cipher = reference(&payload, off_chain);
        let inline = if off_chain {
            cipher.uri = artifact_uri(cipher.hash);
            self.c.artifacts.set(&cipher.uri, vec![payload]);
            Bytes::new()
        } else {
            payload
        };
        self.c
            .board
            .post_tally(CipherTally {
                cipherTally: cipher,
                cipherTallyBytes: inline,
                ..rules::tally(counted as u32)
            })
            .await
            .unwrap();
    }

    fn worker(&self) -> Scheduler {
        let (coordinator, lifecycle, _) = self.c.process(Arc::new(InsecureDev));
        Scheduler::new(
            self.c.db.clone(),
            lifecycle.clone(),
            self.c.clock.clone(),
            Arc::new(Finishing::new(self.c.db.clone(), lifecycle, coordinator)),
        )
    }

    fn deadlines(&self) -> &Deadlines {
        &self.config.config.deadlines
    }

    fn set_time(&self, now: i64) {
        self.c.now.store(now, Ordering::SeqCst);
    }

    async fn attest(
        &self,
        verifier: usize,
        subject: AttestationSubject,
        hash: B256,
    ) -> BoardResult<Receipt> {
        let signer = &self.c.cast.verifiers[verifier];
        let attestation = rules::attestation(&self.c.board, signer.address(), subject, hash);
        let signature = signer
            .sign_hash(keccak256(attestation.abi_encode()))
            .unwrap();
        self.c
            .board
            .attest(attestation, signature.to_vec().into())
            .await
    }

    async fn quorum(&self, subject: AttestationSubject, hash: B256) {
        self.attest(0, subject, hash).await.unwrap();
        self.attest(1, subject, hash).await.unwrap();
    }

    async fn assert_gated(&self, worker: &Scheduler) {
        tick(worker).await;
        assert_eq!(self.probe.opens.load(Ordering::SeqCst), 0);
        assert!(self.partials().await.is_empty());
    }

    async fn partials(&self) -> Vec<PartialDecryption> {
        entries(&self.c, BoardEntryKind::PartialDecryption).await
    }

    async fn results(&self) -> Vec<ElectionResult> {
        entries(&self.c, BoardEntryKind::Result).await
    }

    fn tally(&self) -> Tally<'_> {
        Tally {
            session: self.c.session_id(),
            context: &self.ctx,
            entries: &self.entries,
            shape: &self.shape,
            report_invalid: false,
        }
    }

    async fn post_authority(&self, index: usize, valid: bool) -> BoardResult<Receipt> {
        let authority = &self.authorities[index];
        let leaf = self.config.parties[usize::from(authority.party - 1)].leaf;
        let mut partial = partial_decrypt(
            &authority.finalized.sealed_dsk,
            AUTHORITY_PASSPHRASE,
            self.tally(),
            &|digest| self.c.sign(authority.who, digest),
        )
        .unwrap();
        if !valid {
            partial.proof[0] ^= 1;
        }
        let payload: Bytes = (
            "rayshomar/partial/v1",
            Bytes::from(partial.share),
            Bytes::from(partial.proof),
        )
            .abi_encode_params()
            .into();
        let partial = PartialDecryption {
            sessionId: self.c.session_id(),
            leaf,
            data: reference(&payload, false),
            payload,
        };
        let signature = self.c.sign(authority.who, keccak256(partial.abi_encode()));
        self.c
            .board
            .post_partial(
                partial,
                Submitter::Party {
                    signature: signature.into(),
                },
            )
            .await
    }
}

fn tally_payload(entries: &[Vec<u8>]) -> Bytes {
    let wire_entries: Vec<_> = entries
        .iter()
        .map(|bytes| Bytes::copy_from_slice(bytes))
        .collect();
    tally_wire(&wire_entries)
}

async fn tick(worker: &Scheduler) {
    // The scheduler may discover the attempt and advance its board work on separate passes.
    worker.tick().await.unwrap();
    worker.tick().await.unwrap();
}

async fn share_is_live(c: &Ceremony) -> bool {
    sqlx::query_scalar(
        "SELECT data IS NOT NULL AND destroyed_at IS NULL
           FROM core_secret.dsk_share WHERE attempt_id = $1",
    )
    .bind(Uuid::from(c.attempt))
    .fetch_one(&c.db)
    .await
    .unwrap()
}

async fn assert_shredded(c: &Ceremony) {
    let (destroyed, restart_cleared): (bool, bool) = sqlx::query_as(
        "SELECT s.data IS NULL AND s.destroyed_at IS NOT NULL,
                NOT EXISTS (SELECT 1 FROM core_secret.dkg_snapshot r WHERE r.attempt_id = s.attempt_id)
         FROM core_secret.dsk_share s WHERE s.attempt_id = $1"
    ).bind(Uuid::from(c.attempt)).fetch_one(&c.db).await.unwrap();
    assert!(destroyed, "Core's DSK ciphertext is still live");
    assert!(
        restart_cleared,
        "the DKG restart state survived termination"
    );
}

async fn assert_failed(c: &Ceremony, reason: &str) {
    assert_board_state(
        &c.db,
        c.attempt,
        &c.board,
        AttemptState::Failed,
        Phase::Failed,
        Some(reason),
    )
    .await;
    assert_shredded(c).await;
}

/// [TD-04] [TD-05] [SM-05] A timely quorum needs distinct approved accounts and
/// the exact committed tally. A missing quorum cannot open custody, even at the deadline.
#[sqlx::test(migrations = "db/migrations")]
async fn missing_or_late_tally_quorum_keeps_core_custody_closed(db: PgPool) {
    let a = Attempt::with_posted_tally(&db, 2, false).await;
    let worker = a.worker();
    a.assert_gated(&worker).await;
    assert!(matches!(
        a.attest(0, AttestationSubject::Tally, B256::repeat_byte(9))
            .await,
        Err(BoardError::NotThePostedTally)
    ));
    a.attest(0, AttestationSubject::Tally, a.tally_hash)
        .await
        .unwrap();
    let operator = &a.c.cast.f.operator;
    let unapproved = rules::attestation(
        &a.c.board,
        operator.address(),
        AttestationSubject::Tally,
        a.tally_hash,
    );
    let signature = operator
        .sign_hash(keccak256(unapproved.abi_encode()))
        .unwrap();
    assert!(matches!(
        a.c.board
            .attest(unapproved, signature.to_vec().into())
            .await,
        Err(BoardError::NotAVerifier)
    ));
    assert!(matches!(
        a.attest(0, AttestationSubject::Tally, a.tally_hash).await,
        Err(BoardError::Duplicate)
    ));
    let deadline = a.posted_at + i64::from(a.deadlines().attestationWindowSecs);
    a.set_time(deadline);
    a.assert_gated(&worker).await;
    assert_board_state(
        &db,
        a.c.attempt,
        &a.c.board,
        AttemptState::Finishing,
        Phase::Tallying,
        None,
    )
    .await;
    assert!(share_is_live(&a.c).await);
    a.set_time(deadline + 1);
    assert!(matches!(
        a.attest(1, AttestationSubject::Tally, a.tally_hash).await,
        Err(BoardError::DeadlinePassed)
    ));
    a.assert_gated(&worker).await;
    assert_failed(&a.c, ATTESTATION_TIMEOUT).await;
}

/// [DF-25] [TD-04] [SM-05] Even a genuine, matching attestation quorum cannot open
/// the share for a tally containing ciphertexts at the wrong configured width.
#[sqlx::test(migrations = "db/migrations")]
async fn attested_tally_must_pass_inner_checks_before_custody_is_opened(db: PgPool) {
    let a = Attempt::with_posted_tally(&db, 2, true).await;
    a.quorum(AttestationSubject::Tally, a.tally_hash).await;
    a.assert_gated(&a.worker()).await;
    assert!(share_is_live(&a.c).await);
}

/// [TD-05] [TD-17] [SM-05] [SM-08] Neither an empty count nor a positive count
/// below the minimum allows a partial despite a timely quorum. Timeout is strictly after.
#[sqlx::test(migrations = "db/migrations")]
async fn below_minimum_counts_stay_gated_even_with_quorum(db: PgPool) {
    for counted in [0, 1] {
        let a = Attempt::with_posted_tally(&db, counted, false).await;
        let worker = a.worker();
        a.quorum(AttestationSubject::Tally, a.tally_hash).await;
        a.assert_gated(&worker).await;
        let deadline = a.posted_at + i64::from(a.deadlines().attestationWindowSecs);
        a.set_time(deadline);
        a.assert_gated(&worker).await;
        assert_board_state(
            &db,
            a.c.attempt,
            &a.c.board,
            AttemptState::Finishing,
            Phase::Tallying,
            None,
        )
        .await;
        assert!(share_is_live(&a.c).await);
        a.set_time(deadline + 1);
        a.assert_gated(&worker).await;
        assert_failed(&a.c, ATTESTATION_TIMEOUT).await;
    }
}

/// [TD-04] [TD-11] [DF-26] [DF-27] [SM-05] [SM-08] Core posts the operator partial
/// once across restart, checks the posted partials and only publishes the decoded result with an
/// exact-hash quorum after enough distinct valid partials. Terminal publication shreds custody.
#[sqlx::test(migrations = "db/migrations")]
async fn core_posts_first_and_finishes_only_with_valid_shares_and_exact_attestations(db: PgPool) {
    let a = Attempt::with_posted_tally(&db, 2, false).await;
    let worker = a.worker();
    a.attest(0, AttestationSubject::Tally, a.tally_hash)
        .await
        .unwrap();
    a.assert_gated(&worker).await;
    a.set_time(a.posted_at + i64::from(a.deadlines().attestationWindowSecs));
    a.attest(1, AttestationSubject::Tally, a.tally_hash)
        .await
        .unwrap();
    assert!(matches!(
        a.post_authority(0, true).await,
        Err(BoardError::CorePartialFirst)
    ));
    tick(&worker).await;
    assert!(a.probe.opens.load(Ordering::SeqCst) > 0);

    let log = a.c.log().await;
    let [operator]: [&BoardEntry; 1] = log
        .iter()
        .filter(|e| e.kind == u8::from(BoardEntryKind::PartialDecryption))
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    assert!(operator.submitter_signature.is_none());
    let partial = PartialDecryption::abi_decode(&operator.payload).unwrap();
    assert_eq!(partial.leaf, B256::ZERO);
    assert_eq!(partial.sessionId, a.c.session_id());
    assert!(partial.data.matches(&partial.payload));
    let (tag, share, proof) =
        <(String, Bytes, Bytes)>::abi_decode_params(&partial.payload).unwrap();
    assert_eq!(tag, "rayshomar/partial/v1");
    assert_eq!((tag, &share, &proof).abi_encode_params(), partial.payload);
    let public = &a.authorities[0].finalized.public;
    let party = a.config.parties.len() as u16;
    assert!(verify_partial(
        &public.verification_keys[usize::from(party - 1)],
        party,
        a.tally(),
        &Partial {
            party,
            share: share.to_vec(),
            proof: proof.to_vec()
        },
    ));

    drop(worker);
    let worker = a.worker();
    tick(&worker).await;
    assert_eq!(a.partials().await, [partial]);

    let wrong = keccak256(result_wire([2, 0]));
    let expected = result_wire([1, 1]);
    let exact = keccak256(&expected);
    a.post_authority(0, false).await.unwrap();
    assert!(matches!(
        a.post_authority(0, true).await,
        Err(BoardError::Duplicate)
    ));
    a.attest(0, AttestationSubject::Result, wrong)
        .await
        .unwrap();
    a.attest(2, AttestationSubject::Result, exact)
        .await
        .unwrap();
    tick(&worker).await;
    assert!(a.results().await.is_empty(), "split result attestations");
    a.attest(3, AttestationSubject::Result, exact)
        .await
        .unwrap();
    tick(&worker).await;
    assert!(
        a.results().await.is_empty(),
        "quorum with only one valid partial"
    );

    a.post_authority(1, true).await.unwrap();
    tick(&worker).await;
    let findings: HashMap<_, _> = transitions(&a.c.log().await)
        .filter(|(_, t)| t.action == u8::from(TransitionAction::PartialVerification))
        .map(|(_, t)| PartialVerification::abi_decode(&t.data).unwrap())
        .map(|f| (f.leaf, f.valid))
        .collect();
    for (index, valid) in [(0, false), (1, true)] {
        let party = a.authorities[index].party;
        assert_eq!(
            findings.get(&a.config.parties[usize::from(party - 1)].leaf),
            Some(&valid)
        );
    }
    let [result]: [ElectionResult; 1] = a.results().await.try_into().unwrap();
    assert_eq!(result.result, expected);
    assert_eq!(result.resultHash, exact);
    assert_board_state(
        &db,
        a.c.attempt,
        &a.c.board,
        AttemptState::Finished,
        Phase::Finished,
        None,
    )
    .await;
    assert_shredded(&a.c).await;
    let size = a.c.log().await.len();
    tick(&a.worker()).await;
    assert_eq!(a.c.log().await.len(), size);
}

/// [TD-11] [DF-27] [SM-08] An already-running worker will leave a mismatched
/// quorum alone, then reconcile and shred when another caller posts the attested result.
#[sqlx::test(migrations = "db/migrations")]
async fn running_worker_observes_an_external_result_without_manual_reconciliation(db: PgPool) {
    let a = Attempt::with_posted_tally(&db, 2, false).await;
    let worker = a.worker();
    a.quorum(AttestationSubject::Tally, a.tally_hash).await;
    let (stop, shutdown) = watch::channel(false);
    let running = tokio::spawn(worker.run(Duration::from_millis(20), shutdown));
    tokio::time::timeout(Duration::from_secs(30), async {
        while a.partials().await.is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("running worker did not post the Core partial");
    // An external caller is subject to the board quorum. Core independently decodes its result.
    let external = result_wire([2, 0]);
    a.quorum(AttestationSubject::Result, keccak256(&external))
        .await;
    a.post_authority(0, true).await.unwrap();
    let authority = a.config.parties[usize::from(a.authorities[0].party - 1)].leaf;
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let log = a.c.log().await;
            if transitions(&log)
                .filter(|(_, t)| t.action == u8::from(TransitionAction::PartialVerification))
                .map(|(_, t)| PartialVerification::abi_decode(&t.data).unwrap())
                .any(|finding| finding.leaf == authority && finding.valid)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("running worker did not verify the authority partial");
    assert!(a.results().await.is_empty());
    assert!(share_is_live(&a.c).await);

    a.c.board.post_result(external.clone()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(30), async {
        while outcome(&db, a.c.attempt).await.0 != "finished" {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("running worker did not observe the externally posted result");
    stop.send(true).unwrap();
    running.await.unwrap();
    assert_eq!(
        a.results().await,
        [ElectionResult {
            resultHash: keccak256(&external),
            result: external
        }]
    );
    assert_shredded(&a.c).await;
}

/// [TD-11] [SM-08] Without enough posted parties the attempt fails after the
/// decryption deadline. Invalid findings are informational: two posted parties
/// with no result quorum wait through the result deadline before failing.
#[sqlx::test(migrations = "db/migrations")]
async fn finishing_failures_follow_their_distinct_deadlines_and_shred_custody(db: PgPool) {
    for enough_parties in [false, true] {
        let a = Attempt::with_posted_tally(&db, 2, false).await;
        let worker = a.worker();
        a.quorum(AttestationSubject::Tally, a.tally_hash).await;
        tick(&worker).await;
        assert_eq!(a.partials().await.len(), 1);
        let decryption_deadline = a.posted_at + i64::from(a.deadlines().decryptionWindowSecs);
        let (deadline, reason) = if enough_parties {
            a.post_authority(0, false).await.unwrap();
            for (verifier, counts) in [(0, [1, 1]), (1, [2, 0])] {
                a.attest(
                    verifier,
                    AttestationSubject::Result,
                    keccak256(result_wire(counts)),
                )
                .await
                .unwrap();
            }
            a.set_time(decryption_deadline + 1);
            tick(&worker).await;
            assert_eq!(a.partials().await.len(), 2);
            (
                decryption_deadline + i64::from(a.deadlines().resultWindowSecs),
                INVALID_PARTIALS,
            )
        } else {
            (decryption_deadline, THRESHOLD_NOT_REACHED)
        };
        a.set_time(deadline);
        tick(&worker).await;
        assert_board_state(
            &db,
            a.c.attempt,
            &a.c.board,
            AttemptState::Finishing,
            Phase::Tallying,
            None,
        )
        .await;
        assert!(share_is_live(&a.c).await);
        assert!(a.results().await.is_empty());
        a.set_time(deadline + 1);
        tick(&worker).await;
        assert_failed(&a.c, reason).await;
    }
}

/// [TD-11] The running scheduler posts Core's partial within the decryption window while
/// an earlier attempt is still waiting for its cipher tally upload.
#[sqlx::test(migrations = "db/migrations")]
async fn running_worker_posts_core_partial_while_an_earlier_tally_upload_waits(db: PgPool) {
    let earlier = Attempt::prepare(Attempt::off_chain_ceremony(&db).await, 0, false).await;
    let mut later = Ceremony::new(&db).await;
    later.artifacts = earlier.c.artifacts.clone();
    let later = Attempt::prepare(later, 2, false).await;
    later.post_tally(2).await;
    assert!(Uuid::from(earlier.c.attempt) < Uuid::from(later.c.attempt));

    let (coordinator, lifecycle, _) = later.c.process(Arc::new(InsecureDev));
    let worker = Scheduler::new(
        db.clone(),
        lifecycle.clone(),
        later.c.clock.clone(),
        Arc::new(
            Finishing::new(db.clone(), lifecycle, coordinator).with_tally_checks(true, || true),
        ),
    );
    let (entered, release) = earlier.c.artifacts.hold_upload();
    let (stop, shutdown) = watch::channel(false);
    let running = tokio::spawn(worker.run(Duration::from_millis(20), shutdown));
    tokio::time::timeout(Duration::from_secs(30), entered.notified())
        .await
        .expect("earlier tally did not reach artifact upload");
    later
        .quorum(AttestationSubject::Tally, later.tally_hash)
        .await;
    let deadline = later.posted_at + i64::from(later.deadlines().decryptionWindowSecs);
    later.set_time(deadline);
    let partial = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Some(entry) = later
                .c
                .log()
                .await
                .into_iter()
                .find(|e| e.kind == u8::from(BoardEntryKind::PartialDecryption))
            {
                break entry;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("later attempt did not post a partial while the earlier upload was held");
    assert!(partial.timestamp <= deadline as u64);
    assert_eq!(
        PartialDecryption::abi_decode(&partial.payload)
            .unwrap()
            .leaf,
        B256::ZERO
    );
    assert!(posted_tallies(&earlier.c).await.is_empty());

    stop.send(true).unwrap();
    release.notify_one();
    running.await.unwrap();
}

/// [DF-27] [SM-08] A missing derived partial row cannot prevent a result based on the
/// valid signed partials and exact attestation quorum or block terminal custody cleanup.
#[sqlx::test(migrations = "db/migrations")]
async fn missing_partial_mirror_allows_attested_result_and_terminal_cleanup(db: PgPool) {
    let a = Attempt::with_posted_tally(&db, 2, false).await;
    let worker = a.worker();
    a.quorum(AttestationSubject::Tally, a.tally_hash).await;
    worker.tick().await.unwrap();
    a.post_authority(0, true).await.unwrap();

    let result = result_wire([1, 1]);
    let hash = keccak256(&result);
    a.quorum(AttestationSubject::Result, hash).await;
    let deleted =
        sqlx::query("DELETE FROM partial_decryption WHERE attempt_id = $1 AND party_index = $2")
            .bind(Uuid::from(a.c.attempt))
            .bind(a.authorities[0].party as i16)
            .execute(&db)
            .await
            .unwrap();
    assert_eq!(deleted.rows_affected(), 1);
    assert_eq!(a.partials().await.len(), 2);
    assert!(
        !transitions(&a.c.log().await)
            .any(|(_, t)| t.action == u8::from(TransitionAction::PartialVerification))
    );
    tick(&worker).await;

    assert_eq!(
        a.results().await,
        [ElectionResult {
            resultHash: hash,
            result
        }]
    );
    assert_eq!(outcome(&db, a.c.attempt).await.0, "finished");
    assert_shredded(&a.c).await;
}

/// [DF-26] Managed admission refuses an over-limit, correctly committed inline partial
/// without appending to the signed board or counting the submitting party.
#[sqlx::test(migrations = "db/migrations")]
async fn managed_admission_refuses_an_oversized_inline_partial(db: PgPool) {
    use protocol::finishing::DEV_PARTIAL_LIMIT;

    let a = Attempt::with_posted_tally(&db, 2, false).await;
    a.quorum(AttestationSubject::Tally, a.tally_hash).await;
    tick(&a.worker()).await;
    let before = a.c.log().await.pop().unwrap().entry_hash;
    assert_eq!(a.partials().await.len(), 1);
    let authority = &a.authorities[0];
    let payload: Bytes = (
        "rayshomar/partial/v1",
        Bytes::from(vec![1; 32]),
        Bytes::from(vec![1; 64 * 1024 + 1]),
    )
        .abi_encode_params()
        .into();
    assert!(payload.len() > DEV_PARTIAL_LIMIT);
    let partial = PartialDecryption {
        sessionId: a.c.session_id(),
        leaf: a.config.parties[usize::from(authority.party - 1)].leaf,
        data: reference(&payload, false),
        payload,
    };
    let signature = a.c.sign(authority.who, keccak256(partial.abi_encode()));
    assert!(matches!(
        a.c.board
            .post_partial(
                partial,
                Submitter::Party {
                    signature: signature.into()
                },
            )
            .await,
        Err(BoardError::InvalidPayload(_))
    ));
    assert_eq!(a.c.log().await.pop().unwrap().entry_hash, before);
    assert_eq!(a.partials().await.len(), 1);
    let mirrored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM partial_decryption WHERE attempt_id = $1")
            .bind(Uuid::from(a.c.attempt))
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(mirrored, 1);
}

/// [DF-25] [DF-26] [TD-04] [SM-05] An off-chain tally with a timely quorum must match its
/// commitment before custody opens. The resulting Core partial uses an off-chain reference.
#[sqlx::test(migrations = "db/migrations")]
async fn off_chain_tally_commitment_is_checked_before_core_opens_custody(db: PgPool) {
    let a = Attempt::prepare(Attempt::off_chain_ceremony(&db).await, 2, false).await;
    a.post_tally(2).await;
    let [tally]: [CipherTally; 1] = posted_tallies(&a.c).await.try_into().unwrap();
    let uri = &tally.cipherTally.uri;
    let original = tally_payload(&a.entries);
    let evk = read_evk(&a.ctx, &a.authorities[0].finalized.public.evk).unwrap();
    let mut alternate_entries = a.entries.clone();
    alternate_entries[0] = with_server_key_as_context(evk, || {
        safe_serialize(&FheUint2::try_encrypt_trivial(0u8).unwrap()).unwrap()
    });
    let mismatched = tally_payload(&alternate_entries);
    assert_eq!(mismatched.len(), original.len());
    assert_ne!(mismatched, original);
    a.c.artifacts.set(uri, vec![mismatched]);
    a.quorum(AttestationSubject::Tally, a.tally_hash).await;
    let worker = a.worker();
    a.assert_gated(&worker).await;

    a.c.artifacts.set(uri, vec![original]);
    tick(&worker).await;
    assert!(a.probe.opens.load(Ordering::SeqCst) > 0);
    let [partial]: [PartialDecryption; 1] = a.partials().await.try_into().unwrap();
    assert_eq!(partial.leaf, B256::ZERO);
    assert_eq!(partial.data.strategy, 3);
    assert!(partial.payload.is_empty());
    assert_eq!(partial.data.uri, artifact_uri(partial.data.hash));
    let stored = a.c.artifacts.chunks.lock().unwrap();
    assert!(partial.data.matches(&stored[&partial.data.uri][0]));
}
