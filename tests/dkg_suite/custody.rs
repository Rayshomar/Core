//! PostgreSQL and KEK custody cases for #156.

use super::*;
use rayshomar_core::secrets::SecretError;
use sqlx::{ConnectOptions, postgres::PgPoolOptions};

const SHARE: &[u8] = b"fixture: opaque Core DSK share";
const SNAPSHOT: &[u8] = b"fixture: private DKG restart state";

#[derive(Debug)]
struct RecordedKek {
    inner: Arc<dyn Kek>,
    envelopes: Mutex<Vec<String>>,
}

impl Kek for RecordedKek {
    fn kek_id(&self) -> String {
        self.inner.kek_id()
    }

    fn wrap(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, SecretError> {
        let wrapped = self.inner.wrap(plaintext, aad)?;
        self.envelopes
            .lock()
            .unwrap()
            .push(alloy_primitives::hex::encode(&wrapped));
        Ok(wrapped)
    }

    fn unwrap(&self, wrapped: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, SecretError> {
        self.inner.unwrap(wrapped, aad)
    }
}

pub(super) async fn initialize(c: &Ceremony) -> Binding {
    initialize_with_election(c, &rules::Election::new(&c.cast, rules::Rules::default())).await
}

async fn initialize_with_election(c: &Ceremony, e: &rules::Election) -> Binding {
    // Seed signed Starting state independently of the DKG coordinator (#157).
    let c_config = ElectionConfig {
        startTime: c.start as u64,
        endTime: (c.start + 86_400) as u64,
        backendId: BACKEND.into(),
        tfheParams: TfheParams::V1.id().into(),
        ..e.config.clone()
    };
    c.board
        .initialize(c_config, e.parties.clone(), e.t, e.eligibility.clone())
        .await
        .unwrap();
    sqlx::query(
        "UPDATE election_attempt SET state = 'starting', backend_id = $2, tfhe_params = $3
                 WHERE id = $1",
    )
    .bind(Uuid::from(c.attempt))
    .bind(BACKEND)
    .bind(TfheParams::V1.id())
    .execute(&c.db)
    .await
    .unwrap();
    sqlx::query("INSERT INTO dkg_session (id, attempt_id, session_id, backend, round, round_deadline, status)
                 VALUES ($1, $2, $3, $4, 0, to_timestamp($5), 'open')
                 ON CONFLICT (attempt_id) DO NOTHING")
        .bind(Uuid::now_v7()).bind(Uuid::from(c.attempt)).bind(c.session_id().as_slice())
        .bind(BACKEND).bind(c.start + i64::from(e.config.deadlines.dkgRoundSecs))
        .execute(&c.db).await.unwrap();
    Binding {
        attempt: c.attempt,
        session: c.session_id(),
        party: 3,
        backend: BACKEND.into(),
    }
}

async fn share_row(
    db: &PgPool,
    attempt: AttemptId,
) -> (i16, Vec<u8>, Option<Vec<u8>>, String, Option<i64>) {
    sqlx::query_as(
        "SELECT party_index, hash, data, kek_id, EXTRACT(EPOCH FROM destroyed_at)::bigint
         FROM core_secret.dsk_share WHERE attempt_id = $1",
    )
    .bind(Uuid::from(attempt))
    .fetch_one(db)
    .await
    .unwrap()
}

/// #156. [SM-02] [SM-06] The frozen attempt binds the only durable share to
/// party n. Wrap identity, retries, wrong contexts and authenticated corruption are observable.
#[sqlx::test(migrations = "db/migrations")]
async fn one_core_share_is_authenticated_and_bound_to_the_attempt(db: PgPool) {
    let c = Ceremony::new(&db).await;
    let binding = initialize(&c).await;
    let other = Ceremony::new(&db).await;
    let other_binding = initialize(&other).await;
    let custody = c.custody();

    for wrong in [
        Binding {
            party: 1,
            ..binding.clone()
        },
        Binding {
            session: other_binding.session,
            ..binding.clone()
        },
        Binding {
            attempt: other_binding.attempt,
            ..binding.clone()
        },
        Binding {
            backend: "unapproved/v1".into(),
            ..binding.clone()
        },
    ] {
        assert!(custody.save_share(&wrong, SHARE).await.is_err());
        assert!(custody.save_snapshot(&wrong, SNAPSHOT).await.is_err());
    }
    custody.save_snapshot(&binding, SNAPSHOT).await.unwrap();
    let restarted = c.custody();
    let snapshot = restarted.load_snapshot(&binding).await.unwrap().unwrap();
    assert_eq!(snapshot.as_slice(), SNAPSHOT);
    let wrong_kek = Custody::new(db.clone(), kek(48).await);
    assert!(wrong_kek.load_snapshot(&binding).await.is_err());

    custody.save_share(&binding, SHARE).await.unwrap();
    let row = share_row(&db, c.attempt).await;
    assert_eq!(row.0, i16::try_from(binding.party).unwrap());
    let wrapped = row.2.as_ref().unwrap();
    assert_ne!(wrapped, SHARE);
    assert!(!wrapped.windows(SHARE.len()).any(|window| window == SHARE));
    assert_eq!(row.1, keccak256(wrapped).as_slice());
    assert_eq!(row.3, c.kek.kek_id());
    assert!(row.4.is_none());
    custody.save_share(&binding, SHARE).await.unwrap();
    assert!(
        custody
            .save_share(&binding, b"conflicting local share")
            .await
            .is_err()
    );
    assert_eq!(share_row(&db, c.attempt).await, row);
    assert_eq!(
        restarted
            .load_share(&binding)
            .await
            .unwrap()
            .unwrap()
            .as_slice(),
        SHARE,
    );
    assert!(restarted.load_snapshot(&binding).await.unwrap().is_none());
    assert!(wrong_kek.load_share(&binding).await.is_err());

    // Recompute the public ciphertext hash, so an integrity check alone cannot pass this case.
    let mut tampered = wrapped.clone();
    *tampered.last_mut().unwrap() ^= 1;
    sqlx::query("UPDATE core_secret.dsk_share SET data = $2, hash = $3 WHERE attempt_id = $1")
        .bind(Uuid::from(c.attempt))
        .bind(&tampered)
        .bind(keccak256(&tampered).as_slice())
        .execute(&db)
        .await
        .unwrap();
    assert!(restarted.load_share(&binding).await.is_err());
    // Moving the intact envelope and its metadata to a second, valid context also fails.
    sqlx::query(
        "UPDATE core_secret.dsk_share SET attempt_id = $2, data = $3, hash = $4
                 WHERE attempt_id = $1",
    )
    .bind(Uuid::from(c.attempt))
    .bind(Uuid::from(other.attempt))
    .bind(wrapped)
    .bind(&row.1)
    .execute(&db)
    .await
    .unwrap();
    assert!(restarted.load_share(&other_binding).await.is_err());
}

/// #156. [SM-08] Cancel and DKG abort shred at the explicit transition. A failed
/// lifecycle commit after the board operation recovers through reconciliation on restart.
#[sqlx::test(migrations = "db/migrations")]
async fn cancel_and_abort_shred_on_transition_or_reconciliation(db: PgPool) {
    for (edge, phase, state) in [
        (Edge::Cancel, Phase::Cancelled, AttemptState::Cancelled),
        (
            Edge::Abort {
                blame: fixtures::blob(21),
            },
            Phase::Failed,
            AttemptState::Failed,
        ),
    ] {
        for interrupted in [false, true] {
            let c = Ceremony::new(&db).await;
            let binding = initialize(&c).await;
            let custody = c.custody();
            custody.save_share(&binding, SHARE).await.unwrap();
            let before = share_row(&db, c.attempt).await;
            let lifecycle = Lifecycle::no_chain_with_clock(
                db.clone(),
                c.cast.f.operator.clone(),
                B256::ZERO,
                c.clock.clone(),
            );
            if interrupted {
                sqlx::query(
                    "ALTER TABLE state_transition ADD CONSTRAINT fixture_interrupt
                            CHECK (to_state NOT IN ('cancelled', 'failed')) NOT VALID",
                )
                .execute(&db)
                .await
                .unwrap();
                assert!(
                    lifecycle
                        .run(c.attempt, edge.clone(), Actor::Core)
                        .await
                        .is_err()
                );
                assert_eq!(c.board.phase().await.unwrap(), phase);
                assert_eq!(outcome(&db, c.attempt).await.0, "starting");
                assert_eq!(share_row(&db, c.attempt).await, before);
                sqlx::query("ALTER TABLE state_transition DROP CONSTRAINT fixture_interrupt")
                    .execute(&db)
                    .await
                    .unwrap();
                Lifecycle::no_chain_with_clock(
                    db.clone(),
                    c.cast.f.operator.clone(),
                    B256::ZERO,
                    c.clock.clone(),
                )
                .reconcile_all()
                .await
                .unwrap();
            } else {
                // A late finalization may win before cancellation, but cannot leave a live share.
                let (transition, _) = tokio::join!(
                    lifecycle.run(c.attempt, edge.clone(), Actor::Core),
                    custody.save_share(&binding, SHARE),
                );
                transition.unwrap();
            }
            assert_eq!(outcome(&db, c.attempt).await.0, state.as_str());
            assert_eq!(c.board.phase().await.unwrap(), phase);
            let shredded = share_row(&db, c.attempt).await;
            assert!(shredded.2.is_none());
            assert!(shredded.4.is_some());
            assert!(custody.save_share(&binding, SHARE).await.is_err());
            assert!(custody.save_snapshot(&binding, SNAPSHOT).await.is_err());
            lifecycle.reconcile(c.attempt).await.unwrap();
            assert_eq!(share_row(&db, c.attempt).await, shredded);
        }
    }
}

/// #156. [SM-08] Terminal reconciliation also deletes an unfinished DKG snapshot.
#[sqlx::test(migrations = "db/migrations")]
async fn cancellation_removes_restart_material_before_finalization(db: PgPool) {
    let c = Ceremony::new(&db).await;
    let binding = initialize(&c).await;
    let custody = c.custody();
    custody.save_snapshot(&binding, SNAPSHOT).await.unwrap();
    c.board.cancel().await.unwrap();
    let lifecycle = Lifecycle::no_chain_with_clock(
        db.clone(),
        c.cast.f.operator.clone(),
        B256::ZERO,
        c.clock.clone(),
    );
    lifecycle.reconcile_all().await.unwrap();
    assert_eq!(outcome(&db, c.attempt).await.0, "cancelled");
    assert!(custody.load_snapshot(&binding).await.unwrap().is_none());
    assert!(custody.save_snapshot(&binding, SNAPSHOT).await.is_err());
}

/// #156. [SM-08] A Finished board ahead of Core's attempt state triggers the same shredding.
#[sqlx::test(migrations = "db/migrations")]
async fn reconciliation_of_an_existing_result_shreds_the_share(db: PgPool) {
    let c = Ceremony::new(&db).await;
    let election = rules::Election::new(&c.cast, rules::Rules::default());
    let binding = initialize_with_election(&c, &election).await;
    let custody = c.custody();
    custody.save_share(&binding, SHARE).await.unwrap();

    let lifecycle = Lifecycle::no_chain_with_clock(
        db.clone(),
        c.cast.f.operator.clone(),
        B256::ZERO,
        c.clock.clone(),
    );
    let cast = &c.cast;
    let attempt = c.attempt;
    let board = &c.board;
    let log = c.log().await;
    append_publication_fixture(&c, &fixtures::keys(), log.last().unwrap()).await;
    let published = c.log().await;
    append_transition_fixture(
        &c,
        TransitionAction::Unlock,
        Bytes::new(),
        published.last().unwrap(),
    )
    .await;
    lifecycle.reconcile(attempt).await.unwrap();
    let voter = rules::Actor::Voter(0);
    let leaf = cast.leaf(voter);
    let mut ballot = rules::draft(cast, voter, election.proof(leaf), b"counted ballot");
    let metadata = ballot_metadata(board.chain_id(), board.address(), leaf);
    let digest = no_chain_ballot_signature_hash(&metadata, keccak256(&ballot.bytes));
    ballot.signature = cast.voters[0].sign_hash(digest).unwrap().to_vec().into();
    board.submit_ballot(ballot).await.unwrap();
    c.at(86_400);
    lifecycle
        .run(attempt, Edge::Close, Actor::Core)
        .await
        .unwrap();
    board
        .post_verification(rules::batch(&[(0, BallotStatus::Verified, 0)]))
        .await
        .unwrap();
    lifecycle
        .run(attempt, Edge::Finish, Actor::Core)
        .await
        .unwrap();
    board.post_tally(rules::tally(1)).await.unwrap();
    for verifier in &cast.verifiers {
        signed_attestation(
            board,
            &**verifier,
            AttestationSubject::Tally,
            rules::tally_hash(),
        )
        .await;
    }
    rules::core_partial(board, 0).await.unwrap();
    let partial = rules::partial(board, cast.f.k1_party().leaf, 0);
    let signature = cast
        .f
        .k1
        .sign_hash(keccak256(partial.abi_encode()))
        .unwrap();
    board
        .post_partial(
            partial,
            Submitter::Party {
                signature: signature.to_vec().into(),
            },
        )
        .await
        .unwrap();
    let result = Bytes::from_static(b"attested result");
    for verifier in &cast.verifiers {
        signed_attestation(
            board,
            &**verifier,
            AttestationSubject::Result,
            keccak256(&result),
        )
        .await;
    }
    board.post_result(result).await.unwrap();
    assert_eq!(outcome(&db, attempt).await.0, "finishing");
    lifecycle.reconcile_all().await.unwrap();
    assert_board_state(
        &db,
        attempt,
        board,
        AttemptState::Finished,
        Phase::Finished,
        None,
    )
    .await;
    let shredded = share_row(&db, attempt).await;
    assert!(shredded.2.is_none());
    assert!(shredded.4.is_some());
    assert!(custody.load_share(&binding).await.unwrap().is_none());
}

/// #156. [SM-07] The documented logical dump and restore omit both a live share
/// and a resumable ceremony. Set RAYSHOMAR_TEST_LOGICAL_BACKUP=1 with matching pg_dump and
/// psql clients on PATH to exercise the subprocesses.
#[sqlx::test(migrations = "db/migrations")]
async fn logical_backup_omits_share_and_restart_secrets(db: PgPool) {
    let c = Ceremony::new(&db).await;
    let share = initialize(&c).await;
    let other = Ceremony::new(&db).await;
    let snapshot = initialize(&other).await;
    let recorder = Arc::new(RecordedKek {
        inner: c.kek.clone(),
        envelopes: Mutex::default(),
    });
    let custody = Custody::new(db.clone(), recorder.clone());
    custody.save_share(&share, SHARE).await.unwrap();
    custody.save_snapshot(&snapshot, SNAPSHOT).await.unwrap();
    assert!(custody.load_share(&share).await.unwrap().is_some());
    assert!(custody.load_snapshot(&snapshot).await.unwrap().is_some());
    let mut secrets = recorder.envelopes.lock().unwrap().clone();
    assert!(secrets.len() >= 2, "both states use the external KEK");
    secrets.extend([SHARE, SNAPSHOT].map(alloy_primitives::hex::encode));
    if std::env::var_os("RAYSHOMAR_TEST_LOGICAL_BACKUP").is_none() {
        return;
    }

    let name = format!("restore_{}", Uuid::now_v7().simple());
    // The identifier is a fixed prefix and a UUID's hexadecimal digits.
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&db)
        .await
        .unwrap();
    let mut source = db.connect_options().to_url_lossy();
    let dest_options = (*db.connect_options()).clone().database(&name);
    let mut destination = dest_options.to_url_lossy();
    // libpq's clients do not accept SQLx's statement-cache parameter.
    for url in [&mut source, &mut destination] {
        let options: Vec<_> = url
            .query_pairs()
            .filter(|(k, _)| k != "statement-cache-capacity")
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        url.query_pairs_mut().clear().extend_pairs(options);
    }
    let restored = tokio::task::spawn_blocking(move || {
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        let dump = Command::new("pg_dump")
            .args(["--exclude-schema=core_secret", "--dbname"])
            .arg(source.as_str())
            .output()
            .unwrap();
        assert!(dump.status.success(), "logical dump failed");
        let sql = std::str::from_utf8(&dump.stdout).unwrap();
        assert!(
            secrets.iter().all(|secret| !sql.contains(secret)),
            "secret bytes were present in the logical backup"
        );
        let mut restore = Command::new("psql")
            .args([
                "--no-psqlrc",
                "--quiet",
                "--set",
                "ON_ERROR_STOP=1",
                "--dbname",
            ])
            .arg(destination.as_str())
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        restore
            .stdin
            .take()
            .unwrap()
            .write_all(&dump.stdout)
            .unwrap();
        assert!(restore.wait().unwrap().success(), "logical restore failed");
    })
    .await;
    let copy = PgPoolOptions::new()
        .connect_with(dest_options)
        .await
        .unwrap();
    let has_schema: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'core_secret')",
    )
    .fetch_one(&copy)
    .await
    .unwrap();
    let original = c.log().await;
    let copy_board = DbBoard::with_clock(
        copy.clone(),
        c.cast.f.operator.clone(),
        c.attempt,
        c.clock.clone(),
    );
    let copy_log = copy_board.log(0).await;
    copy.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE {name}")))
        .execute(&db)
        .await
        .unwrap();
    restored.unwrap();
    assert!(!has_schema);
    assert_eq!(
        copy_log
            .unwrap()
            .iter()
            .map(|e| e.entry_hash)
            .collect::<Vec<_>>(),
        original.iter().map(|e| e.entry_hash).collect::<Vec<_>>(),
    );
}
