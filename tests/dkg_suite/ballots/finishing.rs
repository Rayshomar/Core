//! Canonical tally publication through the signed no-chain scheduler.

use protocol::ballot::tally::{CountedBallot, tally_v1};
use protocol::finishing::check_tally_reference;
use tfhe::prelude::*;
use tfhe::{FheUint2, FheUint2Id, with_server_key_as_context};

use super::super::finishing::{posted_tallies, tally_wire};
use super::*;
use rayshomar_core::workers::finishing::Finishing;

fn scheduler(e: &ElectionFixture, listed: bool, check_reference: fn() -> bool) -> Scheduler {
    let finishing = Finishing::new(
        e.ceremony.db.clone(),
        e.lifecycle.clone(),
        e.coordinator.clone(),
    )
    .with_tally_checks(listed, check_reference);
    Scheduler::new(
        e.ceremony.db.clone(),
        e.lifecycle.clone(),
        e.ceremony.clock.clone(),
        Arc::new(finishing),
    )
}

async fn close(e: &ElectionFixture) {
    e.at(e.end + 1);
    e.scheduler.tick().await.unwrap();
    assert_eq!(e.ceremony.board.phase().await.unwrap(), Phase::Closed);
}

fn vote(e: &ElectionFixture, voter: usize, choices: &[u64]) -> Bytes {
    let k = keys();
    safe_serialize(&test_keys::ballot(
        &k.tfhe.ek,
        &k.tfhe.crs,
        &super::choices().shape(),
        choices,
        &metadata(&e.context, e.voter(voter)),
    ))
    .unwrap()
    .into()
}

fn keys_for_tally() -> ElectionKeys<'static> {
    let k = &keys().tfhe;
    ElectionKeys {
        ek: &k.ek,
        evk: &k.evk,
        crs: &k.crs,
    }
}

/// [BT-06] [BT-15] Under single, a pending ballot blocks publication. Verified
/// but arithmetically invalid ballots are counted and sanitized, rejected ballots are excluded,
/// and board index order determines the canonical input.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #42"]
async fn tally_sanitizes_verified_ballots_and_commits_the_ordered_counted_list(db: PgPool) {
    let e = ElectionFixture::open(&db, 1).await;
    let c = &e.ceremony;
    let inputs = [vote(&e, 2, &[1, 1]), e.wrong_shape(0), vote(&e, 1, &[0, 1])];
    for (voter, ct) in [2, 0, 1].into_iter().zip(&inputs) {
        c.board
            .submit_ballot(e.submission(voter, ct))
            .await
            .unwrap();
    }
    let params = BallotParams::SingleChoice(choices());
    let keys = keys_for_tally();
    assert!(
        verify_ballot(
            &e.context,
            e.voter(2),
            keccak256(&inputs[0]),
            &inputs[0],
            &choices().shape(),
            &keys
        )
        .is_ok()
    );
    close(&e).await;
    c.board
        .post_verification(rules::batch(&[
            (2, BallotStatus::Verified, 0),
            (0, BallotStatus::Verified, 0),
        ]))
        .await
        .unwrap();

    let worker = scheduler(&e, true, || true);
    worker.tick().await.unwrap();
    assert!(posted_tallies(c).await.is_empty());
    assert_eq!(outcome(&db, c.attempt).await.0, "stopped");
    c.board
        .post_verification(rules::batch(&[(1, BallotStatus::Rejected, rules::REASON)]))
        .await
        .unwrap();
    // Enter Finishing without a tally worker. A newly started process must find it.
    e.scheduler.tick().await.unwrap();
    assert_eq!(outcome(&db, c.attempt).await.0, "finishing");
    let worker = scheduler(&e, true, || true);
    worker.tick().await.unwrap();
    worker.tick().await.unwrap();

    let [published]: [CipherTally; 1] = posted_tallies(c).await.try_into().unwrap();
    let counted = [0, 2].map(|index| CountedBallot {
        leaf: e.voter(if index == 0 { 2 } else { 1 }),
        weight: 1,
        ct: &inputs[index],
    });
    let expected = tally_v1::<FheUint2Id>(&e.context, &params, &counted, &keys).unwrap();
    let plain: Vec<u8> = expected
        .iter()
        .map(|ct| ct.decrypt(&super::keys().tfhe.client))
        .collect();
    assert_eq!(
        plain,
        [0, 1],
        "the well-formed two-choice ballot must contribute zero"
    );
    let entries: Vec<Bytes> = expected
        .iter()
        .map(|ct| safe_serialize(ct).unwrap().into())
        .collect();
    assert_tally(&published, &[0, 2], &entries);
}

/// [TD-16] [DF-25] Empty input still gets a normal signed tally: an empty list and
/// width-specific serialized trivial zeros for every candidate.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #42"]
async fn empty_count_publishes_the_configured_zero_tally(db: PgPool) {
    let e = ElectionFixture::open(&db, 1).await;
    close(&e).await;
    let worker = scheduler(&e, true, check_tally_reference);
    worker.tick().await.unwrap();
    worker.tick().await.unwrap();
    let [published]: [CipherTally; 1] = posted_tallies(&e.ceremony).await.try_into().unwrap();

    assert_eq!(e.context.tally_width, 2);
    let zero = with_server_key_as_context(keys().tfhe.evk.clone(), || {
        safe_serialize(&FheUint2::try_encrypt_trivial(0u8).unwrap()).unwrap()
    });
    assert_tally(
        &published,
        &[],
        &vec![Bytes::from(zero); usize::from(CANDIDATES)],
    );
    assert_eq!(e.ceremony.board.phase().await.unwrap(), Phase::Tallying);
}

fn assert_tally(published: &CipherTally, indices: &[u64], entries: &[Bytes]) {
    let counted_bytes = indices.to_vec().abi_encode();
    assert_eq!(published.countedCount as usize, indices.len());
    assert_eq!(published.countedIndices, indices);
    assert_eq!(published.countedListHash, keccak256(&counted_bytes));
    assert!(published.countedList.matches(&counted_bytes));
    let payload = tally_wire(entries);
    assert_eq!(published.cipherTallyBytes, payload);
    assert!(published.cipherTally.matches(&payload));
    assert_eq!(published.cipherTally.strategy, 1);
}

/// [BT-16] The actual built-in self-test reproduces the pinned computation digests,
/// independently of Core's listed-platform restriction.
#[test]
#[ignore = "pending #42"]
fn built_in_reference_passes() {
    assert!(check_tally_reference());
}

/// [BT-16] [BT-17] Mismatched reference digests block publication for both input
/// shapes. An unlisted Core platform stays blocked even with matching digests.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #42"]
async fn mismatched_reference_or_unlisted_platform_keeps_the_tally_off_board(db: PgPool) {
    static CHECKS: AtomicUsize = AtomicUsize::new(0);
    for nonempty in [false, true] {
        let e = ElectionFixture::open(&db, 1).await;
        let c = &e.ceremony;
        if nonempty {
            let ct = e.ciphertext(0);
            c.board.submit_ballot(e.submission(0, &ct)).await.unwrap();
        }
        close(&e).await;
        if nonempty {
            c.board
                .post_verification(rules::batch(&[(0, BallotStatus::Verified, 0)]))
                .await
                .unwrap();
        }
        let before = CHECKS.load(Ordering::SeqCst);
        let mismatch = scheduler(&e, true, || {
            CHECKS.fetch_add(1, Ordering::SeqCst);
            false
        });
        mismatch.tick().await.unwrap();
        mismatch.tick().await.unwrap();
        assert!(CHECKS.load(Ordering::SeqCst) > before);
        assert!(posted_tallies(c).await.is_empty(), "nonempty={nonempty}");

        let unlisted = scheduler(&e, false, || true);
        unlisted.tick().await.unwrap();
        unlisted.tick().await.unwrap();
        assert!(posted_tallies(c).await.is_empty(), "nonempty={nonempty}");
        assert_eq!(c.board.phase().await.unwrap(), Phase::Closed);
        // Keep a later tick for this database from also selecting this attempt.
        let listed = scheduler(&e, true, || true);
        listed.tick().await.unwrap();
        listed.tick().await.unwrap();
        assert_eq!(posted_tallies(c).await.len(), 1);
    }
}
