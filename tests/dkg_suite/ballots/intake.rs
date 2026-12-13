use super::*;

fn body(ballot: &BallotSubmission) -> Value {
    json!({
        "role": u8::from(ballot.role),
        "kind": u8::from(ballot.kind),
        "credential": ballot.credential,
        "weight": ballot.weight,
        "merkle_proof": ballot.proof,
        "ct": ballot.bytes,
        "signature": ballot.signature,
    })
}

async fn submit(app: &Router, uri: &str, ballot: &BallotSubmission) -> (StatusCode, Value) {
    common::call(app, "POST", uri, None, Some(&body(ballot))).await
}

fn assert_refusal(status: StatusCode, response: &Value) {
    assert!(status.is_client_error(), "{status}: {response}");
    assert!(response["error"].is_string(), "{status}: {response}");
}

/// [DF-05] [DF-13] [DF-20] [BS-03] [BS-04] A signed, eligible ballot returns the
/// operator-signed receipt from the committed entry and leaves the mirror pending.
#[sqlx::test(migrations = "db/migrations")]
async fn intake_receipt_matches_the_signed_entry(db: PgPool) {
    let e = ElectionFixture::open(&db, 2).await;
    let ct = e.ciphertext(VOTER);
    let submission = e.submission(VOTER, &ct);
    let before = e.ceremony.log().await.len();
    let (status, receipt) = submit(&e.app().await, &e.uri(), &submission).await;
    assert!(status.is_success(), "{status}: {receipt}");

    let log = e.ceremony.log().await;
    assert_eq!(log.len(), before + 1);
    let entry = log.last().unwrap();
    assert_eq!(entry.kind, u8::from(BoardEntryKind::Ballot));
    assert_eq!(
        entry.submitter_signature.as_ref(),
        Some(&submission.signature)
    );
    assert_eq!(receipt["seq"], entry.seq);
    assert_eq!(receipt["entry_hash"], json!(entry.entry_hash));
    assert_eq!(receipt["head_hash"], json!(entry.entry_hash));
    let signature: Bytes = serde_json::from_value(receipt["signature"].clone()).unwrap();
    assert_eq!(signature, entry.signature);
    assert_eq!(
        recover(eth_signed_message_hash(entry.entry_hash), &signature),
        Some(e.ceremony.cast.f.operator.address()),
    );
    let ballot = Ballot::abi_decode(&entry.payload).unwrap();
    let voter = e.voter(VOTER);
    let hash = keccak256(&ct);
    assert_eq!(ballot.boardId, e.ceremony.board.address());
    assert_eq!(ballot.leaf, voter);
    assert_eq!(ballot.index, 0);
    assert_eq!(ballot.payload, ct);
    assert_eq!(ballot.payloadHash, hash);
    assert!(ballot.data.matches(&ct));
    assert_eq!(
        e.mirror().await,
        [(0, voter.to_vec(), hash.to_vec(), "on_chain".into(), None)]
    );
}

/// [BS-03] [BS-04] [DF-20] [SM-03] Signature, membership, board and proof-domain refusals
/// cause no append or mirror write.
#[sqlx::test(migrations = "db/migrations")]
async fn intake_refuses_invalid_authentication_and_cross_attempt_replay(db: PgPool) {
    let e = ElectionFixture::open(&db, 2).await;
    let other = ElectionFixture::open(&db, 2).await;
    let app = e.app().await;
    let ct = e.ciphertext(VOTER);
    let valid = e.submission(VOTER, &ct);
    let mut invalid_signature = valid.clone();
    invalid_signature.signature = e.submission(1, &ct).signature;
    let mut invalid_membership = valid.clone();
    invalid_membership.proof = e.proofs[1].clone();
    let wrong_board = other.submission(VOTER, &ct);
    // These last two have good signatures and Merkle proofs on e, but the ciphertext does not.
    let wrong_board_proof = e.submission(VOTER, &other.ciphertext(VOTER));
    let wrong_leaf_proof = e.submission(VOTER, &e.ciphertext(1));

    let before = e.snapshot().await;
    for input in [invalid_signature, invalid_membership, wrong_board] {
        let (status, response) = submit(&app, &e.uri(), &input).await;
        assert_refusal(status, &response);
        assert_eq!(e.snapshot().await, before);
    }
    assert_eq!(e.ceremony.artifacts.fetches.load(Ordering::SeqCst), 0);
    for input in [wrong_board_proof, wrong_leaf_proof] {
        let (status, response) = submit(&app, &e.uri(), &input).await;
        assert_refusal(status, &response);
        assert_eq!(e.snapshot().await, before);
    }
}

/// [BS-25] [BT-09] [DF-02] [DF-03] [DF-24] [SM-04] Sign each invalid encoding as an
/// eligible voter so admission reaches the ciphertext checks.
#[sqlx::test(migrations = "db/migrations")]
async fn intake_refuses_invalid_ciphertext_encodings_and_proof_setting(db: PgPool) {
    let e = ElectionFixture::open(&db, 2).await;
    let app = e.app().await;
    let before = e.snapshot().await;
    let k = keys();
    let mut builder = tfhe::ProvenCompactCiphertextList::builder(&k.tfhe.ek);
    let heavy_prover = builder
        .push(false)
        .push(true)
        .build_with_proof_packed(
            &k.tfhe.crs,
            &metadata(&e.context, e.voter(VOTER)),
            ZkComputeLoad::Proof,
        )
        .unwrap();

    let mut trailing = e.ciphertext(VOTER).to_vec();
    trailing.push(0);
    for ct in [
        Bytes::from_static(b"malformed fixture"),
        trailing.into(),
        e.wrong_shape(VOTER),
        safe_serialize(&heavy_prover).unwrap().into(),
    ] {
        let (status, response) = submit(&app, &e.uri(), &e.submission(VOTER, &ct)).await;
        assert_refusal(status, &response);
        assert_eq!(e.snapshot().await, before);
    }
}

/// [BS-21] [DF-02] [SM-04] Exercise the inclusive decoded limit for the frozen shape and
/// a separate, much larger HTTP body. The bytes at the decoded limit still fail parsing.
#[sqlx::test(migrations = "db/migrations")]
async fn intake_enforces_decoded_and_http_limits(db: PgPool) {
    let e = ElectionFixture::open(&db, 2).await;
    let app = e.app().await;
    let before = e.snapshot().await;
    // The pinned parameters' provisional bound is 20 KiB plus 32 bytes per block.
    // The ballot has one block per candidate.
    let limit = (20 << 10) + 32 * usize::from(CANDIDATES);
    let mut ct = e.ciphertext(VOTER).to_vec();
    assert!(ct.len() < limit);
    ct.resize(limit, 0);
    let (status, response) = submit(&app, &e.uri(), &e.submission(VOTER, &ct)).await;
    assert_refusal(status, &response);
    assert_ne!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "the boundary itself is in range"
    );
    assert_eq!(e.snapshot().await, before);

    ct.push(0);
    let (status, response) = submit(&app, &e.uri(), &e.submission(VOTER, &ct)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{response}");
    assert_eq!(e.snapshot().await, before);

    // Whitespace counts toward the HTTP limit but does not change the decoded ciphertext.
    let mut raw = body(&e.submission(VOTER, b"tiny ciphertext")).to_string();
    raw.extend(std::iter::repeat_n(' ', 4 << 20));
    let request = axum::http::Request::post(e.uri())
        .header("content-type", "application/json")
        .body(axum::body::Body::from(raw))
        .unwrap();
    use tower::ServiceExt;
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(e.snapshot().await, before);
}

/// [BS-14] [BS-15] [BS-16] [BS-23] Valid proofs do not bypass pending or verified
/// single-policy guards, the cap after rejection, or the half-open voting window.
#[sqlx::test(migrations = "db/migrations")]
async fn intake_applies_board_guards_to_valid_proofs(db: PgPool) {
    let e = ElectionFixture::open(&db, 2).await;
    let app = e.app().await;
    let uri = e.uri();
    let ballot = e.submission(VOTER, &e.ciphertext(VOTER));
    let reject = |index| rules::batch(&[(index, BallotStatus::Rejected, rules::REASON)]);
    let before = e.snapshot().await;
    let (status, response) = submit(&app, &uri, &ballot).await;
    assert!(status.is_success(), "{status}: {response}");
    assert_eq!(e.mirror().await.len(), before.1.len() + 1);
    assert_conflict(&e, &app, &uri, &ballot).await; // Pending.
    e.ceremony.board.post_verification(reject(0)).await.unwrap();
    // A rejected ballot permits a retry, but still uses one slot.
    let retry = e.submission(VOTER, &e.ciphertext(VOTER));
    let (status, response) = submit(&app, &uri, &retry).await;
    assert!(status.is_success(), "{status}: {response}");
    e.ceremony.board.post_verification(reject(1)).await.unwrap();
    assert_conflict(&e, &app, &uri, &retry).await; // Cap despite two rejections.

    let verified = e.submission(1, &e.ciphertext(1));
    let (status, response) = submit(&app, &uri, &verified).await;
    assert!(status.is_success(), "{status}: {response}");
    e.ceremony
        .board
        .post_verification(rules::batch(&[(2, BallotStatus::Verified, 0)]))
        .await
        .unwrap();
    assert_conflict(&e, &app, &uri, &verified).await; // Verified, below cap.

    e.at(e.end);
    assert_eq!(e.ceremony.board.phase().await.unwrap(), Phase::Open);
    let at_end = e.submission(2, &e.ciphertext(2));
    assert_conflict(&e, &app, &uri, &at_end).await;
}

async fn assert_conflict(e: &ElectionFixture, app: &Router, uri: &str, ballot: &BallotSubmission) {
    let before = e.snapshot().await;
    let (status, response) = submit(app, uri, ballot).await;
    assert_eq!(status, StatusCode::CONFLICT, "{response}");
    assert_eq!(e.snapshot().await, before);
}

/// [DF-19] [DF-20] The signing helper's JSON is accepted as-is and gets a signed receipt.
#[sqlx::test(migrations = "db/migrations")]
async fn intake_accepts_the_serialized_client_request(db: PgPool) {
    let e = ElectionFixture::open(&db, 2).await;
    let ballot = encryption::encrypt_ballot(
        &e.context,
        &BallotParams::SingleChoice(choices()),
        &keys().ek,
        &keys().crs,
        e.voter(VOTER),
        1,
        &[1],
    )
    .unwrap();
    let actor = rules::Actor::Voter(VOTER);
    let unsigned = rules::draft(&e.ceremony.cast, actor, e.proofs[VOTER].clone(), &ballot.ct);
    let signed = encryption::no_chain_submission(e.ceremony.attempt, unsigned, |digest| {
        e.ceremony.cast.voters[VOTER]
            .sign_hash(digest)
            .unwrap()
            .to_vec()
            .into()
    });
    let request = serde_json::to_value(&signed).unwrap();
    let (status, receipt) =
        common::call(&e.app().await, "POST", &e.uri(), None, Some(&request)).await;
    assert_eq!(status, StatusCode::CREATED, "{receipt}");

    let entry = e.ceremony.log().await.pop().unwrap();
    let signature: Bytes = serde_json::from_value(receipt["signature"].clone()).unwrap();
    assert_eq!(entry.submitter_signature, Some(signed.signature));
    assert_eq!(receipt["seq"], entry.seq);
    assert_eq!(receipt["entry_hash"], json!(entry.entry_hash));
    assert_eq!(receipt["head_hash"], json!(entry.entry_hash));
    assert_eq!(signature, entry.signature);
    assert_eq!(
        recover(eth_signed_message_hash(entry.entry_hash), &signature),
        Some(e.ceremony.cast.f.operator.address()),
    );
}

/// [DF-19] Equivalent hex spellings are rejected before the canonical signed request is admitted.
#[sqlx::test(migrations = "db/migrations")]
async fn intake_refuses_noncanonical_hex_in_the_signed_client_request(db: PgPool) {
    let e = ElectionFixture::open(&db, 2).await;
    let ct = e.ciphertext(VOTER);
    let unsigned = rules::draft(
        &e.ceremony.cast,
        rules::Actor::Voter(VOTER),
        e.proofs[VOTER].clone(),
        &ct,
    );
    let signed = encryption::no_chain_submission(e.ceremony.attempt, unsigned, |digest| {
        e.ceremony.cast.voters[VOTER]
            .sign_hash(digest)
            .unwrap()
            .to_vec()
            .into()
    });
    let canonical = serde_json::to_value(&signed).unwrap();
    let app = e.app().await;
    let uri = e.uri();
    let before = e.snapshot().await;
    for path in ["/ct", "/credential", "/signature", "/merkle_proof/0"] {
        let hex = canonical.pointer(path).unwrap().as_str().unwrap();
        let digits = hex.strip_prefix("0x").unwrap();
        let uppercase = format!("0x{}", digits.to_ascii_uppercase());
        assert_ne!(uppercase, hex, "{path} lacks lowercase hex letters");
        for alternate in [uppercase.as_str(), digits] {
            let mut request = canonical.clone();
            *request.pointer_mut(path).unwrap() = json!(alternate);
            let (status, response) = common::call(&app, "POST", &uri, None, Some(&request)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {response}");
            assert_eq!(e.snapshot().await, before, "{path}");
        }
    }

    let (status, receipt) = common::call(&app, "POST", &uri, None, Some(&canonical)).await;
    assert_eq!(status, StatusCode::CREATED, "{receipt}");
    let after = e.snapshot().await;
    assert_eq!(after.0.len(), before.0.len() + 1);
    assert_eq!(after.1.len(), before.1.len() + 1);
}

/// [BS-14] [SM-03] The attempt can stop during cold verification and the successful proof
/// cannot append after the stop.
#[sqlx::test(migrations = "db/migrations")]
async fn intake_rechecks_phase_after_preverification(db: PgPool) {
    let e = ElectionFixture::open(&db, 2).await;
    let app = e.app().await;
    let uri = e.uri();
    let ballot = e.submission(VOTER, &e.ciphertext(VOTER));
    let before = e.snapshot().await;
    let (entered, release) = e.ceremony.artifacts.hold(&keys().publication.evk.uri);
    let request = tokio::spawn(async move { submit(&app, &uri, &ballot).await });
    tokio::time::timeout(Duration::from_secs(30), entered.notified())
        .await
        .expect("preverification did not fetch the cold EvK");
    tokio::time::timeout(
        Duration::from_secs(5),
        e.lifecycle.run(e.ceremony.attempt, Edge::Stop, Actor::Core),
    )
    .await
    .expect("preverification held the append lock")
    .unwrap();
    let stopped = e.snapshot().await;
    assert_eq!(stopped.0.len(), before.0.len() + 1);
    assert_eq!(stopped.1, before.1);
    assert_eq!(e.ceremony.board.phase().await.unwrap(), Phase::Closed);
    release.notify_one();

    let (status, response) = tokio::time::timeout(Duration::from_secs(90), request)
        .await
        .expect("submission did not finish")
        .unwrap();
    assert_eq!(status, StatusCode::CONFLICT, "{response}");
    assert_eq!(e.snapshot().await, stopped);
}
