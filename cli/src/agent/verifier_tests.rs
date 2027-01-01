use super::verifier::{counted, match_tally};
use super::*;
use protocol::board::{BallotStatus::*, PublishedKeys};
use protocol::encoding::{VerifierPolicy, WasmDigest};

/// [SM-17] [SM-18] A false rejection matters as much as a false acceptance.
/// With re-voting, only a later verified ballot of the same leaf can witness a skip.
#[test]
#[ignore = "pending #45"]
fn independent_verdicts_and_latest_valid_indices() {
    let a = B256::repeat_byte(1);
    let b = B256::repeat_byte(2);
    let single = [(a, Rejected, 1), (b, Verified, 0), (a, Verified, 0)];
    assert_eq!(counted(1, &single, &[false, true, true]).unwrap(), [1, 2]);
    assert!(counted(1, &single, &[true, true, true]).is_err());
    assert!(counted(1, &single, &[false, false, true]).is_err());
    let mut last = [
        (a, Skipped, 2),
        (b, Verified, 0),
        (a, Verified, 0),
        (a, Rejected, 1),
    ];
    assert_eq!(
        counted(2, &last, &[true, true, true, false]).unwrap(),
        [1, 2]
    );
    assert!(counted(1, &last, &[true, true, true, false]).is_err());
    last[0].2 = 1;
    assert!(counted(2, &last, &[false, true, true, false]).is_err());
    last[0] = (a, Verified, 0);
    assert_eq!(
        counted(2, &last, &[true, true, true, false]).unwrap(),
        [1, 2]
    );
    assert!(counted(2, &last, &[true, true, true, true]).is_err());
}

/// [SM-18] [DF-25] Reproducing just one commitment is insufficient.
#[test]
#[ignore = "pending #45"]
fn both_commitments_must_match() {
    let mut tally = CipherTally {
        countedIndices: vec![0, 2],
        ..Default::default()
    };
    tally.cipherTally.hash = B256::repeat_byte(7);
    match_tally(&tally, &[0, 2], tally.cipherTally.hash).unwrap();
    assert!(match_tally(&tally, &[1, 2], tally.cipherTally.hash).is_err());
    assert!(match_tally(&tally, &[0, 2], B256::ZERO).is_err());
}

/// [KG-16] [KG-17] [SM-10] [BT-11] [BT-12] Signed development pins, width
/// and the dealer transcript must all agree with independently reconstructed inputs.
#[test]
#[ignore = "pending #45"]
fn audit_bindings() {
    let mut c = ElectionConfig {
        backendId: InsecureDev::ID.into(),
        tfheVersion: "1.8.1".into(),
        ..Default::default()
    };
    trust(&c).unwrap();
    c.wasmDigests.push(WasmDigest::default());
    assert!(trust(&c).is_err());
    c.wasmDigests.clear();
    c.backendId = "unknown".into();
    assert!(trust(&c).is_err());
    let entries = vec![
        LeafEntry {
            role: 1,
            weight: 1,
            ..Default::default()
        };
        4
    ];
    assert!(check_width(&entries, 1, 2).is_err());
    check_width(&entries, 1, 4).unwrap();
    let blob = |b: u8| BlobRef {
        strategy: 1,
        size: 1,
        hash: keccak256([b]),
        ..Default::default()
    };
    let outputs = dkg::PublicOutputs {
        ek: vec![1].into(),
        evk: vec![2].into(),
        crs: vec![3].into(),
        verification_keys: vec![vec![4], vec![5]],
        backend_data: vec![],
    };
    let hash = B256::repeat_byte(9);
    let mut keys = PublishedKeys {
        ek: blob(1),
        evk: blob(2),
        crs: blob(3),
        vks: vec![blob(4), blob(5)],
        transcriptHash: hash,
    };
    keys.evk.strategy = 3;
    check_publication(&keys, &outputs, hash, 1).unwrap();
    assert!(check_publication(&keys, &outputs, B256::ZERO, 1).is_err());
    keys.vks.reverse();
    assert!(check_publication(&keys, &outputs, hash, 1).is_err());
}

/// [TD-15] [DF-27] Result votes are distinct, timely and specific to one result.
#[test]
#[ignore = "pending #45"]
fn result_quorum_binds_exact_bytes() {
    use protocol::board::{AttestationSubject, ElectionResult};
    let mut c = ElectionConfig {
        verifierPolicy: VerifierPolicy {
            q: 2,
            minCounted: 2,
            verifiers: (1..=3).map(Address::repeat_byte).collect(),
        },
        ..Default::default()
    };
    c.deadlines.attestationWindowSecs = 10;
    c.deadlines.decryptionWindowSecs = 10;
    c.deadlines.resultWindowSecs = 10;
    let mut gate = Gate::new(&c, B256::ZERO, 2, 100).unwrap();
    let result = Bytes::from_static(b"result");
    let hash = keccak256(&result);
    let vote = |n, subject: AttestationSubject, attested| Attestation {
        verifier: Address::repeat_byte(n),
        subject: subject.into(),
        attestedHash: attested,
        ..Default::default()
    };
    for n in [1, 2] {
        gate.attest(&vote(n, AttestationSubject::Tally, B256::ZERO), 101)
            .unwrap();
    }
    let exact = |n| vote(n, AttestationSubject::Result, hash);
    let posted = ElectionResult {
        resultHash: hash,
        result: result.clone(),
    };
    gate.attest(&exact(1), 110).unwrap();
    assert!(gate.attest(&exact(1), 111).is_err());
    gate.attest(&vote(2, AttestationSubject::Result, B256::ZERO), 112)
        .unwrap();
    assert!(gate.check_result(&posted, &result, 120).is_err());
    assert!(gate.attest(&exact(3), 122).is_err());
    gate.attest(&exact(3), 121).unwrap();
    gate.check_result(&posted, &result, 121).unwrap();
    assert!(gate.check_result(&posted, b"other", 121).is_err());
}
