use super::*;
use alloy_primitives::Address;
use protocol::encoding::{ElectionConfig, VerifierPolicy, WasmDigest};
use protocol::merkle::LeafEntry;

/// [KG-18] [SM-12] The development manifest applies only to its exact board pins.
#[test]
#[ignore = "pending #44"]
fn unknown_pins_fail_closed() {
    let mut config = ElectionConfig {
        backendId: InsecureDev::ID.into(),
        tfheVersion: "1.8.1".into(),
        ..Default::default()
    };
    trust(&config).unwrap();
    config.backendId.push('x');
    assert!(trust(&config).is_err());
    config.backendId.pop();
    config.wasmDigests.push(WasmDigest::default());
    assert!(trust(&config).is_err());
    config.wasmDigests.clear();
    config.tfheVersion.push('x');
    assert!(trust(&config).is_err());
}

/// [BT-11] [BT-12] [SM-10] [TD-09] Use the actual voter leaves and maximum weight.
#[test]
#[ignore = "pending #44"]
fn width_uses_voter_weights() {
    let mut entries = vec![
        LeafEntry {
            role: 1,
            weight: 1,
            ..Default::default()
        };
        3
    ];
    entries.push(LeafEntry {
        role: 2,
        ..Default::default()
    });
    check_width(&entries, 1, 2).unwrap();
    entries[1].weight = 2;
    assert!(check_width(&entries, 1, 2).is_err());
    check_width(&entries, 1, 4).unwrap();
}

/// [TD-06] [TD-07] [TD-08] [SM-15] Neither duplicates nor result votes open
/// the window. Only the first quorum starts the deadline, and Core posts first.
#[test]
#[ignore = "pending #44"]
fn exact_quorum_and_core_first() {
    let mut c = ElectionConfig {
        verifierPolicy: VerifierPolicy {
            q: 2,
            minCounted: 2,
            verifiers: (1..=3).map(Address::repeat_byte).collect(),
        },
        ..Default::default()
    };
    c.deadlines.attestationWindowSecs = 10;
    c.deadlines.decryptionWindowSecs = 5;
    let hash = B256::repeat_byte(7);
    let vote = |n| Attestation {
        subject: 1,
        verifier: Address::repeat_byte(n),
        attestedHash: hash,
        ..Default::default()
    };
    assert!(Gate::new(&c, hash, 1, 100).is_err());
    let mut gate = Gate::new(&c, hash, 2, 100).unwrap();
    assert!(gate.attest(&vote(4), 101).is_err());
    assert!(
        gate.attest(
            &Attestation {
                attestedHash: B256::ZERO,
                ..vote(1)
            },
            101
        )
        .is_err()
    );
    assert!(gate.attest(&vote(1), 111).is_err());
    gate.attest(&vote(1), 101).unwrap();
    assert!(gate.attest(&vote(1), 102).is_err());
    assert!(
        gate.attest(
            &Attestation {
                subject: 2,
                ..vote(2)
            },
            102
        )
        .is_err()
    );
    assert!(gate.partial(B256::ZERO, 102).is_err());
    gate.attest(&vote(2), 103).unwrap();
    assert!(!gate.open(104).unwrap());
    assert!(gate.partial(hash, 104).is_err());
    gate.partial(B256::ZERO, 104).unwrap();
    gate.attest(&vote(3), 105).unwrap();
    assert!(gate.open(108).unwrap());
    assert!(gate.open(109).is_err());
}

/// [DF-05] [DF-06] [KG-10] Do not read an unbounded object into memory.
#[test]
#[ignore = "pending #44"]
fn signed_length_bounds_the_stream() {
    let mut reader = std::io::Cursor::new(vec![4; 1000]);
    assert!(read_exact_blob(&mut reader, 8).is_err());
    assert!(reader.position() <= 9);
    assert!(read_exact_blob(&mut &[4; 7][..], 8).is_err());
    assert_eq!(read_exact_blob(&mut &[4; 8][..], 8).unwrap(), [4; 8]);
}
