//! Conformance tests: safe (de)serialization of the EK, EvK, CRS and ballots (data formats §2).
//! Run with `--features test-keys` (and `--release`: key generation is slow without
//! optimizations).

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::OnceLock;

use protocol::encoding::{Address, B256, U256};
use protocol::fhe::{
    BallotShape, ElectionContext, EntryKind, ObjectKind, SafeDeserialize, TfheObject, TfheParams,
    crs_max_bits, read_ballot, read_tally_entry, safe_deserialize, safe_serialize, test_keys,
};
use tfhe::named::Named;
use tfhe::prelude::*;
use tfhe::zk::CompactPkeCrs;
use tfhe::{CompactPublicKey, FheUint8, FheUint8Id, ProvenCompactCiphertextList, ServerKey};

/// Records the largest single allocation of the current thread, so the tests can show that no
/// reader allocates what hostile bytes claim.
struct PeakAlloc;

thread_local! {
    static PEAK: Cell<usize> = const { Cell::new(0) };
}

fn note(size: usize) {
    let _ = PEAK.try_with(|p| p.set(p.get().max(size)));
}

#[allow(unsafe_code)] // a global allocator is an unsafe trait; this one only forwards to System
unsafe impl GlobalAlloc for PeakAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        // SAFETY: forwarded unchanged.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        // SAFETY: forwarded unchanged.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarded unchanged.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(new_size);
        // SAFETY: forwarded unchanged.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: PeakAlloc = PeakAlloc;

/// Runs `f` and returns its result with the largest single allocation it made on this thread.
fn peak<R>(f: impl FnOnce() -> R) -> (R, usize) {
    PEAK.with(|p| p.set(0));
    let r = f();
    (r, PEAK.with(Cell::get))
}

const PARAMS: TfheParams = TfheParams::V1;

fn shape() -> BallotShape {
    BallotShape(vec![
        EntryKind::Bool,
        EntryKind::Bool,
        EntryKind::Bool,
        EntryKind::Uint(8),
    ])
}

struct Fixture {
    keys: test_keys::TestKeys,
    ballot: ProvenCompactCiphertextList,
}

/// One key set, CRS and ballot for every test of this binary.
fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let bits = crs_max_bits(PARAMS, &shape()).expect("valid shape");
        let keys = test_keys::TestKeys::generate(PARAMS, bits);
        let ballot = test_keys::ballot(
            &keys.ek,
            &keys.crs,
            &shape(),
            &[1, 0, 0, 200],
            b"rayshomar/test/v1",
        );
        Fixture { keys, ballot }
    })
}

fn read_test_ballot(bytes: &[u8]) -> Result<ProvenCompactCiphertextList, protocol::fhe::Error> {
    read_ballot(PARAMS, &fixture().keys.crs, &shape(), bytes)
}

/// Length of the safe-serialization header of a `T` in `bytes` (TFHE-rs 1.8.1, `bincode` with
/// fixed-width integers): `header_version` "0.5", the versioning mode `Versioned` with "0.1",
/// and the type name, each string with a `u64` length.
fn header_len<T: Named>(bytes: &[u8]) -> usize {
    let name = T::NAME.as_bytes();
    let len = 8 + 3 + 4 + 8 + 3 + 8 + name.len();
    assert_eq!(&bytes[..8], 3u64.to_le_bytes(), "header_version length");
    assert_eq!(&bytes[8..11], b"0.5", "header_version");
    assert_eq!(&bytes[11..15], 0u32.to_le_bytes(), "Versioned mode");
    assert_eq!(
        &bytes[15..23],
        3u64.to_le_bytes(),
        "versioning_version length"
    );
    assert_eq!(&bytes[23..26], b"0.1", "versioning_version");
    assert_eq!(
        &bytes[26..34],
        (name.len() as u64).to_le_bytes(),
        "name length"
    );
    assert_eq!(&bytes[34..len], name, "type name");
    len
}

/// [DF-01] An object serializes to the versioned safe-serialization header of its type, reads
/// back, and serializes again to the same bytes (one canonical byte form).
fn round_trip<T: SafeDeserialize>(obj: &T) {
    let bytes = safe_serialize(obj).expect("serialize");
    header_len::<T>(&bytes);
    assert!(bytes.len() as u64 <= T::KIND.size_limit(), "{:?}", T::KIND);
    let back: T = safe_deserialize(&bytes).expect("deserialize");
    assert_eq!(safe_serialize(&back).expect("serialize again"), bytes);
}

/// [DF-01] EK, EvK, CRS and a ballot round-trip through the wrappers with the versioned header.
#[test]
fn objects_round_trip_with_versioned_header() {
    let f = fixture();
    round_trip(&f.keys.ek);
    round_trip(&f.keys.evk);
    round_trip(&f.keys.crs);

    let bytes = safe_serialize(&f.ballot).expect("serialize");
    header_len::<ProvenCompactCiphertextList>(&bytes);
    assert!(bytes.len() as u64 <= ObjectKind::Ballot.size_limit());
    let back = read_test_ballot(&bytes).expect("read ballot");
    assert_eq!(safe_serialize(&back).expect("serialize again"), bytes);
}

/// Hostile variants of valid `bytes`: every proper prefix length in `cuts`, and a flip of one bit
/// at every `step`-th byte (in turn bits 0–7). Calls `check(input, in_header)` for each.
fn hostile(bytes: &[u8], header: usize, step: usize, mut check: impl FnMut(&[u8], bool)) {
    for cut in [
        0,
        1,
        8,
        header / 2,
        header - 1,
        header,
        header + 1,
        bytes.len() / 2,
    ]
    .into_iter()
    .chain([bytes.len() - 1])
    {
        check(&bytes[..cut], true);
    }
    let mut flipped = bytes.to_vec();
    for (n, i) in (0..header)
        .chain((header..bytes.len()).step_by(step))
        .enumerate()
    {
        let bit = 1 << (n % 8);
        flipped[i] ^= bit;
        check(&flipped, i < header);
        flipped[i] ^= bit;
    }
}

/// [DF-02], [SM-04] For each reader: truncated bytes, any bit flip in the header, and bytes whose
/// header claims a 2⁴⁰-byte string are refused with an error. A bit flip elsewhere may decode
/// (key material carries no checksum) but never panics. No input makes a reader allocate more
/// than the kind's size limit.
fn refuses_hostile_bytes<T: TfheObject>(obj: &T, step: usize, read: impl Fn(&[u8]) -> bool) {
    let kind = T::KIND;
    let limit = usize::try_from(kind.size_limit()).expect("limit fits in memory");
    let bytes = safe_serialize(obj).expect("serialize");
    let header = header_len::<T>(&bytes);
    hostile(&bytes, header, step, |input, must_fail| {
        let (ok, peak) = peak(|| read(input));
        assert!(
            !(must_fail && ok),
            "{kind:?}: hostile input of {} bytes accepted",
            input.len()
        );
        assert!(peak <= limit, "{kind:?}: allocated {peak} > limit {limit}");
    });

    let claimed: u64 = 1 << 40;
    let mut lying = bytes.clone();
    lying[..8].copy_from_slice(&claimed.to_le_bytes());
    let (ok, peak) = peak(|| read(&lying));
    assert!(!ok, "{kind:?}: claimed size accepted");
    assert!(
        peak <= limit,
        "{kind:?}: allocated {peak} for a claimed {claimed}"
    );
}

/// [DF-02], [SM-04] The EK reader refuses hostile bytes without panicking or over-allocating.
#[test]
fn ek_reader_refuses_hostile_bytes() {
    refuses_hostile_bytes(&fixture().keys.ek, 97, |b| {
        safe_deserialize::<CompactPublicKey>(b).is_ok()
    });
}

/// [DF-02], [SM-04] The EvK reader refuses hostile bytes without panicking or over-allocating.
/// The EvK is large, so fewer body positions are flipped.
#[test]
fn evk_reader_refuses_hostile_bytes() {
    let evk = &fixture().keys.evk;
    let len = safe_serialize(evk).expect("serialize").len();
    refuses_hostile_bytes(evk, len / 16 + 1, |b| {
        safe_deserialize::<ServerKey>(b).is_ok()
    });
}

/// [DF-02], [SM-04] The CRS reader refuses hostile bytes without panicking or over-allocating.
/// Reading a CRS checks its curve points, which is slow, so fewer body positions are flipped.
#[test]
fn crs_reader_refuses_hostile_bytes() {
    let crs = &fixture().keys.crs;
    let len = safe_serialize(crs).expect("serialize").len();
    refuses_hostile_bytes(crs, len / 64 + 1, |b| {
        safe_deserialize::<CompactPkeCrs>(b).is_ok()
    });
}

/// [DF-02], [SM-04] The ballot reader refuses hostile bytes without panicking or
/// over-allocating.
#[test]
fn ballot_reader_refuses_hostile_bytes() {
    let ballot = &fixture().ballot;
    let limit = usize::try_from(ObjectKind::Ballot.size_limit()).expect("limit fits in memory");
    let bytes = safe_serialize(ballot).expect("serialize");
    let header = header_len::<ProvenCompactCiphertextList>(&bytes);
    hostile(&bytes, header, 13, |input, must_fail| {
        let (r, peak) = peak(|| read_test_ballot(input));
        assert!(
            !(must_fail && r.is_ok()),
            "hostile ballot of {} bytes accepted",
            input.len()
        );
        assert!(peak <= limit, "ballot: allocated {peak} > limit {limit}");
    });

    let claimed: u64 = 1 << 40;
    let mut lying = bytes.clone();
    lying[..8].copy_from_slice(&claimed.to_le_bytes());
    let (r, peak) = peak(|| read_test_ballot(&lying));
    assert!(r.is_err(), "ballot: claimed size accepted");
    assert!(
        peak <= limit,
        "ballot: allocated {peak} for a claimed {claimed}"
    );
}

/// [DF-02], [SM-04] The tally-entry reader refuses hostile bytes without panicking or
/// over-allocating (review M1-5-02).
#[test]
fn tally_entry_reader_refuses_hostile_bytes() {
    let ctx_w8 = ElectionContext {
        chain_id: U256::from(31337),
        bbsc_address: Address::repeat_byte(0xbb),
        attempt: 1,
        ballot_type: "single_choice/v1".into(),
        params_hash: B256::repeat_byte(1),
        ek_hash: B256::repeat_byte(2),
        crs_hash: B256::repeat_byte(3),
        evk_hash: B256::repeat_byte(4),
        tfhe_params: PARAMS,
        revote_policy: 2,
        storage_strategy: 1,
        tally_width: 8,
    };
    let entry = FheUint8::encrypt(3u8, &fixture().keys.client);
    refuses_hostile_bytes(&entry, 7, |b| {
        read_tally_entry::<FheUint8Id>(&ctx_w8, b).is_ok()
    });
}

/// [DF-04] Raw `bincode` bytes of a valid object, plain or versioned, are refused by its reader.
fn refuses_raw_bincode<T: TfheObject>(obj: &T, read: impl Fn(&[u8]) -> bool) {
    let raw = bincode::serialize(obj).expect("bincode");
    assert!(!read(&raw), "{:?}: raw bincode accepted", T::KIND);
    let versioned = bincode::serialize(&obj.versionize()).expect("bincode");
    assert!(
        !read(&versioned),
        "{:?}: versioned bincode accepted",
        T::KIND
    );
}

/// [DF-04] Every reader refuses the raw `bincode` serialization of the legacy prototype.
#[test]
fn raw_bincode_is_refused_by_every_reader() {
    let f = fixture();
    refuses_raw_bincode(&f.keys.ek, |b| {
        safe_deserialize::<CompactPublicKey>(b).is_ok()
    });
    refuses_raw_bincode(&f.keys.evk, |b| safe_deserialize::<ServerKey>(b).is_ok());
    refuses_raw_bincode(&f.keys.crs, |b| {
        safe_deserialize::<CompactPkeCrs>(b).is_ok()
    });
    refuses_raw_bincode(&f.ballot, |b| read_test_ballot(b).is_ok());
}
