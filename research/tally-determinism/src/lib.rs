//! Seeded harness for [review FEAS-03](../../docs/reviews/2026-10-11-security-ux-review.md#feas-03-tally-recomputation-must-be-bit-exact):
//! runs the pipeline of [ballot types §1.1](../../docs/protocols/ballot-types.md#11-from-ballot-to-tally)
//! (expand → `Valid` → `select` → widen → sum) on *N* one-hot `single_choice` ballots and
//! hashes the canonical bytes of every stage, so runs on different machines, thread counts and
//! builds can be compared byte for byte.
//!
//! Evidence for [BT-06] (`Valid` and the tally as deterministic functions of the public inputs).
//! Ballots are expanded in the sanitizing mode, with the casting key of the server key [BT-09].
//!
//! Research code only: it generates and holds the client key and decrypts the tally to check
//! it, which Core never does (P3).

pub mod compare;
pub mod env;
pub mod summary;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::Instant;
use tfhe::core_crypto::commons::generators::DeterministicSeeder;
use tfhe::core_crypto::commons::math::random::DefaultRandomGenerator;
use tfhe::core_crypto::prelude::NormalizedHammingWeightBound;
use tfhe::integer::{RadixCiphertext, ServerKey as IntegerServerKey};
use tfhe::named::Named;
use tfhe::prelude::*;
use tfhe::shortint::engine::ShortintEngine;
use tfhe::shortint::parameters::{
    PARAM_GPU_MULTI_BIT_GROUP_4_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
};
use tfhe::xof_key_set::CompressedXofKeySet;
use tfhe::zk::{CompactPkeCrs, ZkComputeLoad};
use tfhe::{
    ClientKey, CompactPublicKey, ConfigBuilder, FheBool, FheUint8, FheUint16, FheUint32, FheUint64,
    ProvenCompactCiphertextList, Seed, ServerKey, Tag, Versionize, set_server_key,
};

/// Error type that crosses rayon threads.
pub type Error = Box<dyn std::error::Error + Send + Sync>;
/// Result with [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

/// Version of the report layout; `compare` refuses other versions.
pub const SCHEMA: u32 = 1;
/// Metadata bound into every ballot proof.
pub const METADATA: &[u8] = b"rayshomar/tally-determinism/v1";
const SERIALIZE_LIMIT: u64 = 1 << 34;

/// PBS kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Pbs {
    /// `PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128` (src/Design.md §12).
    Classic,
    /// `PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128`, the only multi-bit
    /// set of TFHE-rs 1.8.1 with a casting key from the PKE parameters; it also runs on CPU.
    Multibit,
}

/// Shape of the sum over ballots, per tally entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Order {
    /// Left fold in ballot order.
    Sequential,
    /// Fixed balanced binary tree (pairs of neighbours, level by level); levels run in parallel.
    Tree,
    /// `rayon` parallel reduction: the tree shape depends on work stealing.
    Rayon,
}

/// Carry handling in the sum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Carry {
    /// `add_parallelized`: carries propagated after every addition.
    Propagate,
    /// `smart_add_parallelized`: carries propagated only when the carry space would overflow,
    /// then once at the end.
    Lazy,
}

/// The run's knobs; with the same knobs two runs must produce the same report digests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, clap::Args)]
pub struct Knobs {
    /// Seed of keys, CRS and ballots.
    #[arg(long, default_value_t = 1)]
    pub seed: u64,
    /// Number of ballots N.
    #[arg(long, default_value_t = 16)]
    pub n: usize,
    /// Entries per ballot L (candidates), at most 255.
    #[arg(long, default_value_t = 4)]
    pub l: usize,
    /// Tally width W in bits: 8, 16, 32 or 64.
    #[arg(long, default_value_t = 16)]
    pub w: u32,
    /// PBS kind.
    #[arg(long, value_enum, default_value_t = Pbs::Classic)]
    pub pbs: Pbs,
    /// `set_deterministic_pbs_execution` (no-op for classic PBS).
    #[arg(long, default_value = "on", value_parser = parse_on_off, action = clap::ArgAction::Set)]
    pub deterministic_pbs: bool,
    /// Shape of the sum.
    #[arg(long, value_enum, default_value_t = Order::Sequential)]
    pub order: Order,
    /// Carry handling in the sum.
    #[arg(long, value_enum, default_value_t = Carry::Propagate)]
    pub carry: Carry,
    /// Rayon pool size; 0 keeps rayon's default (one per logical CPU).
    #[arg(long, default_value_t = 0)]
    pub threads: usize,
}

fn parse_on_off(s: &str) -> std::result::Result<bool, String> {
    match s {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(format!("expected on or off, got {s}")),
    }
}

impl Default for Knobs {
    fn default() -> Self {
        Self {
            seed: 1,
            n: 16,
            l: 4,
            w: 16,
            pbs: Pbs::Classic,
            deterministic_pbs: true,
            order: Order::Sequential,
            carry: Carry::Propagate,
            threads: 0,
        }
    }
}

impl Knobs {
    /// File stem naming the knobs, used for default report paths.
    pub fn name(&self) -> String {
        fn e(v: impl Serialize) -> String {
            serde_json::to_value(v)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        }
        format!(
            "s{}-{}-det{}-{}-{}-t{}-n{}-l{}-w{}",
            self.seed,
            e(self.pbs),
            if self.deterministic_pbs { "on" } else { "off" },
            e(self.order),
            e(self.carry),
            self.threads,
            self.n,
            self.l,
            self.w
        )
    }
}

/// One run: knobs, environment, a SHA-256 of the canonical bytes of every input and stage.
#[derive(Debug, Serialize, Deserialize)]
pub struct Report {
    /// [`SCHEMA`].
    pub schema: u32,
    /// Knobs of the run.
    pub knobs: Knobs,
    /// Machine, build and library versions.
    pub environment: env::Environment,
    /// Hashes of the seed-derived inputs.
    pub inputs: InputDigests,
    /// Hashes of every computation stage.
    pub stages: Stages,
    /// Decrypted tally against the plaintext count.
    pub check: Check,
    /// Wall-clock milliseconds per step.
    pub timings_ms: BTreeMap<String, u128>,
}

/// SHA-256 (hex) of each input's `safe_serialize` bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputDigests {
    /// `ClientKey` (local research key).
    pub client_key: String,
    /// `CompressedXofKeySet`: compact public key and server key, compressed (standard domain).
    pub key_set: String,
    /// `CompactPublicKey` decompressed from the key set.
    pub compact_public_key: String,
    /// `CompactPkeCrs`.
    pub crs: String,
    /// Each ballot's `ProvenCompactCiphertextList`.
    pub ballots: Vec<String>,
}

/// SHA-256 (hex) of each intermediate value's `safe_serialize` bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stages {
    /// Decompressed `ServerKey` (bootstrapping keys in the Fourier domain, so it may differ
    /// across machines although the compressed key set does not), before the PBS flag is set.
    pub server_key: String,
    /// Per ballot, per entry: the expanded `FheBool`.
    pub expanded: Vec<Vec<String>>,
    /// Per ballot: `Valid` bit.
    pub valid: Vec<String>,
    /// Per ballot, per entry: `select(valid, m, 0)`.
    pub sanitized: Vec<Vec<String>>,
    /// Per ballot, per entry: the `FheUint<W>` cast.
    pub widened: Vec<Vec<String>>,
    /// Per entry: the cipher tally.
    pub tally: Vec<String>,
}

/// Correctness check of the run.
#[derive(Debug, Serialize, Deserialize)]
pub struct Check {
    /// Plaintext ballots.
    pub ballots: Vec<Vec<u8>>,
    /// Number of valid (one-hot) ballots.
    pub valid_ballots: usize,
    /// Plaintext tally of the valid ballots.
    pub expected: Vec<u64>,
    /// Decrypted cipher tally.
    pub decrypted: Vec<u64>,
    /// `expected == decrypted`.
    pub ok: bool,
}

/// TFHE configuration of a PBS kind: compute, PKE and casting parameters.
pub fn config(pbs: Pbs) -> tfhe::Config {
    match pbs {
        Pbs::Classic => {
            ConfigBuilder::with_custom_parameters(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128)
                .use_dedicated_compact_public_key_parameters((
                    PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                    PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                ))
                .build()
        }
        Pbs::Multibit => ConfigBuilder::with_custom_parameters(
            PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        )
        .use_dedicated_compact_public_key_parameters((
            PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            PARAM_GPU_MULTI_BIT_GROUP_4_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        ))
        .build(),
    }
}

/// Domain-separated 32 bytes from the run seed.
fn derive(seed: u64, label: &str, i: usize) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"rayshomar/tally-determinism/v1/")
        .chain_update(label)
        .chain_update([0])
        .chain_update(seed.to_le_bytes())
        .chain_update((i as u64).to_le_bytes())
        .finalize()
        .into()
}

/// Replaces this thread's shortint engine (the randomness behind CRS generation and proofs)
/// with one seeded from `bytes`.
fn reseed_engine(bytes: [u8; 32]) {
    let seed = Seed(u128::from_le_bytes(bytes[..16].try_into().unwrap()));
    let mut seeder = DeterministicSeeder::<DefaultRandomGenerator>::new(seed);
    ShortintEngine::with_thread_local_mut(|e| *e = ShortintEngine::new_from_seeder(&mut seeder));
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-256 (hex) of `obj`'s `safe_serialize` bytes, the canonical form persisted and hashed.
pub fn digest<T: Serialize + Versionize + Named>(obj: &T) -> String {
    let mut h = Sha256::new();
    tfhe::safe_serialization::safe_serialize(obj, &mut h, SERIALIZE_LIMIT)
        .expect("safe_serialize into a hasher");
    hex(&h.finalize())
}

/// Plaintext one-hot ballots from the seed. Every fourth ballot from index 1 is all zeros and
/// every fourth from index 2 has two ones (when L ≥ 2), so `Valid` must zero them.
pub fn plaintext_ballots(seed: u64, n: usize, l: usize) -> Vec<Vec<bool>> {
    (0..n)
        .map(|i| {
            let r = derive(seed, "choice", i);
            let a = u64::from_le_bytes(r[..8].try_into().unwrap()) as usize % l;
            let mut v = vec![false; l];
            match i % 4 {
                1 => {}
                2 if l >= 2 => {
                    let b = u64::from_le_bytes(r[8..16].try_into().unwrap()) as usize % (l - 1);
                    v[a] = true;
                    v[(a + 1 + b) % l] = true;
                }
                _ => v[a] = true,
            }
            v
        })
        .collect()
}

/// Seed-derived inputs of a run.
pub struct Inputs {
    /// Local research key.
    pub client_key: ClientKey,
    /// Public key the ballots are encrypted under.
    pub public_key: CompactPublicKey,
    /// Decompressed server key, PBS flag not set yet.
    pub server_key: ServerKey,
    /// CRS of the ballot proofs.
    pub crs: CompactPkeCrs,
    /// Plaintext ballots.
    pub plain: Vec<Vec<bool>>,
    /// Encrypted, proven ballots.
    pub ballots: Vec<ProvenCompactCiphertextList>,
    /// Their digests.
    pub digests: InputDigests,
}

/// Builds keys, CRS and ballots from the seed. Each is deterministic: keys from a
/// `CompressedXofKeySet` seed, the CRS and proofs from a reseeded engine, ciphertexts from
/// `build_with_proof_packed_seeded` (review FEAS-07).
pub fn build_inputs(k: &Knobs) -> Result<Inputs> {
    let config = config(k.pbs);
    let (client_key, key_set) = CompressedXofKeySet::generate(
        config,
        derive(k.seed, "keys", 0).to_vec(),
        128,
        NormalizedHammingWeightBound::new(0.8).unwrap(),
        Tag::default(),
    )?;
    let (public_key, server_key) = key_set.decompress().into_raw_parts();

    // An FheBool takes one block of 2 message bits.
    reseed_engine(derive(k.seed, "crs", 0));
    let crs = CompactPkeCrs::from_config(config, 2 * k.l)?;

    let plain = plaintext_ballots(k.seed, k.n, k.l);
    let ballots = plain
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let mut b = ProvenCompactCiphertextList::builder(&public_key);
            for &m in v {
                b.push(m);
            }
            reseed_engine(derive(k.seed, "proof", i));
            b.build_with_proof_packed_seeded(
                &crs,
                METADATA,
                ZkComputeLoad::Proof,
                &derive(k.seed, "ballot", i),
            )
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;

    let digests = InputDigests {
        client_key: digest(&client_key),
        key_set: digest(&key_set),
        compact_public_key: digest(&public_key),
        crs: digest(&crs),
        ballots: ballots.iter().map(digest).collect(),
    };
    Ok(Inputs {
        client_key,
        public_key,
        server_key,
        crs,
        plain,
        ballots,
        digests,
    })
}

/// Runs `$body` with `$T` the `FheUint` of width `$w` and `$C` its clear type.
macro_rules! by_width {
    ($w:expr, $T:ident, $C:ident => $body:expr) => {
        match $w {
            8 => {
                type $T = FheUint8;
                type $C = u8;
                $body
            }
            16 => {
                type $T = FheUint16;
                type $C = u16;
                $body
            }
            32 => {
                type $T = FheUint32;
                type $C = u32;
                $body
            }
            64 => {
                type $T = FheUint64;
                type $C = u64;
                $body
            }
            w => unreachable!("width {w} rejected by run()"),
        }
    };
}

fn add(
    isk: &IntegerServerKey,
    carry: Carry,
    mut a: RadixCiphertext,
    mut b: RadixCiphertext,
) -> RadixCiphertext {
    match carry {
        Carry::Propagate => isk.add_parallelized(&a, &b),
        Carry::Lazy => isk.smart_add_parallelized(&mut a, &mut b),
    }
}

/// Sums one tally entry over all ballots in the shape `k.order` asks for.
fn sum(isk: &IntegerServerKey, k: &Knobs, column: Vec<RadixCiphertext>) -> RadixCiphertext {
    let mut acc = match k.order {
        Order::Sequential => column.into_iter().reduce(|a, b| add(isk, k.carry, a, b)),
        Order::Tree => {
            let mut level = column;
            while level.len() > 1 {
                let mut pairs = Vec::with_capacity(level.len().div_ceil(2));
                let mut it = level.into_iter();
                while let Some(a) = it.next() {
                    pairs.push((a, it.next()));
                }
                level = pairs
                    .into_par_iter()
                    .map(|(a, b)| match b {
                        Some(b) => add(isk, k.carry, a, b),
                        None => a,
                    })
                    .collect();
            }
            level.pop()
        }
        Order::Rayon => column
            .into_par_iter()
            .reduce_with(|a, b| add(isk, k.carry, a, b)),
    }
    .expect("n >= 1");
    if k.carry == Carry::Lazy {
        isk.full_propagate_parallelized(&mut acc);
    }
    acc
}

fn timed<T>(timings: &mut BTreeMap<String, u128>, name: &str, f: impl FnOnce() -> T) -> T {
    let t = Instant::now();
    let r = f();
    timings.insert(name.to_owned(), t.elapsed().as_millis());
    r
}

/// Runs the pipeline once and returns its report.
pub fn run(k: &Knobs) -> Result<Report> {
    if !matches!(k.w, 8 | 16 | 32 | 64) {
        return Err(format!("--w must be 8, 16, 32 or 64, got {}", k.w).into());
    }
    if k.n == 0 || k.l == 0 || k.l > 255 {
        return Err("need n >= 1 and 1 <= l <= 255".into());
    }
    if k.w < 64 && k.n as u64 >= 1u64 << k.w {
        return Err(format!("W = {} cannot hold N = {} (ballot types §1.2)", k.w, k.n).into());
    }
    if k.threads > 0 {
        // The global pool can be built once per process; a later run must ask for the same size.
        let _ = rayon::ThreadPoolBuilder::new()
            .num_threads(k.threads)
            .build_global();
        if rayon::current_num_threads() != k.threads {
            return Err(format!(
                "rayon pool already has {} threads",
                rayon::current_num_threads()
            )
            .into());
        }
    }
    let environment = env::Environment::capture(k);
    let mut timings = BTreeMap::new();

    let inputs = timed(&mut timings, "inputs", || build_inputs(k))?;
    let Inputs {
        client_key,
        public_key,
        server_key,
        crs,
        plain,
        ballots,
        digests,
    } = inputs;

    let server_key_digest = digest(&server_key);
    let (mut isk, ksk, comp, decomp, ns, nsc, rr, oprf, tk, tag) = server_key.into_raw_parts();
    isk.set_deterministic_pbs_execution(k.deterministic_pbs);
    let server_key =
        ServerKey::from_raw_parts(isk.clone(), ksk, comp, decomp, ns, nsc, rr, oprf, tk, tag);
    // set_server_key is thread-local: set it on this thread and on every rayon worker.
    set_server_key(server_key.clone());
    rayon::broadcast(|_| set_server_key(server_key.clone()));

    // [BT-09] HL expansion casts with the server key's casting key (sanitizing mode).
    let expanded: Vec<Vec<FheBool>> = timed(&mut timings, "expand", || {
        ballots
            .par_iter()
            .map(|ct| -> Result<Vec<FheBool>> {
                let ex = ct.verify_and_expand(&crs, &public_key, METADATA)?;
                (0..k.l)
                    .map(|j| {
                        ex.get::<FheBool>(j)?
                            .ok_or_else(|| format!("entry {j} missing").into())
                    })
                    .collect()
            })
            .collect::<Result<Vec<_>>>()
    })?;

    // [BT-06] single_choice/v1 without blank: Valid = (Σ m_j == 1), summed as a left fold.
    let valid: Vec<FheBool> = timed(&mut timings, "valid", || {
        expanded
            .par_iter()
            .map(|e| {
                let count = e
                    .iter()
                    .map(|m| FheUint8::cast_from(m.clone()))
                    .reduce(|a, b| a + b)
                    .unwrap();
                count.eq(1u8)
            })
            .collect()
    });

    let sanitized: Vec<Vec<FheBool>> = timed(&mut timings, "sanitize", || {
        let zero = FheBool::encrypt_trivial(false);
        expanded
            .par_iter()
            .zip(&valid)
            .map(|(e, v)| e.iter().map(|m| v.select(m, &zero)).collect())
            .collect()
    });

    let widened: Vec<Vec<(String, RadixCiphertext)>> = timed(&mut timings, "widen", || {
        sanitized
            .par_iter()
            .map(|s| {
                s.iter()
                    .map(|m| {
                        by_width!(k.w, T, _C => {
                            let x = T::cast_from(m.clone());
                            (digest(&x), x.into_raw_parts().0)
                        })
                    })
                    .collect()
            })
            .collect()
    });

    let widened_digests = widened
        .iter()
        .map(|b| b.iter().map(|(h, _)| h.clone()).collect())
        .collect();
    let mut columns: Vec<Vec<RadixCiphertext>> =
        (0..k.l).map(|_| Vec::with_capacity(k.n)).collect();
    for ballot in widened {
        for (j, (_, ct)) in ballot.into_iter().enumerate() {
            columns[j].push(ct);
        }
    }
    let sums: Vec<RadixCiphertext> = timed(&mut timings, "sum", || {
        columns.into_par_iter().map(|c| sum(&isk, k, c)).collect()
    });

    let (tally, decrypted): (Vec<String>, Vec<u64>) = sums
        .into_iter()
        .map(|ct| {
            by_width!(k.w, T, C => {
                let x = T::from_raw_parts(ct, Default::default(), Tag::default(), Default::default());
                let v: C = x.decrypt(&client_key);
                (digest(&x), v as u64)
            })
        })
        .unzip();

    let one_hot = |v: &Vec<bool>| v.iter().filter(|&&m| m).count() == 1;
    let expected = (0..k.l)
        .map(|j| plain.iter().filter(|v| one_hot(v) && v[j]).count() as u64)
        .collect();
    let check = Check {
        ballots: plain
            .iter()
            .map(|v| v.iter().map(|&m| m as u8).collect())
            .collect(),
        valid_ballots: plain.iter().filter(|v| one_hot(v)).count(),
        ok: decrypted == expected,
        expected,
        decrypted,
    };

    let d = |v: &Vec<FheBool>| v.iter().map(digest).collect::<Vec<_>>();
    Ok(Report {
        schema: SCHEMA,
        knobs: k.clone(),
        environment,
        inputs: digests,
        stages: Stages {
            server_key: server_key_digest,
            expanded: expanded.iter().map(d).collect(),
            valid: d(&valid),
            sanitized: sanitized.iter().map(d).collect(),
            widened: widened_digests,
            tally,
        },
        check,
        timings_ms: timings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [BT-06] Same seed, same machine: inputs and every per-ballot stage are identical across
    /// two runs with different sum orders and carry handling, and both tallies decrypt to the
    /// plaintext count of the valid ballots; the all-zero and two-ones ballots are zeroed.
    /// [BT-09] Ballots go through `verify_and_expand` with the casting key.
    #[test]
    fn seeded_pipeline_counts_valid_ballots_and_is_reproducible() {
        let base = Knobs {
            n: 6,
            l: 3,
            w: 8,
            ..Knobs::default()
        };
        let plain = plaintext_ballots(base.seed, base.n, base.l);
        let ones = |v: &Vec<bool>| v.iter().filter(|&&m| m).count();
        assert!(plain.iter().any(|v| ones(v) == 0) && plain.iter().any(|v| ones(v) == 2));

        let a = run(&base).unwrap();
        let b = run(&Knobs {
            order: Order::Tree,
            carry: Carry::Lazy,
            ..base.clone()
        })
        .unwrap();
        for r in [&a, &b] {
            assert!(
                r.check.ok,
                "{:?} != {:?}",
                r.check.decrypted, r.check.expected
            );
            assert_eq!(
                r.check.valid_ballots,
                plain.iter().filter(|v| ones(v) == 1).count()
            );
        }
        assert_eq!(a.inputs, b.inputs);
        assert_eq!(a.stages.server_key, b.stages.server_key);
        assert_eq!(a.stages.expanded, b.stages.expanded);
        assert_eq!(a.stages.valid, b.stages.valid);
        assert_eq!(a.stages.sanitized, b.stages.sanitized);
        assert_eq!(a.stages.widened, b.stages.widened);

        let other_seed = build_inputs(&Knobs {
            seed: 2,
            n: 1,
            ..base
        })
        .unwrap()
        .digests;
        assert_ne!(other_seed.client_key, a.inputs.client_key);
        assert_ne!(other_seed.ballots[0], a.inputs.ballots[0]);
    }
}
