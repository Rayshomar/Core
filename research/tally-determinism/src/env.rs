//! The run's environment: CPU, SIMD path, build and library versions.

use crate::{Knobs, Pbs};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Everything that may explain a byte difference between two runs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Environment {
    /// `/proc/sys/kernel/hostname`, to tell machines apart.
    pub hostname: String,
    /// `std::env::consts::OS` and the kernel release.
    pub os: String,
    /// `model name` from `/proc/cpuinfo`.
    pub cpu_model: String,
    /// `flags` from `/proc/cpuinfo`.
    pub cpu_flags: String,
    /// SIMD level pulp detects at run time: `x86-v4` (AVX-512), `x86-v3` (AVX2 + FMA) or `none`.
    pub pulp_simd: String,
    /// FFT kernel family tfhe-fft uses: AVX-512 when pulp detects x86-v4 (its `avx512` feature
    /// is on through tfhe's dependency), else AVX2/FMA on x86-v3, else scalar.
    pub fft_simd_path: String,
    /// tfhe's own FFT plan for the PBS polynomial size, from its process-wide plan cache:
    /// `tfhe <base algorithm>/<base size> (n = <FFT size>)`, prefixed `forced` with the
    /// `force-fft-dif4` feature. Without it tfhe measures the plan (`Method::Measure(10 ms)`)
    /// once per process. Reports from before #81's trace hold a proxy (`measured …`) instead.
    pub fft_algo: String,
    /// Versions of the crates that do the arithmetic, from `Cargo.lock`.
    pub crates: BTreeMap<String, String>,
    /// Features of this crate (and so of tfhe).
    pub crate_features: Vec<String>,
    /// `rustc -vV`.
    pub rustc: String,
    /// Target triple.
    pub target: String,
    /// Cargo profile and opt-level.
    pub profile: String,
    /// `RUSTFLAGS` of the build.
    pub rustflags: String,
    /// Target features enabled at compile time.
    pub target_features: String,
    /// Rayon pool size actually used.
    pub threads: usize,
    /// `std::thread::available_parallelism`.
    pub available_parallelism: usize,
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .trim()
        .to_owned()
}

fn cpuinfo(key: &str) -> String {
    read("/proc/cpuinfo")
        .lines()
        .find(|l| l.split(':').next().map(str::trim) == Some(key))
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim().to_owned())
        .unwrap_or_default()
}

/// `name → version` of the given packages in this crate's `Cargo.lock`.
fn locked_versions(names: &[&str]) -> BTreeMap<String, String> {
    let lock = include_str!("../Cargo.lock");
    let mut out = BTreeMap::new();
    let mut name = None;
    for l in lock.lines() {
        if let Some(n) = l.strip_prefix("name = ") {
            name = Some(n.trim_matches('"'));
        } else if let (Some(n), Some(v)) = (name, l.strip_prefix("version = ")) {
            if names.contains(&n) {
                out.insert(n.to_owned(), v.trim_matches('"').to_owned());
            }
            name = None;
        }
    }
    out
}

fn pulp_simd() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        if pulp::x86::V4::try_new().is_some() {
            return "x86-v4";
        }
        if pulp::x86::V3::try_new().is_some() {
            return "x86-v3";
        }
    }
    "none"
}

fn fft_algo(pbs: Pbs) -> String {
    let polynomial_size = match pbs {
        Pbs::Classic => tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.polynomial_size,
        Pbs::Multibit => {
            tfhe::shortint::parameters::PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.polynomial_size
        }
    };
    // The first call measures and caches the plan every later PBS of this process uses. tfhe
    // keeps the plan private; its Debug form is `… plan: Plan { base_algo: Dif4, base_size: 1024,
    // fft_size: 1024 }, twisties: …`.
    let fft = tfhe::core_crypto::fft_impl::fft64::math::fft::Fft::new(polynomial_size);
    let debug = format!("{:?}", fft.as_view());
    let field = |name: &str| {
        let start = debug
            .find(&format!("{name}: "))
            .expect("FFT plan Debug field")
            + name.len()
            + 2;
        debug[start..]
            .split([',', ' ', '}'])
            .next()
            .unwrap()
            .to_owned()
    };
    format!(
        "{}tfhe {}/{} (n = {})",
        if cfg!(feature = "force-fft-dif4") {
            "forced "
        } else {
            ""
        },
        field("base_algo"),
        field("base_size"),
        field("fft_size")
    )
}

impl Environment {
    /// Captures the environment of a run with knobs `k`.
    pub fn capture(k: &Knobs) -> Self {
        let pulp_simd = pulp_simd();
        let fft_simd_path = match pulp_simd {
            "x86-v4" => "avx512",
            "x86-v3" => "avx2+fma",
            _ => "scalar",
        };
        let features = [
            ("avx512", cfg!(feature = "avx512")),
            ("force-fft-dif4", cfg!(feature = "force-fft-dif4")),
        ];
        Self {
            hostname: read("/proc/sys/kernel/hostname"),
            os: format!(
                "{} {}",
                std::env::consts::OS,
                read("/proc/sys/kernel/osrelease")
            ),
            cpu_model: cpuinfo("model name"),
            cpu_flags: cpuinfo("flags"),
            pulp_simd: pulp_simd.into(),
            fft_simd_path: fft_simd_path.into(),
            fft_algo: fft_algo(k.pbs),
            crates: locked_versions(&[
                "tfhe",
                "tfhe-fft",
                "tfhe-ntt",
                "tfhe-csprng",
                "tfhe-zk-pok",
                "pulp",
                "rayon",
            ]),
            crate_features: features
                .iter()
                .filter(|(_, on)| *on)
                .map(|(f, _)| (*f).to_owned())
                .collect(),
            rustc: env!("TD_RUSTC").into(),
            target: env!("TD_TARGET").into(),
            profile: format!("{} opt-level={}", env!("TD_PROFILE"), env!("TD_OPT_LEVEL")),
            rustflags: env!("TD_RUSTFLAGS").into(),
            target_features: env!("TD_TARGET_FEATURES").into(),
            threads: rayon::current_num_threads(),
            available_parallelism: std::thread::available_parallelism().map_or(0, |n| n.get()),
        }
    }
}
