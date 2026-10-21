//! Records the build environment for the run report.

fn main() {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let version = std::process::Command::new(rustc)
        .arg("-vV")
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .replace('\n', "; ")
        })
        .unwrap_or_default();
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    println!("cargo:rustc-env=TD_RUSTC={version}");
    println!("cargo:rustc-env=TD_TARGET={}", env("TARGET"));
    println!("cargo:rustc-env=TD_PROFILE={}", env("PROFILE"));
    println!("cargo:rustc-env=TD_OPT_LEVEL={}", env("OPT_LEVEL"));
    // Separator is 0x1f in CARGO_ENCODED_RUSTFLAGS.
    println!(
        "cargo:rustc-env=TD_RUSTFLAGS={}",
        env("CARGO_ENCODED_RUSTFLAGS").replace('\x1f', " ")
    );
    println!(
        "cargo:rustc-env=TD_TARGET_FEATURES={}",
        env("CARGO_CFG_TARGET_FEATURE")
    );
    println!("cargo:rerun-if-env-changed=RUSTFLAGS");
    println!("cargo:rerun-if-env-changed=CARGO_ENCODED_RUSTFLAGS");
}
