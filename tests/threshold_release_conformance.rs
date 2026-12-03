//! Pending build isolation for the development backend (BA-06).

use std::fs;
use std::path::Path;
use std::process::{self, Command, Output};

fn release_check(workspace: &Path) -> Output {
    Command::new(Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/release-features.sh"))
        .current_dir(workspace)
        .output()
        .expect("run release-features.sh")
}

/// [KG-14] Default native and WASM artifact dependency graphs exclude the development backend.
#[test]
#[ignore = "pending #39"]
fn default_artifact_graphs_pass_the_release_gate() {
    let output = release_check(Path::new(env!("CARGO_MANIFEST_DIR")));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// [KG-14] The release gate catches an artifact that pulls in the backend transitively.
#[test]
#[ignore = "pending #39"]
fn release_gate_refuses_a_transitive_development_feature() {
    let dir = std::env::temp_dir().join(format!("rayshomar-feature-test-{}", process::id()));
    fs::create_dir(&dir).unwrap();
    fs::create_dir_all(dir.join("forward/src")).unwrap();
    fs::create_dir(dir.join("src")).unwrap();
    fs::write(dir.join("src/lib.rs"), "").unwrap();
    fs::write(dir.join("forward/src/lib.rs"), "").unwrap();
    fs::write(
        dir.join("Cargo.toml"),
        r#"[package]
name = "artifact"
version = "0.0.0"
edition = "2024"

[dependencies]
forward = { path = "forward" }
"#,
    )
    .unwrap();
    let dkg = Path::new(env!("CARGO_MANIFEST_DIR")).join("wasm/dkg");
    fs::write(
        dir.join("forward/Cargo.toml"),
        format!(
            r#"[package]
name = "forward"
version = "0.0.0"
edition = "2024"

[dependencies]
dkg = {{ path = {dkg:?}, features = ["insecure-dev"] }}
"#
        ),
    )
    .unwrap();

    let output = release_check(&dir);
    fs::remove_dir_all(&dir).unwrap();
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{diagnostic}");
    assert!(diagnostic.contains("insecure-dev"), "{diagnostic}");
    assert!(
        diagnostic.contains("Release builds would enable"),
        "{diagnostic}"
    );
}
