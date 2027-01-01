//! Exercise the native binary with a temporary, passphrase-protected keystore.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use protocol::sealed_secret::SealedSecret;
use serde_json::Value;

fn run(dir: &Path, args: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rayshomar-cli"))
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(b"test pass\n").unwrap();
    drop(input);
    let result = child.wait_with_output().unwrap();
    for bytes in [&result.stdout, &result.stderr] {
        assert!(!String::from_utf8_lossy(bytes).contains("test pass"));
    }
    result
}

/// [SM-13] The development commands require an explicit build feature.
#[test]
fn authority_entry_points_follow_the_build_feature() {
    for args in [["dkg", "join", "--help"].as_slice(), &["decrypt", "--help"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_rayshomar-cli"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.success(), cfg!(feature = "insecure-dev"));
        if output.status.success() {
            let help = String::from_utf8(output.stdout).unwrap();
            for flag in ["--key", "--state", "--attempt", "--operator", "--kubo"] {
                assert!(help.contains(flag), "missing {flag}");
            }
        }
    }
}

/// [DF-09] [EL-02] [EL-03] Only voter keys can produce an Interface registration.
#[test]
fn encrypted_files_are_create_only_and_roles_are_bound() {
    let dir = std::env::temp_dir().join(format!("rayshomar-43-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let context = serde_json::json!({
        "role": "voter", "external_id": "v1", "attempt_no": 1,
        "core_instance_id": format!("0x{}", "11".repeat(32)),
        "election_id": "0192f4a8-7b3c-7d2e-8f1a-3b4c5d6e7f80"
    });
    std::fs::write(dir.join("context.json"), context.to_string()).unwrap();
    for role in ["authority", "voter"] {
        let args = ["keygen", "--key", role, "--kind", "p256", "--role", role];
        let output = run(&dir, &args);
        assert!(output.status.success(), "{:?}", output.stderr);
        let public: Value = serde_json::from_slice(&output.stdout).unwrap();
        let bytes = std::fs::read(dir.join(role)).unwrap();
        SealedSecret::from_bytes(&bytes).unwrap();
        assert!(!run(&dir, &args).status.success());
        assert_eq!(std::fs::read(dir.join(role)).unwrap(), bytes);
        let args = [
            "register",
            "--key",
            role,
            "--upload-context",
            "context.json",
        ];
        let export = run(&dir, &args);
        if role == "authority" {
            assert!(!export.status.success());
            assert!(export.stdout.is_empty());
        } else {
            assert!(export.status.success());
            let upload: Value = serde_json::from_slice(&export.stdout).unwrap();
            assert_eq!(upload["credential"], public["credential"]);
            assert_eq!(upload["role"], "voter");
            assert_eq!(upload["external_id"], "v1");
            assert_eq!(upload["pop"].as_str().unwrap().len(), 130);
        }
        std::fs::remove_file(dir.join(role)).unwrap();
    }
    std::fs::remove_file(dir.join("context.json")).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

/// [KG-15] [SM-17] [SM-18] Only the two attesting commands need a private key.
#[test]
#[ignore = "pending #45"]
fn verifier_entry_points() {
    for command in ["verify-tally", "attest-tally", "attest-result", "verify"] {
        let out = Command::new(env!("CARGO_BIN_EXE_rayshomar-cli"))
            .args([command, "--help"])
            .output()
            .unwrap();
        assert_eq!(out.status.success(), cfg!(feature = "insecure-dev"));
        if out.status.success() {
            let help = String::from_utf8(out.stdout).unwrap();
            assert_eq!(help.contains("--key"), command.starts_with("attest"));
            assert!(!help.contains("--state"));
            for flag in ["--kubo", "--operator", "--attempt"] {
                assert!(help.contains(flag));
            }
        }
    }
}
