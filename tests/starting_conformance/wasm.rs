//! Signed releases at the Starting boundary.

use super::*;
use rayshomar_core::{http::router, wasm::Registry};
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};
use std::fs;

fn key(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

fn trust(keys: &[u8], threshold: usize) -> String {
    let keys: Vec<_> = keys
        .iter()
        .map(|&n| hex::encode(key(n).public_key()))
        .collect();
    json!({"threshold":threshold, "keys":keys}).to_string()
}

struct Release(std::path::PathBuf);

impl Drop for Release {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

impl Release {
    fn new() -> Self {
        let path = std::env::temp_dir().join(Uuid::now_v7().to_string());
        fs::create_dir_all(path.join("signing/web")).unwrap();
        for name in ["signing/web/key.wasm", "signing/web/key.js", "cli", "agent"] {
            fs::write(path.join(name), name).unwrap();
        }
        Self(path)
    }

    fn sign(&self, bytes: &[u8], seeds: &[u8]) {
        let signatures: Vec<_> = seeds
            .iter()
            .map(|&n| hex::encode(key(n).sign(bytes)))
            .collect();
        fs::write(self.0.join("manifest.json"), bytes).unwrap();
        fs::write(self.0.join("manifest.sig"), json!(signatures).to_string()).unwrap();
    }
}

fn manifest() -> Value {
    let artifacts: Vec<_> = ["signing/web/key.wasm", "signing/web/key.js", "cli", "agent"]
        .map(|name| json!({"name":name, "sha256":hex::encode(Sha256::digest(name)), "size":name.len()}))
        .into();
    json!({"artifacts":artifacts, "backend_ids":["production/v1"], "protocol_version":"v1",
           "tfhe_version":"1.8.1", "version":"v7"})
}

/// [DF-10] [DF-11] [DF-12] [SM-11] Count different trusted signers over exact canonical bytes.
#[test]
#[ignore = "pending #49"]
fn signed_release() {
    let release = Release::new();
    let bytes = manifest().to_string();
    let policy = trust(&[1, 2, 3], 2);
    let valid = || Registry::load(&release.0, &policy).is_ok();
    for keys in [&[][..], &[1], &[1, 1], &[1, 4]] {
        release.sign(bytes.as_bytes(), keys);
        assert!(!valid());
    }
    release.sign(bytes.as_bytes(), &[2, 3]);
    assert!(valid());
    assert!(Registry::load(&release.0, &trust(&[1, 2, 3, 42], 2)).is_err());
    assert!(Registry::load(&release.0, &trust(&[1], 0)).is_err());
    fs::write(release.0.join("manifest.json"), bytes.replace("v7", "v8")).unwrap();
    assert!(!valid());
    release.sign(format!("{bytes}\n").as_bytes(), &[2, 3]);
    assert!(!valid());
    for (field, value) in [
        ("size", json!(1)),
        ("name", json!("../key.js")),
        ("sha256", json!("00".repeat(32))),
    ] {
        let mut changed = manifest();
        changed["artifacts"][0][field] = value;
        release.sign(changed.to_string().as_bytes(), &[1, 2]);
        assert!(!valid());
    }
    let mut duplicate = manifest();
    duplicate["artifacts"][1] = duplicate["artifacts"][0].clone();
    release.sign(duplicate.to_string().as_bytes(), &[2, 3]);
    assert!(!valid());
    release.sign(bytes.as_bytes(), &[2, 3]);
    fs::write(release.0.join("signing/web/key.js"), "signing/web/bad.js").unwrap();
    assert!(!valid());
}

/// [SM-11] [DF-10] [CO-02] The board commits exactly the verified module files served to Main.
#[sqlx::test(migrations = "db/migrations")]
#[ignore = "pending #49"]
async fn pins(pool: PgPool) {
    let release = Release::new();
    release.sign(manifest().to_string().as_bytes(), &[1, 2]);
    let registry = Registry::load(&release.0, &trust(&[1, 2], 2)).unwrap();
    registry.register(&pool).await.unwrap();
    registry.register(&pool).await.unwrap();
    drop(release);
    let app = router(
        common::state_with_operator(pool.clone())
            .await
            .with_wasm(Arc::new(registry)),
    );
    let e = ready(&app, &pool, "browser").await;
    started(&app, &e).await;
    let id = attempt(&pool, &e).await;
    let config = configuration(&pool, id).await.config;
    assert_eq!(config.protocolVersion, "v1");
    assert_eq!(config.wasmDigests.len(), 2);
    for (pin, name) in config
        .wasmDigests
        .iter()
        .zip(["signing/web/key.js", "signing/web/key.wasm"])
    {
        assert_eq!(pin.name, name);
        assert_eq!(pin.digest, B256::from_slice(&Sha256::digest(name)));
        let url = name.replace("signing/", "/v1/wasm/signing/v7/");
        assert_eq!(
            call(&app, "GET", &url, None, None).await.0,
            StatusCode::UNAUTHORIZED
        );
        let req = Request::get(url)
            .header("authorization", format!("Bearer {TOKEN}"))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(res.headers().contains_key("content-digest"));
        assert_eq!(
            res.into_body().collect().await.unwrap().to_bytes().as_ref(),
            name.as_bytes()
        );
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM wasm_artifact")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 2);
}
