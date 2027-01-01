//! Immutable, verified WASM distribution [SM-11] [DF-10] [DF-11] [DF-12].
//! Only startup touches the filesystem. Neither URLs nor DB rows select files to open.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::Path,
};

use alloy_primitives::{B256, hex};
use axum::body::Bytes;
use protocol::encoding::{ElectionConfig, WasmDigest};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

const DEVELOPMENT: &str = "197f6b23e16c8532c6abc838facd5ea789be0c76b2920334039bfa8b3d368d61";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trust {
    threshold: usize,
    keys: Vec<String>,
}

// Field order is significant. With ASCII identifiers, no escapes and safe integers,
// compact serde serialization of these closed structures is RFC 8785 [DF-10].
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    artifacts: Vec<Artifact>,
    backend_ids: Vec<String>,
    protocol_version: String,
    tfhe_version: String,
    version: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    name: String,
    sha256: String,
    size: u64,
}

/// A checked manifest and the exact bytes eligible for pinning and download.
pub struct Registry {
    manifest: Manifest,
    signatures: Vec<String>,
    files: BTreeMap<String, (B256, Bytes)>,
}

fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other("invalid WASM release or trust policy"))
    }
}

fn identifier(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

fn decode<const N: usize>(s: &str) -> io::Result<[u8; N]> {
    require(s.len() == N * 2 && !s.bytes().any(|c| c.is_ascii_uppercase()))?;
    hex::decode_to_array(s).map_err(io::Error::other)
}

fn verify(policy: &str, bytes: &[u8], signatures: &[String]) -> io::Result<()> {
    let development = policy == "development";
    let trust = if development {
        require(cfg!(debug_assertions))?;
        Trust {
            threshold: 1,
            keys: vec![DEVELOPMENT.into()],
        }
    } else {
        serde_json::from_str(policy)?
    };
    let keys = trust
        .keys
        .iter()
        .map(|k| decode::<32>(k))
        .collect::<io::Result<BTreeSet<_>>>()?;
    require(
        trust.threshold > 0
            && trust.threshold <= keys.len()
            && (development || !keys.contains(&decode::<32>(DEVELOPMENT)?)),
    )?;
    let signatures = signatures
        .iter()
        .map(|s| decode::<64>(s))
        .collect::<io::Result<Vec<_>>>()?;
    let valid = keys
        .iter()
        .filter(|k| {
            let public = UnparsedPublicKey::new(&ED25519, *k);
            signatures.iter().any(|s| public.verify(bytes, s).is_ok())
        })
        .count();
    require(valid >= trust.threshold)
}

impl Registry {
    /// Verify detached Ed25519 signatures, canonical bytes and every listed artifact.
    /// The explicit debug-only development policy is separate from release trust [DF-12].
    pub fn load(dir: &Path, policy: &str) -> io::Result<Self> {
        let dir = dir.canonicalize()?;
        let raw = fs::read(dir.join("manifest.json"))?;
        let signatures: Vec<String> = serde_json::from_slice(&fs::read(dir.join("manifest.sig"))?)?;
        verify(policy, &raw, &signatures)?;
        let manifest: Manifest = serde_json::from_slice(&raw)?;
        let development = policy == "development";
        require(
            serde_json::to_vec(&manifest)? == raw
                && identifier(&manifest.version)
                && manifest.protocol_version == "v1"
                && manifest.tfhe_version == crate::dkg::TFHE_VERSION
                && !manifest.backend_ids.is_empty()
                && manifest.backend_ids.iter().all(|id| {
                    id.split('/').all(identifier)
                        && (development || id != ::dkg::INSECURE_DEV_BACKEND_ID)
                }),
        )?;

        let mut files = BTreeMap::new();
        let mut names = BTreeSet::new();
        for artifact in &manifest.artifacts {
            let name = artifact.name.as_str();
            require(
                names.insert(name)
                    && name.split('/').all(identifier)
                    && (1..=9_007_199_254_740_991).contains(&artifact.size),
            )?;
            let path = dir.join(name).canonicalize()?;
            require(
                path.starts_with(&dir) && path.is_file() && path.metadata()?.len() == artifact.size,
            )?;
            let digest = B256::from(decode::<32>(&artifact.sha256)?);
            let data = fs::read(path)?;
            require(
                data.len() as u64 == artifact.size
                    && digest.as_slice() == &Sha256::digest(&data)[..],
            )?;
            if !matches!(name, "agent" | "cli") {
                require(
                    matches!(
                        name.split_once('/'),
                        Some(("signing" | "dkg" | "encryption" | "decryption", _))
                    ) && (name.ends_with(".wasm") || name.ends_with(".js")),
                )?;
                files.insert(name.to_owned(), (digest, data.into()));
            }
        }
        require(development || (names.contains("cli") && names.contains("agent")))?;
        for ext in [".js", ".wasm"] {
            require(files.keys().any(|name| name.ends_with(ext)))?;
        }
        Ok(Self {
            manifest,
            signatures,
            files,
        })
    }

    /// Index a release atomically. Reusing an artifact URL for different bytes fails startup.
    pub async fn register(&self, db: &PgPool) -> Result<(), sqlx::Error> {
        let mut tx = db.begin().await?;
        for (name, (digest, bytes)) in &self.files {
            let (module, file) = name.split_once('/').expect("verified artifact path");
            let result = sqlx::query(
                "INSERT INTO wasm_artifact (id,module,version,file,sha256,size,manifest_version,published_at)
                 VALUES ($1,$2,$3,$4,$5,$6,$3,now())
                 ON CONFLICT (module,version,file) DO UPDATE SET sha256=EXCLUDED.sha256
                 WHERE wasm_artifact.sha256=EXCLUDED.sha256 AND wasm_artifact.size=EXCLUDED.size
                   AND wasm_artifact.manifest_version=EXCLUDED.manifest_version")
                .bind(Uuid::now_v7()).bind(module).bind(&self.manifest.version).bind(file)
                .bind(digest.as_slice()).bind(bytes.len() as i64).execute(&mut *tx).await?;
            if result.rows_affected() != 1 {
                return Err(sqlx::Error::Protocol("conflicting WASM version".into()));
            }
        }
        tx.commit().await
    }

    pub(crate) fn envelope(&self) -> Value {
        json!({"manifest":self.manifest, "signatures":self.signatures})
    }

    pub(crate) fn artifact(
        &self,
        module: &str,
        version: &str,
        file: &str,
    ) -> Option<&(B256, Bytes)> {
        if version != self.manifest.version || !identifier(module) {
            return None;
        }
        self.files.get(&format!("{module}/{file}"))
    }

    pub(crate) fn pins(&self, backend: Option<&str>) -> io::Result<Value> {
        if let Some(id) = backend {
            require(self.manifest.backend_ids.iter().any(|b| b == id))?;
        }
        let digests: BTreeMap<_, _> = self.files.iter().map(|(k, (d, _))| (k, d)).collect();
        Ok(json!({"version":self.manifest.version,"digests":digests}))
    }

    /// Recheck the freeze on every initialize, including recovery. Only this verified
    /// snapshot supplies the bytes put on the signed board [SM-11].
    pub(crate) fn apply(&self, frozen: &Value, config: &mut ElectionConfig) -> io::Result<()> {
        let backend = (!config.backendId.is_empty()).then_some(config.backendId.as_str());
        require(self.pins(backend)? == *frozen)?;
        config
            .protocolVersion
            .clone_from(&self.manifest.protocol_version);
        config.wasmDigests = self
            .files
            .iter()
            .map(|(name, (digest, _))| WasmDigest {
                name: name.clone(),
                digest: *digest,
            })
            .collect();
        Ok(())
    }
}
