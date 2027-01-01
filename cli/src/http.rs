//! Blocking, bounded HTTP for the native client. Never forward credentials on redirects.

use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes};
use alloy_sol_types::SolValue;
use anyhow::{Result, ensure};
use protocol::board::{BallotInputs, BallotSubmission, BoardEntry};
use protocol::ids::AttemptId;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub(crate) struct Api {
    pub(crate) base: String,
    pub(crate) agent: ureq::Agent,
}

impl Api {
    pub(crate) fn new(base: &str) -> Result<Self> {
        let uri: ureq::http::Uri = base.parse()?;
        ensure!(
            uri.authority().is_some_and(|a| !a.as_str().contains('@'))
                && uri.query().is_none()
                && (uri.scheme_str() == Some("https")
                    || (uri.scheme_str() == Some("http")
                        && matches!(uri.host(), Some("localhost" | "127.0.0.1" | "[::1]")))),
            "use HTTPS or a loopback HTTP URL"
        );
        let config = ureq::Agent::config_builder()
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(120)))
            .build();
        Ok(Self {
            base: base.trim_end_matches('/').to_owned(),
            agent: config.into(),
        })
    }

    pub(crate) fn post<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        request: &impl Serialize,
        status: u16,
    ) -> Result<T> {
        let body = Zeroizing::new(serde_json::to_vec(request)?);
        let response = self
            .agent
            .post(format!("{}{path}", self.base))
            .header("Content-Type", "application/json")
            .send(body.as_slice())?;
        ensure!(response.status() == status, "unexpected POST status");
        let bytes = response
            .into_body()
            .with_config()
            .limit(16384)
            .read_to_vec()?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

/// A single Core-API no-chain attempt with an independently configured operator.
pub struct HttpBoard {
    pub(crate) api: Api,
    token: Zeroizing<String>,
    attempt: AttemptId,
    operator: Address,
}

impl HttpBoard {
    /// Connect to the supplied Core-API origin. Board reads require its Main API bearer.
    pub fn new(base: &str, token: &str, attempt: AttemptId, operator: Address) -> Result<Self> {
        ensure!(
            !token.is_empty() && !operator.is_zero(),
            "missing board credentials"
        );
        Ok(Self {
            api: Api::new(base)?,
            token: Zeroizing::new(token.to_owned()),
            attempt,
            operator,
        })
    }

    #[cfg(feature = "insecure-dev")]
    pub(crate) fn contribute(&self, body: &impl Serialize) -> Result<B256> {
        let response = self
            .api
            .agent
            .post(format!(
                "{}/v1/attempts/{}/authority",
                self.api.base, self.attempt
            ))
            .header("Authorization", format!("Bearer {}", self.token.as_str()))
            .header("Content-Type", "application/json")
            .send(&serde_json::to_vec(body)?[..])?;
        ensure!(response.status() == 201, "authority submission failed");
        Ok(serde_json::from_slice(
            &response
                .into_body()
                .with_config()
                .limit(256)
                .read_to_vec()?,
        )?)
    }

    pub(crate) fn get(&self, path: &str, limit: u64) -> Result<Vec<u8>> {
        let response = self
            .api
            .agent
            .get(format!(
                "{}/v1/attempts/{}/{path}",
                self.api.base, self.attempt
            ))
            .header("Authorization", format!("Bearer {}", self.token.as_str()))
            .call()?;
        ensure!(response.status() == 200, "unexpected GET status");
        Ok(response
            .into_body()
            .with_config()
            .limit(limit)
            .read_to_vec()?)
    }
}

#[derive(Deserialize)]
pub(crate) struct Page {
    pub board_id: Address,
    pub operator: Address,
    pub test_election: bool,
    pub head: Head,
    pub entries: Vec<BoardEntry>,
}

#[derive(Deserialize)]
pub(crate) struct Head {
    pub seq: u64,
    pub entry_hash: B256,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Receipt {
    pub seq: u64,
    pub entry_hash: B256,
    pub head_hash: B256,
    pub signature: Bytes,
}

pub(crate) trait BoardClient {
    fn attempt(&self) -> AttemptId;
    fn operator(&self) -> Address;
    fn page(&self, from: u64) -> Result<Page>;
    fn inputs(&self) -> Result<BallotInputs>;
    fn leaves(&self) -> Result<Vec<u8>>;
    fn submit(&self, ballot: &BallotSubmission) -> Result<Receipt>;
}

impl BoardClient for HttpBoard {
    fn attempt(&self) -> AttemptId {
        self.attempt
    }

    fn operator(&self) -> Address {
        self.operator
    }

    fn page(&self, from: u64) -> Result<Page> {
        let path = format!("board?from_seq={from}&limit=16");
        Ok(serde_json::from_slice(&self.get(&path, 64 << 20)?)?)
    }

    fn inputs(&self) -> Result<BallotInputs> {
        // 1 MiB EK, 4.5 MiB CRS, plus canonical parameters and ABI framing.
        let bytes = self.get("ballot-inputs", 6 << 20)?;
        Ok(BallotInputs::abi_decode_validate(&bytes)?)
    }

    fn leaves(&self) -> Result<Vec<u8>> {
        self.get("leaf-list", 64 << 20)
    }

    fn submit(&self, ballot: &BallotSubmission) -> Result<Receipt> {
        self.api.post(
            &format!("/v1/attempts/{}/ballots", self.attempt),
            ballot,
            201,
        )
    }
}
