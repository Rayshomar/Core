//! The operator supplies the Kubo origin. Signed URIs can select only a CID.
use super::*;
use protocol::encoding::valid_ipfs_authority;
use std::io::Read;

/// [DF-05] [DF-06] Probe for excess data without putting it in the artifact buffer.
pub(super) fn read_exact_blob(reader: &mut impl Read, size: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.by_ref().take(size).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == size && reader.read(&mut [0])? == 0,
        "wrong signed artifact size"
    );
    Ok(bytes)
}

impl Api {
    pub(super) fn fetch(&self, uri: &str, size: u64, limit: u64) -> Result<Vec<u8>> {
        ensure!((1..=limit).contains(&size), "invalid signed size");
        let cid = uri
            .strip_prefix("ipfs://")
            .filter(|cid| valid_ipfs_authority(cid))
            .context("invalid artifact CID")?;
        let mut response = self
            .agent
            .post(format!("{}/api/v0/cat", self.base))
            .query("arg", cid)
            .query("length", (size + 1).to_string())
            .send_empty()?;
        ensure!(response.status() == 200, "Kubo fetch failed");
        read_exact_blob(&mut response.body_mut().as_reader(), size)
    }

    pub(super) fn resolve(
        &self,
        reference: &BlobRef,
        inline: &Bytes,
        limit: usize,
    ) -> Result<Bytes> {
        ensure!(reference.size <= limit as u64, "oversized board object");
        let bytes = if reference.strategy == 3 {
            self.fetch(&reference.uri, reference.size, limit as u64)?
                .into()
        } else {
            inline.clone()
        };
        ensure!(
            reference.matches(&bytes),
            "board object commitment mismatch"
        );
        Ok(bytes)
    }
}
impl Agent<'_> {
    // Only a signed approval or the public partial is sent to Kubo.
    pub(super) fn place(&self, strategy: u8, bytes: Bytes) -> Result<(BlobRef, Bytes)> {
        let hash = keccak256(&bytes);
        let mut data = BlobRef {
            strategy,
            hash,
            size: bytes.len() as u64,
            uri: String::new(),
        };
        if strategy != 3 {
            return Ok((data, bytes));
        }
        let boundary = format!("rs-{hash:x}");
        let mut body = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"artifact\"\r\nContent-Type: application/octet-stream\r\n\r\n").into_bytes();
        body.extend_from_slice(&bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let response = self
            .kubo
            .agent
            .post(format!(
                "{}/api/v0/add?cid-version=1&pin=true&progress=false",
                self.kubo.base
            ))
            .header(
                "Content-Type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .send(&body[..])?;
        ensure!(response.status() == 200, "Kubo upload failed");
        let result: Value = serde_json::from_slice(
            &response
                .into_body()
                .with_config()
                .limit(4096)
                .read_to_vec()?,
        )?;
        let cid = result["Hash"]
            .as_str()
            .filter(|s| valid_ipfs_authority(s))
            .context("missing upload CID")?;
        data.uri = format!("ipfs://{cid}");
        ensure!(
            self.kubo.fetch(&data.uri, data.size, data.size)? == bytes,
            "upload mismatch"
        );
        Ok((data, Bytes::new()))
    }
}

/// Bind the submitter signature to the entire canonical ABI envelope [DF-13].
pub(super) fn post(
    board: &HttpBoard,
    verified_head: B256,
    key: &SigningKey,
    kind: BoardEntryKind,
    payload: Vec<u8>,
) -> Result<()> {
    let signature = key.sign(keccak256(&payload))?;
    let path = if kind == BoardEntryKind::TallyAttestation {
        "attestations"
    } else {
        "authority"
    };
    let kind = u8::from(kind);
    let payload = Bytes::from(payload);
    let request = json!({"kind": kind, "payload": payload, "signature": signature});
    let hash = board.contribute(path, &request)?;
    let mut prefix = false;
    let mut found = false;
    board::read_with(board, None, |_, entry| {
        found |= prefix
            && entry.entry_hash == hash
            && entry.kind == kind
            && entry.payload == payload
            && entry.submitter_signature.as_ref() == Some(&signature);
        prefix |= entry.entry_hash == verified_head;
        Ok(())
    })?;
    ensure!(found, "append missing from verified board history");
    Ok(())
}
