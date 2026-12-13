//! Bounded retrieval of committed ceremony bytes and the native Kubo transport.

use std::time::Duration;

use alloy_primitives::Bytes;
use futures_util::StreamExt;
use protocol::encoding::{BlobRef, valid_ipfs_authority};

use super::Artifacts;
use crate::error::ApiError;

const ARTIFACT_TIMEOUT: Duration = Duration::from_secs(60);

pub(super) fn cid(uri: &str) -> Option<&str> {
    uri.strip_prefix("ipfs://")
        .filter(|cid| valid_ipfs_authority(cid))
}

pub(super) fn invalid(message: &'static str) -> ApiError {
    ApiError::internal(std::io::Error::other(message))
}

pub(super) async fn upload(
    store: &dyn Artifacts,
    bytes: std::sync::Arc<[u8]>,
) -> Result<String, ApiError> {
    let uri = tokio::time::timeout(ARTIFACT_TIMEOUT, store.upload(bytes))
        .await
        .map_err(ApiError::internal)??;
    cid(&uri).ok_or_else(|| invalid("invalid DKG artifact URI"))?;
    Ok(uri)
}

/// Rejects excess bytes before copying them into the output buffer ([DF-05], [DF-06]).
pub(super) async fn fetch(
    store: &dyn Artifacts,
    reference: &BlobRef,
    limit: u64,
) -> Result<Bytes, ApiError> {
    fetch_checked(store, reference, limit, |bytes| bytes).await
}

/// Carries resources owned by `checked` through the blocking hash check, even on cancellation.
pub(super) async fn fetch_checked<T: Send + 'static>(
    store: &dyn Artifacts,
    reference: &BlobRef,
    limit: u64,
    checked: impl FnOnce(Bytes) -> T + Send + 'static,
) -> Result<T, ApiError> {
    if reference.size == 0
        || reference.size > limit
        || reference.strategy != 3
        || cid(&reference.uri).is_none()
    {
        return Err(invalid("invalid DKG artifact reference"));
    }
    tokio::time::timeout(ARTIFACT_TIMEOUT, async {
        let mut bytes = Vec::new();
        let mut stream = store.fetch(reference);
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            if chunk.len() as u64 > reference.size - bytes.len() as u64 {
                return Err(invalid("DKG artifact exceeds its signed size"));
            }
            bytes.extend_from_slice(&chunk);
        }
        if bytes.len() as u64 != reference.size {
            return Err(invalid("DKG artifact is shorter than its signed size"));
        }
        let bytes = Bytes::from(bytes);
        tokio::task::spawn_blocking({
            let reference = reference.clone();
            move || {
                if reference.matches(&bytes) {
                    Ok(checked(bytes))
                } else {
                    Err(invalid(
                        "DKG artifact hash does not match the signed reference",
                    ))
                }
            }
        })
        .await
        .map_err(ApiError::internal)?
    })
    .await
    .map_err(ApiError::internal)?
}

#[cfg(feature = "insecure-dev")]
pub(crate) use kubo::Ipfs;

#[cfg(feature = "insecure-dev")]
mod kubo {
    use std::{process::Stdio, sync::Arc};

    use axum::http::Uri;
    use futures_util::stream::{self, BoxStream};
    use serde::Deserialize;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        process::Command,
    };

    use super::*;
    use crate::secrets::BoxFuture;

    /// DKG uploads and downloads through an explicitly configured Kubo HTTP RPC endpoint.
    #[derive(Debug)]
    pub(crate) struct Ipfs {
        endpoint: Uri,
    }

    impl Ipfs {
        pub(crate) fn new(endpoint: Uri) -> Self {
            Self { endpoint }
        }

        fn command(&self, path: &str) -> Command {
            let origin = self.endpoint.to_string();
            let url = format!("{}{}", origin.trim_end_matches('/'), path);
            let mut command = Command::new("curl");
            command
                .args([
                    "--disable",
                    "--silent",
                    "--no-buffer",
                    "--fail",
                    "--globoff",
                    "--noproxy",
                    "*",
                    "--proto",
                    "=http,https",
                    "--request",
                    "POST",
                    &url,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            command
        }
    }

    impl Artifacts for Ipfs {
        fn fetch(&self, reference: &BlobRef) -> BoxStream<'_, Result<Bytes, ApiError>> {
            let child = (|| -> Result<_, ApiError> {
                let cid = cid(&reference.uri).ok_or_else(|| invalid("invalid Kubo cat CID"))?;
                let mut encoded = String::with_capacity(cid.len());
                for byte in cid.bytes() {
                    if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                        encoded.push(char::from(byte));
                    } else {
                        use std::fmt::Write;
                        write!(&mut encoded, "%{byte:02X}").expect("writing to a String");
                    }
                }
                // Download at most one byte more than the commitment to detect oversize.
                let length = reference.size.saturating_add(1);
                let mut child = self
                    .command(&format!("/api/v0/cat?arg={encoded}&length={length}"))
                    .spawn()
                    .map_err(ApiError::internal)?;
                let stdout = child
                    .stdout
                    .take()
                    .ok_or_else(|| invalid("missing Kubo response stream"))?;
                Ok((child, stdout, reference.size))
            })();
            stream::try_unfold(child, |state| async move {
                let (mut child, mut stdout, remaining) = state?;
                let read_limit = remaining.saturating_add(1).min(16 * 1024) as usize;
                let mut chunk = vec![0; read_limit];
                let read = stdout.read(&mut chunk).await.map_err(ApiError::internal)?;
                if read as u64 > remaining {
                    return Err(invalid("DKG artifact exceeds its signed size"));
                }
                if read == 0 {
                    if !child.wait().await.map_err(ApiError::internal)?.success() {
                        return Err(invalid("Kubo rejected the artifact download"));
                    }
                    return Ok(None);
                }
                chunk.truncate(read);
                Ok(Some((
                    Bytes::from(chunk),
                    Ok((child, stdout, remaining - read as u64)),
                )))
            })
            .boxed()
        }

        fn upload(&self, bytes: Arc<[u8]>) -> BoxFuture<'_, Result<String, ApiError>> {
            Box::pin(async move {
                #[derive(Deserialize)]
                struct AddResponse {
                    #[serde(rename = "Hash")]
                    cid: String,
                }

                let mut child = self
                    .command("/api/v0/add?cid-version=1&pin=true&progress=false")
                    .args([
                        "--form",
                        "file=@-;filename=artifact;type=application/octet-stream",
                    ])
                    .stdin(Stdio::piped())
                    .spawn()
                    .map_err(ApiError::internal)?;
                let mut input = child
                    .stdin
                    .take()
                    .ok_or_else(|| invalid("missing Kubo upload stream"))?;
                let output = child
                    .stdout
                    .take()
                    .ok_or_else(|| invalid("missing Kubo response stream"))?;
                let mut response = Vec::new();
                let mut output = output.take(64 * 1024 + 1);
                tokio::try_join!(
                    async move {
                        input.write_all(&bytes).await?;
                        input.shutdown().await
                    },
                    output.read_to_end(&mut response)
                )
                .map_err(ApiError::internal)?;
                if response.len() > 64 * 1024
                    || !child.wait().await.map_err(ApiError::internal)?.success()
                {
                    return Err(invalid("invalid Kubo add response"));
                }
                let response: AddResponse =
                    serde_json::from_slice(&response).map_err(ApiError::internal)?;
                Ok(format!("ipfs://{}", response.cid))
            })
        }
    }
}

#[cfg(all(test, feature = "insecure-dev"))]
mod tests {
    use alloy_primitives::keccak256;
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };

    use super::*;

    /// [DF-05] [DF-06] The host requests just one byte beyond the commitment and stops an
    /// oversized chunked reply even when the server keeps the response open.
    #[tokio::test]
    async fn oversized_kubo_stream_is_closed_before_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let store = Ipfs::new(
            format!("http://{}", listener.local_addr().unwrap())
                .parse()
                .unwrap(),
        );
        let reference = BlobRef {
            strategy: 3,
            uri: "ipfs://bafkreiffuws2ljnfuws2ljnfuws2ljnfuws2ljnfuws2ljnfuws2ljnfuu".into(),
            size: 4,
            hash: keccak256(b"good"),
        };
        let request_path = format!(
            "POST /api/v0/cat?arg={}&length=5 HTTP/1.1\r\n",
            cid(&reference.uri).unwrap()
        );
        let server = async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            socket.read_line(&mut line).await.unwrap();
            assert_eq!(line, request_path);
            loop {
                line.clear();
                assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\ngood!\r\n")
                .await
                .unwrap();
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        };
        let client = async {
            let error = fetch(&store, &reference, 10).await.unwrap_err();
            assert!(
                std::error::Error::source(&error)
                    .unwrap()
                    .to_string()
                    .contains("exceeds its signed size")
            );
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server, client)
        })
        .await
        .expect("an oversized response must be rejected before EOF");
    }

    /// [DF-05] [DF-06] Kubo must receive the exact signed CID when its base64 form has `+`.
    #[tokio::test]
    async fn kubo_cat_escapes_base64_cid_query_argument() {
        const CID: &str = "mAVUSIAG+zysHZL2I1A2ousvtqz7vvtQpcq9Wdvf9I2HzTBtF";
        assert!(valid_ipfs_authority(CID));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let store = Ipfs::new(
            format!("http://{}", listener.local_addr().unwrap())
                .parse()
                .unwrap(),
        );
        let reference = BlobRef {
            strategy: 3,
            uri: format!("ipfs://{CID}"),
            size: 4,
            hash: keccak256(b"good"),
        };
        let server = async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            socket.read_line(&mut line).await.unwrap();
            let arg = line
                .split("arg=")
                .nth(1)
                .unwrap()
                .split('&')
                .next()
                .unwrap();
            // A form-style query parser converts bare plus signs to spaces.
            let decoded = arg
                .replace('+', " ")
                .replace("%2B", "+")
                .replace("%2b", "+");
            assert_eq!(decoded, CID);
            loop {
                line.clear();
                assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ngood")
                .await
                .unwrap();
        };
        let client = async {
            assert_eq!(
                fetch(&store, &reference, 10).await.unwrap().as_ref(),
                b"good"
            );
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server, client)
        })
        .await
        .unwrap();
    }
}
