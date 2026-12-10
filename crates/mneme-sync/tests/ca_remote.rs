//! End-to-end tests for pluggable `CaRemote`, client-side AEAD/Zstd transforms,
//! encrypted S3 (`S3CaRemote` + SigV4), `IrohBlobsRemote`, erasure-barrier
//! non-resurrection on historical restore, lazy hydration fallback, and
//! fail-closed negative security checks.

#![allow(clippy::unwrap_used, clippy::expect_used)]

const ZIP_BOMB_PLAIN_BYTES: usize = 2 * 1024 * 1024;
const ZIP_BOMB_LIMIT_BYTES: u64 = 64 * 1024;
const ENC_KEY_BYTE: u8 = 0x5a;
#[cfg(any(feature = "s3", feature = "iroh-blobs-remote"))]
const TEST_MAX_BLOB_BYTES: u64 = 32 * 1024 * 1024;

#[cfg(feature = "s3")]
const TEST_CLOCK_NANOS: i64 = 1_700_000_000_000_000_000;
#[cfg(feature = "s3")]
const TEST_ISSUED_SECS: u64 = 1_700_000_000;
#[cfg(all(feature = "s3", feature = "iroh-blobs-remote"))]
const TWO_MIB_TEXT_REPEATS: usize = 34_000;
#[cfg(all(feature = "s3", feature = "iroh-blobs-remote"))]
const BINARY_ATTACHMENT_BYTES: usize = 262_144;
#[cfg(feature = "s3")]
const MOCK_S3_ACCESS_KEY: &str = "AKIAEXAMPLEMNEME0001";
#[cfg(feature = "s3")]
const MOCK_S3_SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYMNEMESECRETKEY";
#[cfg(feature = "s3")]
const MOCK_S3_SESSION_TOKEN: &str = "FwoGZXIvYXdzEMnemeSessionTokenSecret0001";
#[cfg(feature = "s3")]
const MOCK_S3_REGION: &str = "us-east-1";
#[cfg(feature = "s3")]
const MOCK_S3_BUCKET: &str = "mneme-ca-archive";
#[cfg(feature = "s3")]
const S3_TIMEOUT_SECS: u64 = 10;
#[cfg(feature = "s3")]
const SCHEMA_V2: u32 = 2;
#[cfg(feature = "s3")]
const KEY_SEED_PRIMARY: u8 = 0x11;
#[cfg(feature = "s3")]
const KEY_SEED_ROGUE: u8 = 0x99;
#[cfg(feature = "s3")]
const SIGV4_HASH_LEN: usize = 64;
#[cfg(feature = "s3")]
const HEADER_SEPARATOR_LEN: usize = 4;
#[cfg(feature = "s3")]
const ONE_PER_PAGE: usize = 1;
#[cfg(feature = "s3")]
const TWO_PER_PAGE: usize = 2;

fn test_encryption_key() -> mneme_sync::RemoteEncryptionKey {
    mneme_sync::RemoteEncryptionKey::from_bytes([ENC_KEY_BYTE; 32]).expect("enc key")
}

#[cfg(feature = "s3")]
fn scope() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "cedar").expect("scope")
}

#[cfg(feature = "s3")]
fn fixed_config() -> mneme_store::WorkspaceConfig {
    mneme_store::WorkspaceConfig::new(
        Box::new(mneme_store::FixedClock::new(
            mneme_core::Timestamp::from_nanos(TEST_CLOCK_NANOS),
        )),
        Box::new(mneme_store::NoFaults),
    )
}

#[cfg(feature = "s3")]
fn config_factory() -> mneme_sync::WorkspaceConfigFactory {
    std::sync::Arc::new(fixed_config)
}

#[cfg(feature = "s3")]
fn fixed_clock_arc() -> std::sync::Arc<dyn mneme_store::Clock> {
    std::sync::Arc::new(mneme_store::FixedClock::new(
        mneme_core::Timestamp::from_nanos(TEST_CLOCK_NANOS),
    ))
}

#[cfg(feature = "s3")]
fn secret_key(seed: u8) -> iroh::SecretKey {
    iroh::SecretKey::from_bytes(&[seed; 32])
}

#[cfg(feature = "s3")]
fn create_base_workspace(root: &std::path::Path) -> (mneme_store::Workspace, String) {
    let mut workspace =
        mneme_store::Workspace::create(root, fixed_config()).expect("create workspace");
    let genesis = workspace.current_revision().expect("genesis");
    let records: Vec<mneme_store::RecordDraft> = mneme_core::fixtures::fixture_batch()
        .iter()
        .map(|record| mneme_store::RecordDraft {
            schema_version: record.schema_version,
            kind: record.kind,
            record_id: record.record_id,
            revision_id: record.revision_id,
            predecessor: record.predecessor,
            scope: record.scope.clone(),
            payload: record.payload.clone(),
        })
        .collect();
    let _outcome = workspace
        .commit(mneme_store::CommitCommand {
            base: genesis,
            actor: "ca-remote-test".to_owned(),
            scope: scope(),
            idempotency_key: "base-fixture".to_owned(),
            records,
            source_blobs: vec![mneme_store::SourceBlobDraft::inline(
                mneme_core::fixtures::SOURCE_TEXT.as_bytes().to_vec(),
                mneme_core::Symbol::from("text/asciidoc"),
            )],
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: None,
        })
        .expect("commit base fixture");
    let vault_id = workspace.genesis_revision().expect("genesis").to_hex();
    (workspace, vault_id)
}

#[cfg(feature = "s3")]
fn commit_source_note(
    workspace: &mut mneme_store::Workspace,
    idempotency_key: &str,
    record_id: mneme_core::RecordId,
    revision_id: mneme_core::RevisionId,
    path_hint: &str,
    media_type: &str,
    bytes: Vec<u8>,
) -> mneme_core::ContentDigest {
    let digest = mneme_core::ContentDigest::of_source_bytes(&bytes);
    let retained = mneme_core::RetainedSource::new(digest, bytes.len() as u64, media_type)
        .expect("retained source");
    let base = workspace.current_revision().expect("base revision");
    let draft = mneme_store::RecordDraft {
        schema_version: SCHEMA_V2,
        kind: mneme_core::RecordKind::SourceRevision,
        record_id,
        revision_id,
        predecessor: None,
        scope: scope(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("content"),
                mneme_core::SourceContent::Retained(retained).to_value(),
            ),
            (
                mneme_core::Symbol::from("acquisition"),
                mneme_core::Value::symbol("authored"),
            ),
            (
                mneme_core::Symbol::from("path-hint"),
                mneme_core::Value::string(path_hint),
            ),
        ]),
    };
    let _outcome = workspace
        .commit(mneme_store::CommitCommand {
            base,
            actor: "ca-remote-test".to_owned(),
            scope: scope(),
            idempotency_key: idempotency_key.to_owned(),
            records: vec![draft],
            source_blobs: vec![mneme_store::SourceBlobDraft::inline(
                bytes,
                mneme_core::Symbol::from(media_type),
            )],
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: None,
        })
        .expect("commit source note");
    digest
}

#[cfg(all(feature = "s3", feature = "iroh-blobs-remote"))]
fn build_large_compressible_text() -> Vec<u8> {
    let line = "= Mneme Multi-Megabyte Archival Section\n\nContent-addressed encrypted archival payload line with deterministic repetition.\n";
    let mut out = Vec::with_capacity(line.len().saturating_mul(TWO_MIB_TEXT_REPEATS));
    for _ in 0..TWO_MIB_TEXT_REPEATS {
        out.extend_from_slice(line.as_bytes());
    }
    out
}

#[cfg(all(feature = "s3", feature = "iroh-blobs-remote"))]
fn build_pseudo_random_binary() -> Vec<u8> {
    let mut out = Vec::with_capacity(BINARY_ATTACHMENT_BYTES);
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    while out.len() < BINARY_ATTACHMENT_BYTES {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(BINARY_ATTACHMENT_BYTES);
    out
}

#[cfg(feature = "s3")]
mod mock_s3 {
    use sha2::Digest;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::{
        HEADER_SEPARATOR_LEN, MOCK_S3_ACCESS_KEY, MOCK_S3_BUCKET, MOCK_S3_REGION,
        MOCK_S3_SECRET_KEY, MOCK_S3_SESSION_TOKEN, S3_TIMEOUT_SECS, SIGV4_HASH_LEN,
        fixed_clock_arc,
    };

    const STATUS_OK: u16 = 200;
    const STATUS_BAD_REQUEST: u16 = 400;
    const STATUS_FORBIDDEN: u16 = 403;
    const STATUS_NOT_FOUND: u16 = 404;
    const STATUS_PRECONDITION_FAILED: u16 = 412;
    const MAX_MOCK_REQUEST_BYTES: usize = 64 * 1024 * 1024;
    const READ_BUF_BYTES: usize = 16 * 1024;
    const HMAC_BLOCK_BYTES: usize = 64;
    const HMAC_IPAD: u8 = 0x36;
    const HMAC_OPAD: u8 = 0x5c;
    const SHA256_BYTES: usize = 32;

    #[derive(Default)]
    pub struct MockS3State {
        pub objects: std::collections::BTreeMap<String, Vec<u8>>,
        pub put_requests: u64,
        pub precondition_412_count: u64,
        pub list_requests: u64,
        pub sigv4_verified_count: u64,
        pub page_size: usize,
    }

    pub struct MockS3Server {
        pub endpoint_url: String,
        pub state: std::sync::Arc<std::sync::Mutex<MockS3State>>,
        shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl MockS3Server {
        pub async fn start(page_size: usize) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind mock S3");
            let addr = listener.local_addr().expect("local addr");
            let state = std::sync::Arc::new(std::sync::Mutex::new(MockS3State {
                page_size,
                ..MockS3State::default()
            }));
            let state_clone = std::sync::Arc::clone(&state);
            let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();
            let task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = &mut shutdown_rx => break,
                        accepted = listener.accept() => {
                            let Ok((stream, _)) = accepted else {
                                break;
                            };
                            let conn_state = std::sync::Arc::clone(&state_clone);
                            let handle = tokio::spawn(async move {
                                handle_connection(stream, conn_state).await;
                            });
                            drop(handle);
                        }
                    }
                }
            });
            Self {
                endpoint_url: format!("http://{addr}"),
                state,
                shutdown_tx: Some(shutdown_tx),
                task,
            }
        }

        pub fn client(&self, prefix: Option<String>) -> mneme_sync::S3CaRemote {
            let credentials = mneme_sync::S3Credentials::new(
                MOCK_S3_ACCESS_KEY,
                MOCK_S3_SECRET_KEY,
                Some(MOCK_S3_SESSION_TOKEN.to_owned()),
            )
            .expect("creds");
            mneme_sync::S3CaRemote::new(mneme_sync::S3RemoteConfig {
                endpoint_url: self.endpoint_url.clone(),
                bucket: MOCK_S3_BUCKET.to_owned(),
                region: MOCK_S3_REGION.to_owned(),
                prefix,
                credentials,
                path_style: true,
                timeout: std::time::Duration::from_secs(S3_TIMEOUT_SECS),
                clock: fixed_clock_arc(),
            })
            .expect("build S3CaRemote")
        }

        pub fn stored_keys(&self) -> Vec<String> {
            self.state
                .lock()
                .expect("lock")
                .objects
                .keys()
                .cloned()
                .collect()
        }

        pub fn get_raw_object(&self, key: &str) -> Option<Vec<u8>> {
            self.state.lock().expect("lock").objects.get(key).cloned()
        }

        pub fn inject_raw_object(&self, key: impl Into<String>, bytes: Vec<u8>) {
            self.state
                .lock()
                .expect("lock")
                .objects
                .insert(key.into(), bytes);
        }

        pub async fn shutdown(mut self) {
            if let Some(tx) = self.shutdown_tx.take() {
                let _sent = tx.send(()).is_ok();
            }
            let _joined = self.task.await.is_ok();
        }
    }

    async fn handle_connection(
        mut stream: tokio::net::TcpStream,
        state: std::sync::Arc<std::sync::Mutex<MockS3State>>,
    ) {
        let mut buf = Vec::new();
        loop {
            let Some(request) = read_http_request(&mut stream, &mut buf).await else {
                return;
            };
            let (status, content_type, body) = process_request(&request, &state);
            let reason = match status {
                STATUS_OK => "OK",
                STATUS_BAD_REQUEST => "Bad Request",
                STATUS_FORBIDDEN => "Forbidden",
                STATUS_NOT_FOUND => "Not Found",
                STATUS_PRECONDITION_FAILED => "Precondition Failed",
                _ => "Error",
            };
            let is_head = request.method == "HEAD";
            let header = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                body.len()
            );
            if stream.write_all(header.as_bytes()).await.is_err() {
                return;
            }
            if !is_head && !body.is_empty() && stream.write_all(&body).await.is_err() {
                return;
            }
            if stream.flush().await.is_err() {
                return;
            }
        }
    }

    struct HttpRequest {
        method: String,
        path: String,
        query: String,
        headers: std::collections::BTreeMap<String, String>,
        body: Vec<u8>,
    }

    async fn read_http_request(
        stream: &mut tokio::net::TcpStream,
        buffer: &mut Vec<u8>,
    ) -> Option<HttpRequest> {
        let mut chunk = [0_u8; READ_BUF_BYTES];
        let header_end = loop {
            if let Some(pos) = find_header_end(buffer) {
                break pos;
            }
            if buffer.len() > MAX_MOCK_REQUEST_BYTES {
                return None;
            }
            let read = stream.read(&mut chunk).await.ok()?;
            if read == 0 {
                return None;
            }
            buffer.extend_from_slice(&chunk[..read]);
        };

        let header_bytes = buffer[..header_end].to_vec();
        let header_text = std::str::from_utf8(&header_bytes).ok()?;
        let mut lines = header_text.split("\r\n");
        let request_line = lines.next()?;
        let mut parts = request_line.split_whitespace();
        let method = parts.next()?.to_owned();
        let target = parts.next()?;
        let (path, query) = match target.split_once('?') {
            Some((p, q)) => (p.to_owned(), q.to_owned()),
            None => (target.to_owned(), String::new()),
        };

        let mut headers = std::collections::BTreeMap::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
            }
        }
        let content_length = headers
            .get("content-length")
            .and_then(|val| val.parse::<usize>().ok())
            .unwrap_or(0);
        let body_start = header_end.saturating_add(HEADER_SEPARATOR_LEN);
        let total_needed = body_start.saturating_add(content_length);
        while buffer.len() < total_needed {
            let read = stream.read(&mut chunk).await.ok()?;
            if read == 0 {
                return None;
            }
            buffer.extend_from_slice(&chunk[..read]);
        }
        let body = buffer[body_start..total_needed].to_vec();
        buffer.drain(..total_needed);
        Some(HttpRequest {
            method,
            path,
            query,
            headers,
            body,
        })
    }

    fn find_header_end(buf: &[u8]) -> Option<usize> {
        buf.windows(HEADER_SEPARATOR_LEN)
            .position(|window| window == b"\r\n\r\n")
    }

    fn process_request(
        request: &HttpRequest,
        state: &std::sync::Arc<std::sync::Mutex<MockS3State>>,
    ) -> (u16, &'static str, Vec<u8>) {
        if !verify_sigv4(request) {
            return (
                STATUS_FORBIDDEN,
                "text/plain",
                b"SigV4 verification failed".to_vec(),
            );
        }
        let mut guard = state.lock().expect("lock state");
        guard.sigv4_verified_count = guard.sigv4_verified_count.saturating_add(1);

        let bucket_prefix = format!("/{MOCK_S3_BUCKET}");
        if request.method == "GET" && request.path == bucket_prefix {
            guard.list_requests = guard.list_requests.saturating_add(1);
            let params = parse_query(&request.query);
            if params.get("list-type").map(String::as_str) != Some("2") {
                return (
                    STATUS_BAD_REQUEST,
                    "text/plain",
                    b"expected list-type=2".to_vec(),
                );
            }
            let prefix = params.get("prefix").cloned().unwrap_or_default();
            let start_idx = match params.get("continuation-token") {
                None => 0_usize,
                Some(tok) => {
                    let Some(idx_str) = tok.strip_prefix("tok&lt;") else {
                        return (
                            STATUS_BAD_REQUEST,
                            "text/plain",
                            b"corrupted continuation token (XML double-unescape bug)".to_vec(),
                        );
                    };
                    let Ok(parsed) = idx_str.parse::<usize>() else {
                        return (
                            STATUS_BAD_REQUEST,
                            "text/plain",
                            b"invalid continuation token".to_vec(),
                        );
                    };
                    parsed
                }
            };
            let matching: Vec<String> = guard
                .objects
                .keys()
                .filter(|key| key.starts_with(&prefix))
                .cloned()
                .collect();
            let page_size = guard.page_size.max(1);
            let end_idx = start_idx.saturating_add(page_size).min(matching.len());
            let page_keys = if start_idx < matching.len() {
                &matching[start_idx..end_idx]
            } else {
                &[]
            };
            let is_truncated = end_idx < matching.len();
            let mut xml =
                String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult>");
            xml.push_str(&format!(
                "<IsTruncated>{}</IsTruncated>",
                if is_truncated { "true" } else { "false" }
            ));
            if is_truncated {
                xml.push_str(&format!(
                    "<NextContinuationToken>tok&amp;lt;{end_idx}</NextContinuationToken>"
                ));
            }
            for key in page_keys {
                xml.push_str(&format!("<Contents><Key>{key}</Key></Contents>"));
            }
            xml.push_str("</ListBucketResult>");
            return (STATUS_OK, "application/xml", xml.into_bytes());
        }

        let object_prefix = format!("/{MOCK_S3_BUCKET}/");
        let Some(key) = request.path.strip_prefix(&object_prefix) else {
            return (STATUS_NOT_FOUND, "text/plain", b"unknown bucket".to_vec());
        };
        let key = percent_decode(key);

        match request.method.as_str() {
            "HEAD" => {
                if guard.objects.contains_key(&key) {
                    (STATUS_OK, "application/octet-stream", Vec::new())
                } else {
                    (STATUS_NOT_FOUND, "text/plain", Vec::new())
                }
            }
            "GET" => match guard.objects.get(&key) {
                Some(bytes) => (STATUS_OK, "application/octet-stream", bytes.clone()),
                None => (STATUS_NOT_FOUND, "text/plain", b"NoSuchKey".to_vec()),
            },
            "PUT" => {
                guard.put_requests = guard.put_requests.saturating_add(1);
                if !request.headers.contains_key("content-length") {
                    return (
                        STATUS_BAD_REQUEST,
                        "text/plain",
                        b"missing Content-Length on PUT".to_vec(),
                    );
                }
                if request.headers.get("if-none-match").map(String::as_str) != Some("*") {
                    return (
                        STATUS_BAD_REQUEST,
                        "text/plain",
                        b"missing If-None-Match: *".to_vec(),
                    );
                }
                if guard.objects.contains_key(&key) {
                    guard.precondition_412_count = guard.precondition_412_count.saturating_add(1);
                    return (
                        STATUS_PRECONDITION_FAILED,
                        "text/plain",
                        b"PreconditionFailed".to_vec(),
                    );
                }
                guard.objects.insert(key, request.body.clone());
                (STATUS_OK, "text/plain", Vec::new())
            }
            _ => (
                STATUS_BAD_REQUEST,
                "text/plain",
                b"unsupported method".to_vec(),
            ),
        }
    }

    fn verify_sigv4(request: &HttpRequest) -> bool {
        let Some(auth) = request.headers.get("authorization") else {
            return false;
        };
        let Some(amz_date) = request.headers.get("x-amz-date") else {
            return false;
        };
        let Some(payload_hash) = request.headers.get("x-amz-content-sha256") else {
            return false;
        };
        let actual_payload_hash = hex_encode(&sha2::Sha256::digest(&request.body));
        if *payload_hash != actual_payload_hash {
            return false;
        }
        let Some(rest) = auth.strip_prefix("AWS4-HMAC-SHA256 ") else {
            return false;
        };
        let mut credential = None;
        let mut signed_headers = None;
        let mut signature = None;
        for part in rest.split(',') {
            let trimmed = part.trim();
            if let Some(val) = trimmed.strip_prefix("Credential=") {
                credential = Some(val);
            } else if let Some(val) = trimmed.strip_prefix("SignedHeaders=") {
                signed_headers = Some(val);
            } else if let Some(val) = trimmed.strip_prefix("Signature=") {
                signature = Some(val);
            }
        }
        let (Some(credential), Some(signed_headers), Some(signature)) =
            (credential, signed_headers, signature)
        else {
            return false;
        };
        if signature.len() != SIGV4_HASH_LEN {
            return false;
        }
        let Some((akid, scope)) = credential.split_once('/') else {
            return false;
        };
        if akid != MOCK_S3_ACCESS_KEY {
            return false;
        }
        let date_stamp = &amz_date[..8];
        let expected_scope = format!("{date_stamp}/{MOCK_S3_REGION}/s3/aws4_request");
        if scope != expected_scope {
            return false;
        }

        let mut canonical_headers = String::new();
        for name in signed_headers.split(';') {
            let Some(val) = request.headers.get(name) else {
                return false;
            };
            canonical_headers.push_str(name);
            canonical_headers.push(':');
            canonical_headers.push_str(val.trim());
            canonical_headers.push('\n');
        }
        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            request.method,
            request.path,
            request.query,
            canonical_headers,
            signed_headers,
            payload_hash
        );
        let canonical_hash = hex_encode(&sha2::Sha256::digest(canonical_request.as_bytes()));
        let string_to_sign =
            format!("AWS4-HMAC-SHA256\n{amz_date}\n{expected_scope}\n{canonical_hash}");
        let k_date = hmac(
            format!("AWS4{MOCK_S3_SECRET_KEY}").as_bytes(),
            date_stamp.as_bytes(),
        );
        let k_region = hmac(&k_date, MOCK_S3_REGION.as_bytes());
        let k_service = hmac(&k_region, b"s3");
        let k_signing = hmac(&k_service, b"aws4_request");
        let expected_sig = hex_encode(&hmac(&k_signing, string_to_sign.as_bytes()));
        signature == expected_sig
    }

    fn hmac(key: &[u8], msg: &[u8]) -> [u8; SHA256_BYTES] {
        let mut block = [0_u8; HMAC_BLOCK_BYTES];
        if key.len() > HMAC_BLOCK_BYTES {
            let h: [u8; SHA256_BYTES] = sha2::Sha256::digest(key).into();
            block[..SHA256_BYTES].copy_from_slice(&h);
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [HMAC_IPAD; HMAC_BLOCK_BYTES];
        let mut opad = [HMAC_OPAD; HMAC_BLOCK_BYTES];
        for i in 0..HMAC_BLOCK_BYTES {
            ipad[i] ^= block[i];
            opad[i] ^= block[i];
        }
        let mut inner = sha2::Sha256::new();
        inner.update(ipad);
        inner.update(msg);
        let inner_hash: [u8; SHA256_BYTES] = inner.finalize().into();
        let mut outer = sha2::Sha256::new();
        outer.update(opad);
        outer.update(inner_hash);
        outer.finalize().into()
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len().saturating_mul(2));
        for byte in bytes {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    fn parse_query(query: &str) -> std::collections::BTreeMap<String, String> {
        let mut map = std::collections::BTreeMap::new();
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                map.insert(percent_decode(k), percent_decode(v));
            }
        }
        map
    }

    fn percent_decode(input: &str) -> String {
        let bytes = input.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0_usize;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }
}

#[cfg(all(feature = "s3", feature = "iroh-blobs-remote"))]
#[tokio::test]
async fn multi_megabyte_encrypted_roundtrip_across_s3_and_iroh_blobs_remotes() {
    use mneme_sync::CaRemote;

    let temp = tempfile::tempdir().expect("tempdir");
    let source_root = temp.path().join("source");
    let restore_s3_root = temp.path().join("restored-s3");
    let restore_iroh_root = temp.path().join("restored-iroh");

    let (mut source_ws, vault_id) = create_base_workspace(&source_root);
    let large_text = build_large_compressible_text();
    assert!(large_text.len() > 2 * 1024 * 1024);
    let binary_attachment = build_pseudo_random_binary();

    let text_digest = commit_source_note(
        &mut source_ws,
        "large-text-note",
        mneme_core::RecordId::from_bytes([0x21; 16]),
        mneme_core::RevisionId::from_bytes([0x22; 16]),
        "notes/large.adoc",
        "text/asciidoc",
        large_text.clone(),
    );
    let binary_digest = commit_source_note(
        &mut source_ws,
        "binary-attachment",
        mneme_core::RecordId::from_bytes([0x23; 16]),
        mneme_core::RevisionId::from_bytes([0x24; 16]),
        "assets/sample.bin",
        "application/octet-stream",
        binary_attachment.clone(),
    );

    let signer_key = secret_key(KEY_SEED_PRIMARY);
    let mut trusted = std::collections::BTreeSet::new();
    trusted.insert(signer_key.public());
    let transform = mneme_sync::BlobTransformConfig::encrypted(test_encryption_key());

    // 1. Push & restore over mock S3 (SigV4 + If-None-Match + prefix + AEAD + zstd).
    let mock = mock_s3::MockS3Server::start(TWO_PER_PAGE).await;
    let s3_remote = mock.client(Some("vault-backups".to_owned()));

    let push_s3 = mneme_sync::push_workspace_archive(
        &s3_remote,
        &mneme_sync::ArchivePushRequest {
            workspace: &source_ws,
            vault_id: &vault_id,
            scope: &scope(),
            signing_key: &signer_key,
            issued_at_unix_secs: TEST_ISSUED_SECS,
            transform: &transform,
        },
    )
    .await
    .expect("push to S3");
    assert!(push_s3.blobs_uploaded >= 4);
    assert_eq!(push_s3.blobs_deduplicated, 0);
    assert!(!push_s3.already_present);

    // Verify canonical layout and ZERO sqlite ledger keys.
    let s3_keys = mock.stored_keys();
    assert!(!s3_keys.is_empty());
    for key in &s3_keys {
        let lower = key.to_ascii_lowercase();
        assert!(!lower.contains("ledger.sqlite"));
        assert!(!lower.ends_with(".sqlite"));
        assert!(!lower.ends_with(".sqlite3"));
        assert!(!lower.ends_with("-wal"));
        assert!(!lower.ends_with("-shm"));
        let is_canonical_key = key.starts_with("vault-backups/blobs/blake3/")
            || key.starts_with(&format!("vault-backups/manifests/{vault_id}/"));
        assert!(is_canonical_key);
    }

    // Verify client-side encryption + zstd compression on the stored >2 MiB text blob.
    let stored_text_key = format!(
        "vault-backups/{}",
        mneme_sync::blob_object_key(&text_digest)
    );
    let raw_s3_text = mock
        .get_raw_object(&stored_text_key)
        .expect("stored text blob on S3");
    assert!(raw_s3_text.starts_with(mneme_sync::ENCRYPTED_BLOB_MAGIC));
    assert!(raw_s3_text.len() < large_text.len() / 10);

    // Verify direct write-once 412 Precondition Failed idempotency on S3.
    let dup_disposition = s3_remote
        .put_blob(&text_digest, &raw_s3_text)
        .await
        .expect("idempotent 412 put_blob");
    assert_eq!(
        dup_disposition,
        mneme_sync::PutBlobDisposition::AlreadyPresent
    );
    assert!(mock.state.lock().expect("lock").precondition_412_count >= 1);
    assert!(mock.state.lock().expect("lock").sigv4_verified_count >= 5);

    // Second archive push deduplicates all blobs cleanly.
    let push_s3_again = mneme_sync::push_workspace_archive(
        &s3_remote,
        &mneme_sync::ArchivePushRequest {
            workspace: &source_ws,
            vault_id: &vault_id,
            scope: &scope(),
            signing_key: &signer_key,
            issued_at_unix_secs: TEST_ISSUED_SECS,
            transform: &transform,
        },
    )
    .await
    .expect("idempotent second push to S3");
    assert_eq!(push_s3_again.blobs_uploaded, 0);
    assert_eq!(push_s3_again.blobs_deduplicated, push_s3.blobs_uploaded);
    assert!(push_s3_again.already_present);
    assert_eq!(push_s3_again.manifest, push_s3.manifest);

    // Restore from S3 into a brand-new node workspace and verify every byte.
    let restore_s3 = mneme_sync::restore_workspace_archive(
        &s3_remote,
        &mneme_sync::ArchiveRestoreRequest {
            vault_id: &vault_id,
            manifest_key: None,
            destination: &restore_s3_root,
            trusted_signers: &trusted,
            transform: &transform,
            workspace_config: config_factory(),
            max_blob_bytes: TEST_MAX_BLOB_BYTES,
        },
    )
    .await
    .expect("restore from S3");
    assert!(restore_s3.verify_report.is_healthy());
    assert_eq!(
        restore_s3.manifest.manifest_digest,
        push_s3.manifest.manifest_digest
    );
    assert!(restore_s3.blobs_verified >= 3);
    let restored_text =
        mneme_store::payload::read(&restore_s3_root, text_digest).expect("read text");
    assert_eq!(restored_text, large_text);
    let restored_bin =
        mneme_store::payload::read(&restore_s3_root, binary_digest).expect("read binary");
    assert_eq!(restored_bin, binary_attachment);

    // 2. Push & restore identical multi-megabyte workspace over IrohBlobsRemote.
    let disk_store = mneme_sync::DiskBlobStore::new().expect("disk store");
    let manifest_dir = temp.path().join("iroh-manifests");
    let iroh_remote = mneme_sync::IrohBlobsRemote::with_manifest_dir(disk_store, manifest_dir)
        .expect("iroh remote");

    let push_iroh = mneme_sync::push_workspace_archive(
        &iroh_remote,
        &mneme_sync::ArchivePushRequest {
            workspace: &source_ws,
            vault_id: &vault_id,
            scope: &scope(),
            signing_key: &signer_key,
            issued_at_unix_secs: TEST_ISSUED_SECS,
            transform: &transform,
        },
    )
    .await
    .expect("push to IrohBlobsRemote");
    assert!(push_iroh.blobs_uploaded >= 4);

    let restore_iroh = mneme_sync::restore_workspace_archive(
        &iroh_remote,
        &mneme_sync::ArchiveRestoreRequest {
            vault_id: &vault_id,
            manifest_key: Some(&push_iroh.manifest_key),
            destination: &restore_iroh_root,
            trusted_signers: &trusted,
            transform: &transform,
            workspace_config: config_factory(),
            max_blob_bytes: TEST_MAX_BLOB_BYTES,
        },
    )
    .await
    .expect("restore from IrohBlobsRemote");
    assert!(restore_iroh.verify_report.is_healthy());
    let iroh_restored_text =
        mneme_store::payload::read(&restore_iroh_root, text_digest).expect("read iroh text");
    assert_eq!(iroh_restored_text, large_text);
    let iroh_restored_bin =
        mneme_store::payload::read(&restore_iroh_root, binary_digest).expect("read iroh bin");
    assert_eq!(iroh_restored_bin, binary_attachment);

    mock.shutdown().await;
}

#[cfg(feature = "s3")]
#[tokio::test]
async fn restoring_older_snapshot_enforces_newer_erasure_barrier_and_never_resurrects() {
    let temp = tempfile::tempdir().expect("tempdir");
    let source_root = temp.path().join("source");
    let restore_root = temp.path().join("restored-s1");

    let (mut source_ws, vault_id) = create_base_workspace(&source_root);
    let keep_id = mneme_core::RecordId::from_bytes([0x31; 16]);
    let keep_rev = mneme_core::RevisionId::from_bytes([0x32; 16]);
    let keep_digest = commit_source_note(
        &mut source_ws,
        "keep-note",
        keep_id,
        keep_rev,
        "notes/keep.adoc",
        "text/asciidoc",
        b"= Public Note\n\nThis note survives erasure.\n".to_vec(),
    );

    let sensitive_id = mneme_core::RecordId::from_bytes([0x41; 16]);
    let sensitive_rev = mneme_core::RevisionId::from_bytes([0x42; 16]);
    let sensitive_digest = commit_source_note(
        &mut source_ws,
        "sensitive-note",
        sensitive_id,
        sensitive_rev,
        "notes/secret.adoc",
        "text/asciidoc",
        b"= Sensitive Note\n\nTOP-SECRET-ERASURE-TEST-PAYLOAD\n".to_vec(),
    );

    let signer_key = secret_key(KEY_SEED_PRIMARY);
    let mut trusted = std::collections::BTreeSet::new();
    trusted.insert(signer_key.public());
    let transform = mneme_sync::BlobTransformConfig::encrypted(test_encryption_key());

    // Configure mock S3 with page_size = 1 so ListObjectsV2 MUST paginate across S1 and S2!
    let mock = mock_s3::MockS3Server::start(ONE_PER_PAGE).await;
    let s3_remote = mock.client(None);

    // Push snapshot S1 (contains BOTH keep_id and sensitive_id, generation = 1).
    let s1 = mneme_sync::push_workspace_archive(
        &s3_remote,
        &mneme_sync::ArchivePushRequest {
            workspace: &source_ws,
            vault_id: &vault_id,
            scope: &scope(),
            signing_key: &signer_key,
            issued_at_unix_secs: TEST_ISSUED_SECS,
            transform: &transform,
        },
    )
    .await
    .expect("push S1");
    assert_eq!(s1.manifest.eligibility_generation, 1);

    // Forget the sensitive note (advancing eligibility_generation -> 2).
    let base = source_ws.current_revision().expect("head before forget");
    let next_gen = source_ws.eligibility_generation().expect("gen") + 1;
    let _forget_outcome = source_ws
        .commit(mneme_store::CommitCommand {
            base,
            actor: "ca-remote-test".to_owned(),
            scope: scope(),
            idempotency_key: "forget-sensitive-note".to_owned(),
            records: Vec::new(),
            source_blobs: Vec::new(),
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: Some(mneme_store::RetentionCommit {
                operation_id: "op-forget-sensitive".to_owned(),
                operation_kind: "forget".to_owned(),
                policy_version: "1".to_owned(),
                selectors: Vec::new(),
                suppressions: vec![mneme_store::RetentionSuppression {
                    operation_id: "op-forget-sensitive".to_owned(),
                    target: sensitive_id,
                    revision: None,
                    target_kind: "source-revision".to_owned(),
                    mode: mneme_store::SuppressionMode::Forgotten,
                    content_digest: Some(sensitive_digest),
                    generation: next_gen,
                }],
                locations: Vec::new(),
                retained_metadata: Vec::new(),
            }),
        })
        .expect("commit forget");

    // Push snapshot S2 (contains the gen=2 erasure barrier).
    let s2 = mneme_sync::push_workspace_archive(
        &s3_remote,
        &mneme_sync::ArchivePushRequest {
            workspace: &source_ws,
            vault_id: &vault_id,
            scope: &scope(),
            signing_key: &signer_key,
            issued_at_unix_secs: TEST_ISSUED_SECS + 10,
            transform: &transform,
        },
    )
    .await
    .expect("push S2");
    assert_eq!(s2.manifest.eligibility_generation, 2);

    // Restore OLDER snapshot S1 onto a fresh node!
    let restore = mneme_sync::restore_workspace_archive(
        &s3_remote,
        &mneme_sync::ArchiveRestoreRequest {
            vault_id: &vault_id,
            manifest_key: Some(&s1.manifest_key),
            destination: &restore_root,
            trusted_signers: &trusted,
            transform: &transform,
            workspace_config: config_factory(),
            max_blob_bytes: TEST_MAX_BLOB_BYTES,
        },
    )
    .await
    .expect("restore older S1 under S2 erasure barrier");

    assert!(restore.verify_report.is_healthy());
    assert_eq!(restore.suppression_ledgers_scanned, 2);
    assert!(restore.effective_eligibility_generation >= 2);
    // Pagination with page_size=1 across 2 manifests must perform >= 2 list requests.
    assert!(mock.state.lock().expect("lock").list_requests >= 2);

    // Open restored workspace and verify sensitive_id was NOT resurrected and its bytes were purged!
    let restored_ws =
        mneme_store::Workspace::open(&restore_root, fixed_config()).expect("open restored");
    let snapshot = restored_ws.snapshot().expect("snapshot");
    let has_keep = snapshot.records.iter().any(|rec| rec.record_id == keep_id);
    let has_sensitive = snapshot
        .records
        .iter()
        .any(|rec| rec.record_id == sensitive_id);
    assert!(has_keep);
    assert!(!has_sensitive);

    let keep_bytes = mneme_store::payload::read(&restore_root, keep_digest).expect("keep bytes");
    assert_eq!(
        keep_bytes,
        b"= Public Note\n\nThis note survives erasure.\n"
    );
    assert!(mneme_store::payload::read(&restore_root, sensitive_digest).is_err());
    assert!(!restore_root.join("working/notes/secret.adoc").exists());

    mock.shutdown().await;
}

#[cfg(all(feature = "s3", feature = "iroh-blobs-remote"))]
#[tokio::test]
async fn lazy_hydration_falls_back_from_iroh_blobs_to_encrypted_s3_and_verifies_digest() {
    use mneme_sync::CaRemote;

    let vault_id = "vault-hydration-test";
    let plaintext = b"Lazy hydration verified content payload over iroh -> S3 fallback.\n";
    let digest = mneme_core::ContentDigest::of_source_bytes(plaintext);
    let transform = mneme_sync::BlobTransformConfig::encrypted(test_encryption_key());
    let encoded =
        mneme_sync::encode_remote_blob(vault_id, &digest, "text/plain", plaintext, &transform)
            .expect("encode blob");

    let mock = mock_s3::MockS3Server::start(TWO_PER_PAGE).await;
    let s3_fallback = mock.client(None);
    let disp = s3_fallback
        .put_blob(&digest, &encoded)
        .await
        .expect("upload to fallback S3");
    assert_eq!(disp, mneme_sync::PutBlobDisposition::Uploaded);

    let disk_store = mneme_sync::DiskBlobStore::new().expect("disk store");
    let iroh_primary = mneme_sync::IrohBlobsRemote::new(disk_store).expect("iroh primary");
    assert!(!iroh_primary.has_blob(&digest).await.expect("has_blob"));

    // Primary misses -> transparently hydrates & verifies from encrypted S3 fallback.
    let from_fallback = mneme_sync::hydrate_blob_with_fallback(
        &iroh_primary,
        Some(&s3_fallback),
        vault_id,
        &digest,
        TEST_MAX_BLOB_BYTES,
        &transform,
    )
    .await
    .expect("hydrate from fallback");
    assert_eq!(
        from_fallback.source,
        mneme_sync::HydratedBlobSource::Fallback
    );
    assert_eq!(from_fallback.bytes, plaintext);

    // Populate primary -> hydrates directly from IrohBlobsRemote without touching fallback.
    let _put_primary = iroh_primary
        .put_blob(&digest, &encoded)
        .await
        .expect("put primary");
    let from_primary = mneme_sync::hydrate_blob_with_fallback(
        &iroh_primary,
        None,
        vault_id,
        &digest,
        TEST_MAX_BLOB_BYTES,
        &transform,
    )
    .await
    .expect("hydrate from primary");
    assert_eq!(from_primary.source, mneme_sync::HydratedBlobSource::Primary);
    assert_eq!(from_primary.bytes, plaintext);

    mock.shutdown().await;
}

#[cfg(feature = "iroh-blobs-remote")]
#[tokio::test]
async fn iroh_blobs_remote_handles_zero_translation_blake3_and_legacy_sha256_mapping() {
    use mneme_sync::CaRemote;

    let store = mneme_sync::DiskBlobStore::new().expect("disk store");
    let remote = mneme_sync::IrohBlobsRemote::new(store).expect("iroh remote");

    let blake3_bytes = b"native blake3 zero translation blob bytes";
    let blake3_digest = mneme_core::ContentDigest::of_source_bytes_with(
        blake3_bytes,
        mneme_core::HashAlgorithm::Blake3,
    );
    let disp1 = remote
        .put_blob(&blake3_digest, blake3_bytes)
        .await
        .expect("put blake3");
    assert_eq!(disp1, mneme_sync::PutBlobDisposition::Uploaded);
    let disp1_dup = remote
        .put_blob(&blake3_digest, blake3_bytes)
        .await
        .expect("put blake3 dup");
    assert_eq!(disp1_dup, mneme_sync::PutBlobDisposition::AlreadyPresent);
    let resolved_b3 = remote
        .digest_map()
        .resolve_transport_hash(&blake3_digest)
        .expect("resolve b3")
        .expect("b3 present");
    assert_eq!(resolved_b3.as_bytes(), blake3_digest.as_bytes());
    let fetched_b3 = remote
        .get_blob(&blake3_digest, TEST_MAX_BLOB_BYTES)
        .await
        .expect("get b3");
    assert_eq!(fetched_b3, blake3_bytes);

    let sha256_bytes = b"legacy sha256 blob bytes mapped to blake3";
    let sha256_digest = mneme_core::ContentDigest::of_source_bytes_with(
        sha256_bytes,
        mneme_core::HashAlgorithm::Sha256,
    );
    let disp2 = remote
        .put_blob(&sha256_digest, sha256_bytes)
        .await
        .expect("put sha256");
    assert_eq!(disp2, mneme_sync::PutBlobDisposition::Uploaded);
    let resolved_sha = remote
        .digest_map()
        .resolve_transport_hash(&sha256_digest)
        .expect("resolve sha")
        .expect("sha mapping");
    assert_eq!(
        resolved_sha.as_bytes(),
        blake3::hash(sha256_bytes).as_bytes()
    );
    assert_eq!(
        remote
            .digest_map()
            .lookup_sha256(resolved_sha)
            .expect("reverse lookup"),
        Some(*sha256_digest.as_bytes())
    );
    let fetched_sha = remote
        .get_blob(&sha256_digest, TEST_MAX_BLOB_BYTES)
        .await
        .expect("get sha256");
    assert_eq!(fetched_sha, sha256_bytes);
}

#[test]
fn negative_security_codec_tamper_downgrade_zip_bomb_and_key_validation() {
    let vault_id = "vault-sec-test";
    let plaintext = b"Confidential archival record payload.";
    let digest = mneme_core::ContentDigest::of_source_bytes(plaintext);
    let enc_key = test_encryption_key();
    let enc_cfg = mneme_sync::BlobTransformConfig::encrypted(enc_key.clone());

    let encoded =
        mneme_sync::encode_remote_blob(vault_id, &digest, "text/plain", plaintext, &enc_cfg)
            .expect("encode encrypted");
    assert!(encoded.starts_with(mneme_sync::ENCRYPTED_BLOB_MAGIC));

    // 1. Tampered ciphertext fails closed.
    let mut tampered = encoded.clone();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0xff;
    assert!(mneme_sync::decode_remote_blob(vault_id, &digest, &tampered, &enc_cfg).is_err());

    // 2. Tampered AAD (wrong vault_id) fails closed.
    assert!(mneme_sync::decode_remote_blob("other-vault", &digest, &encoded, &enc_cfg).is_err());

    // 3. Tampered AAD (wrong digest) fails closed.
    let wrong_digest = mneme_core::ContentDigest::of_source_bytes(b"different");
    assert!(mneme_sync::decode_remote_blob(vault_id, &wrong_digest, &encoded, &enc_cfg).is_err());

    // 4. Plaintext downgrade attack when encryption key is configured fails closed.
    let plain_cfg = mneme_sync::BlobTransformConfig::plaintext();
    let unencrypted =
        mneme_sync::encode_remote_blob(vault_id, &digest, "text/plain", plaintext, &plain_cfg)
            .expect("encode plaintext");
    assert!(mneme_sync::decode_remote_blob(vault_id, &digest, &unencrypted, &enc_cfg).is_err());
    assert!(mneme_sync::decode_remote_blob(vault_id, &digest, plaintext, &enc_cfg).is_err());

    // 5. Decoding encrypted blob without key fails closed.
    assert!(mneme_sync::decode_remote_blob(vault_id, &digest, &encoded, &plain_cfg).is_err());

    // 6. Zip-bomb oversized decompression fails closed with SizeLimitExceeded.
    let bomb_plain = vec![b'A'; ZIP_BOMB_PLAIN_BYTES];
    let bomb_digest = mneme_core::ContentDigest::of_source_bytes(&bomb_plain);
    let bomb_encoded =
        mneme_sync::encode_remote_blob(vault_id, &bomb_digest, "text/plain", &bomb_plain, &enc_cfg)
            .expect("encode compressible payload");
    assert!(bomb_encoded.len() < 4096);
    let tight_cfg = mneme_sync::BlobTransformConfig {
        encryption_key: Some(enc_key.clone()),
        zstd_for_text: true,
        max_decompressed_bytes: ZIP_BOMB_LIMIT_BYTES,
    };
    let bomb_res =
        mneme_sync::decode_remote_blob(vault_id, &bomb_digest, &bomb_encoded, &tight_cfg);
    assert!(matches!(
        bomb_res,
        Err(mneme_sync::Failure::SizeLimitExceeded { .. })
    ));

    // 7. All-zero encryption key rejected, Debug output redacted.
    assert!(mneme_sync::RemoteEncryptionKey::from_bytes([0_u8; 32]).is_err());
    let key_debug = format!("{enc_key:?}");
    assert!(key_debug.contains("REDACTED"));
    assert!(!key_debug.contains("5a"));

    // 8. Canonical key validation rejects SQLite / WAL / SHM / traversal keys.
    for forbidden_key in [
        "ledger.sqlite3",
        "manifests/v1/ledger.sqlite3",
        "blobs/blake3/aa/ledger.sqlite3-wal",
        "blobs/blake3/aa/ledger.sqlite3-shm",
        "backup.sqlite",
        "db-wal",
        "db-shm",
        "../escape",
        "blobs/../secret",
        "/leading/slash",
        "back\\slash",
        "bad\ncontrol",
    ] {
        assert!(mneme_sync::validate_remote_key(forbidden_key).is_err());
    }
    assert!(mneme_sync::validate_vault_id("ledger.sqlite3").is_err());
    assert!(mneme_sync::validate_vault_id("../evil").is_err());
    assert!(mneme_sync::validate_vault_id("vault/slash").is_err());
    assert!(mneme_sync::validate_vault_id("valid_vault-01.prod").is_ok());
}

#[cfg(feature = "s3")]
#[tokio::test]
async fn negative_security_untrusted_signer_s3_endpoints_redaction_and_size_limit() {
    use mneme_sync::CaRemote;

    // 1. S3 endpoint validation rejects non-HTTPS non-loopback, credentials, query, fragment.
    let creds = mneme_sync::S3Credentials::new(
        MOCK_S3_ACCESS_KEY,
        MOCK_S3_SECRET_KEY,
        Some(MOCK_S3_SESSION_TOKEN.to_owned()),
    )
    .expect("creds");
    for bad_endpoint in [
        "http://s3.amazonaws.com",
        "http://192.168.1.10:9000",
        "http://10.0.0.1:9000",
        "https://user:pass@s3.amazonaws.com",
        "https://s3.amazonaws.com?query=1",
        "https://s3.amazonaws.com#frag",
        "ftp://127.0.0.1:9000",
    ] {
        let res = mneme_sync::S3CaRemote::new(mneme_sync::S3RemoteConfig {
            endpoint_url: bad_endpoint.to_owned(),
            bucket: MOCK_S3_BUCKET.to_owned(),
            region: MOCK_S3_REGION.to_owned(),
            prefix: None,
            credentials: creds.clone(),
            path_style: true,
            timeout: std::time::Duration::from_secs(S3_TIMEOUT_SECS),
            clock: fixed_clock_arc(),
        });
        assert!(res.is_err());
    }

    // Valid HTTPS and exact loopback endpoints are accepted.
    for good_endpoint in [
        "https://s3.us-east-1.amazonaws.com",
        "http://127.0.0.1:9000",
        "http://[::1]:9000",
        "http://localhost:9000",
    ] {
        let cfg = mneme_sync::S3RemoteConfig {
            endpoint_url: good_endpoint.to_owned(),
            bucket: MOCK_S3_BUCKET.to_owned(),
            region: MOCK_S3_REGION.to_owned(),
            prefix: None,
            credentials: creds.clone(),
            path_style: true,
            timeout: std::time::Duration::from_secs(S3_TIMEOUT_SECS),
            clock: fixed_clock_arc(),
        };
        let cfg_debug = format!("{cfg:?}");
        assert!(!cfg_debug.contains(MOCK_S3_ACCESS_KEY));
        assert!(!cfg_debug.contains(MOCK_S3_SECRET_KEY));
        assert!(!cfg_debug.contains(MOCK_S3_SESSION_TOKEN));
        let remote = mneme_sync::S3CaRemote::new(cfg).expect("valid endpoint");
        let remote_debug = format!("{remote:?}");
        assert!(!remote_debug.contains(MOCK_S3_ACCESS_KEY));
        assert!(!remote_debug.contains(MOCK_S3_SECRET_KEY));
        assert!(!remote_debug.contains(MOCK_S3_SESSION_TOKEN));
    }

    // 2. Untrusted manifest signer fails closed on restore.
    let temp = tempfile::tempdir().expect("tempdir");
    let source_root = temp.path().join("source");
    let dest_root = temp.path().join("dest");
    let (source_ws, vault_id) = create_base_workspace(&source_root);

    let rogue_key = secret_key(KEY_SEED_ROGUE);
    let trusted_key = secret_key(KEY_SEED_PRIMARY);
    let mut trusted = std::collections::BTreeSet::new();
    trusted.insert(trusted_key.public());
    let transform = mneme_sync::BlobTransformConfig::encrypted(test_encryption_key());

    let mock = mock_s3::MockS3Server::start(TWO_PER_PAGE).await;
    let s3_remote = mock.client(None);
    let rogue_push = mneme_sync::push_workspace_archive(
        &s3_remote,
        &mneme_sync::ArchivePushRequest {
            workspace: &source_ws,
            vault_id: &vault_id,
            scope: &scope(),
            signing_key: &rogue_key,
            issued_at_unix_secs: TEST_ISSUED_SECS,
            transform: &transform,
        },
    )
    .await
    .expect("rogue push");

    assert!(matches!(
        rogue_push.manifest.verify(&trusted),
        Err(mneme_sync::Failure::UnauthorizedPeer(_))
    ));
    let restore_res = mneme_sync::restore_workspace_archive(
        &s3_remote,
        &mneme_sync::ArchiveRestoreRequest {
            vault_id: &vault_id,
            manifest_key: None,
            destination: &dest_root,
            trusted_signers: &trusted,
            transform: &transform,
            workspace_config: config_factory(),
            max_blob_bytes: TEST_MAX_BLOB_BYTES,
        },
    )
    .await;
    assert!(matches!(
        restore_res,
        Err(mneme_sync::Failure::UnauthorizedPeer(_))
    ));

    // 3. Streaming byte limit enforcement on S3 GET.
    let big_bytes = vec![0xab_u8; 4096];
    let big_digest = mneme_core::ContentDigest::of_source_bytes(&big_bytes);
    mock.inject_raw_object(mneme_sync::blob_object_key(&big_digest), big_bytes);
    let capped_res = s3_remote.get_blob(&big_digest, 1024).await;
    assert!(matches!(
        capped_res,
        Err(mneme_sync::Failure::SizeLimitExceeded { .. })
    ));

    // 4. Tampered manifest digest fails closed.
    let mut tampered_manifest = rogue_push.manifest.clone();
    let mut rogue_trusted = std::collections::BTreeSet::new();
    rogue_trusted.insert(rogue_key.public());
    assert!(tampered_manifest.verify(&rogue_trusted).is_ok());
    tampered_manifest.issued_at_unix_secs = tampered_manifest.issued_at_unix_secs.saturating_add(1);
    assert!(tampered_manifest.verify(&rogue_trusted).is_err());

    mock.shutdown().await;
}

#[cfg(feature = "s3")]
#[tokio::test]
async fn untrusted_manifest_in_bucket_does_not_dos_restore_while_explicit_request_fails_closed() {
    let temp = tempfile::tempdir().expect("tempdir");
    let source_root = temp.path().join("source");
    let restore_ok_root = temp.path().join("restored-ok");
    let restore_fail_root = temp.path().join("restored-fail");

    let (mut source_ws, vault_id) = create_base_workspace(&source_root);
    let sensitive_id = mneme_core::RecordId::from_bytes([0x51; 16]);
    let sensitive_rev = mneme_core::RevisionId::from_bytes([0x52; 16]);
    let sensitive_digest = commit_source_note(
        &mut source_ws,
        "audit-sensitive",
        sensitive_id,
        sensitive_rev,
        "notes/audit-secret.adoc",
        "text/asciidoc",
        b"= Audit Secret\n\nDo not resurrect.\n".to_vec(),
    );

    let trusted_key = secret_key(KEY_SEED_PRIMARY);
    let rogue_key = secret_key(KEY_SEED_ROGUE);
    let mut trusted = std::collections::BTreeSet::new();
    trusted.insert(trusted_key.public());
    let transform = mneme_sync::BlobTransformConfig::encrypted(test_encryption_key());

    let mock = mock_s3::MockS3Server::start(ONE_PER_PAGE).await;
    let s3_remote = mock.client(None);

    // Inject an S3 directory-marker object to verify list_manifests skips it cleanly.
    mock.inject_raw_object(format!("manifests/{vault_id}/"), Vec::new());

    // Push trusted S1.
    let s1 = mneme_sync::push_workspace_archive(
        &s3_remote,
        &mneme_sync::ArchivePushRequest {
            workspace: &source_ws,
            vault_id: &vault_id,
            scope: &scope(),
            signing_key: &trusted_key,
            issued_at_unix_secs: TEST_ISSUED_SECS,
            transform: &transform,
        },
    )
    .await
    .expect("push trusted S1");

    // Forget sensitive note and push trusted S2.
    let base = source_ws.current_revision().expect("head");
    let next_gen = source_ws.eligibility_generation().expect("gen") + 1;
    let _forget = source_ws
        .commit(mneme_store::CommitCommand {
            base,
            actor: "ca-remote-test".to_owned(),
            scope: scope(),
            idempotency_key: "audit-forget".to_owned(),
            records: Vec::new(),
            source_blobs: Vec::new(),
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: Some(mneme_store::RetentionCommit {
                operation_id: "op-audit-forget".to_owned(),
                operation_kind: "forget".to_owned(),
                policy_version: "1".to_owned(),
                selectors: Vec::new(),
                suppressions: vec![mneme_store::RetentionSuppression {
                    operation_id: "op-audit-forget".to_owned(),
                    target: sensitive_id,
                    revision: None,
                    target_kind: "source-revision".to_owned(),
                    mode: mneme_store::SuppressionMode::Forgotten,
                    content_digest: Some(sensitive_digest),
                    generation: next_gen,
                }],
                locations: Vec::new(),
                retained_metadata: Vec::new(),
            }),
        })
        .expect("commit forget");

    let _s2 = mneme_sync::push_workspace_archive(
        &s3_remote,
        &mneme_sync::ArchivePushRequest {
            workspace: &source_ws,
            vault_id: &vault_id,
            scope: &scope(),
            signing_key: &trusted_key,
            issued_at_unix_secs: TEST_ISSUED_SECS + 10,
            transform: &transform,
        },
    )
    .await
    .expect("push trusted S2");

    // Inject an untrusted rogue manifest at a newer synthetic revision into the same bucket.
    let mut rogue_manifest = s1.manifest.clone();
    rogue_manifest.sequence = 99;
    rogue_manifest.revision = mneme_core::WorkspaceRevisionId::from_bytes([0xee; 16]);
    rogue_manifest.sign(&rogue_key).expect("sign rogue");
    let rogue_key_path = rogue_manifest.object_key().expect("rogue key");
    let rogue_bytes = serde_json::to_vec(&rogue_manifest).expect("encode rogue");
    mock.inject_raw_object(rogue_key_path.clone(), rogue_bytes);

    // Restoring trusted S1 MUST succeed (skipping rogue manifest) while still enforcing S2's barrier!
    let restored = mneme_sync::restore_workspace_archive(
        &s3_remote,
        &mneme_sync::ArchiveRestoreRequest {
            vault_id: &vault_id,
            manifest_key: Some(&s1.manifest_key),
            destination: &restore_ok_root,
            trusted_signers: &trusted,
            transform: &transform,
            workspace_config: config_factory(),
            max_blob_bytes: TEST_MAX_BLOB_BYTES,
        },
    )
    .await
    .expect("restore trusted S1 despite untrusted manifest in bucket");
    assert!(restored.verify_report.is_healthy());
    assert_eq!(restored.suppression_ledgers_scanned, 2);
    assert!(restored.effective_eligibility_generation >= 2);
    assert!(mneme_store::payload::read(&restore_ok_root, sensitive_digest).is_err());

    // Explicitly requesting the untrusted manifest MUST fail closed and leave destination absent!
    let explicit_rogue = mneme_sync::restore_workspace_archive(
        &s3_remote,
        &mneme_sync::ArchiveRestoreRequest {
            vault_id: &vault_id,
            manifest_key: Some(&rogue_key_path),
            destination: &restore_fail_root,
            trusted_signers: &trusted,
            transform: &transform,
            workspace_config: config_factory(),
            max_blob_bytes: TEST_MAX_BLOB_BYTES,
        },
    )
    .await;
    assert!(matches!(
        explicit_rogue,
        Err(mneme_sync::Failure::UnauthorizedPeer(_))
    ));
    assert!(!restore_fail_root.exists());

    mock.shutdown().await;
}

#[cfg(feature = "iroh-blobs-remote")]
#[tokio::test]
async fn iroh_blobs_remote_enforces_allowlist_persists_manifests_and_deduplicates_encrypted_puts() {
    use mneme_sync::CaRemote;

    let temp = tempfile::tempdir().expect("tempdir");
    let manifest_dir = temp.path().join("persisted-manifests");
    let vault_id = "vault-iroh-persist";
    let plaintext = b"Encrypted write-once idempotency test payload.\n";
    let digest = mneme_core::ContentDigest::of_source_bytes(plaintext);
    let enc_cfg = mneme_sync::BlobTransformConfig::encrypted(test_encryption_key());

    // 1. Encrypted write-once put_blob with fresh random nonces must return AlreadyPresent on 2nd call.
    let store1 = mneme_sync::DiskBlobStore::new().expect("store1");
    let remote1 =
        mneme_sync::IrohBlobsRemote::with_manifest_dir(store1, manifest_dir.clone()).expect("r1");
    let ct1 = mneme_sync::encode_remote_blob(vault_id, &digest, "text/plain", plaintext, &enc_cfg)
        .expect("ct1");
    let ct2 = mneme_sync::encode_remote_blob(vault_id, &digest, "text/plain", plaintext, &enc_cfg)
        .expect("ct2");
    assert_ne!(ct1, ct2);
    let disp1 = remote1.put_blob(&digest, &ct1).await.expect("put ct1");
    assert_eq!(disp1, mneme_sync::PutBlobDisposition::Uploaded);
    let disp2 = remote1.put_blob(&digest, &ct2).await.expect("put ct2");
    assert_eq!(disp2, mneme_sync::PutBlobDisposition::AlreadyPresent);
    let stored = remote1
        .get_blob(&digest, TEST_MAX_BLOB_BYTES)
        .await
        .expect("get ct");
    assert_eq!(stored, ct1);

    // 2. Persisted manifest survives restart via with_manifest_dir.
    let signer = iroh::SecretKey::from_bytes(&[0x33; 32]);
    let mut manifest = mneme_sync::SignedRemoteManifest {
        schema: mneme_sync::REMOTE_MANIFEST_SCHEMA.to_owned(),
        vault_id: vault_id.to_owned(),
        scope: "project:cedar".to_owned(),
        sequence: 7,
        revision: mneme_core::WorkspaceRevisionId::from_bytes([0xab; 16]),
        eligibility_generation: 1,
        manifest_digest: String::new(),
        exchange_bundle_digest: digest,
        suppression_ledger_digest: digest,
        blob_entries: Vec::new(),
        signer: signer.public(),
        issued_at_unix_secs: 1_700_000_000,
        signature_hex: String::new(),
    };
    manifest.sign(&signer).expect("sign");
    let key = manifest.object_key().expect("key");
    remote1.put_manifest(&manifest).await.expect("put manifest");
    drop(remote1);

    let store2 = mneme_sync::DiskBlobStore::new().expect("store2");
    let remote2 =
        mneme_sync::IrohBlobsRemote::with_manifest_dir(store2, manifest_dir).expect("reload r2");
    let listed = remote2.list_manifests(vault_id).await.expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].key, key);
    let loaded = remote2
        .get_manifest(vault_id, &key)
        .await
        .expect("get persisted");
    assert_eq!(loaded, manifest);

    // 3. Peer allowlist enforcement fails closed with UnauthorizedPeer before dialing.
    let clock = std::sync::Arc::new(mneme_store::FixedClock::new(
        mneme_core::Timestamp::from_nanos(1_700_000_000_000_000_000),
    ));
    let client_node = mneme_sync::SyncNode::bind(mneme_sync::SyncNodeConfig {
        secret_key: iroh::SecretKey::from_bytes(&[0x44; 32]),
        allowlist: mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new()),
        revocations: mneme_sync::SharedRevocationSet::new(mneme_sync::RevocationSet::new()),
        trusted_roots: std::collections::BTreeSet::new(),
        clock,
        discovery: mneme_sync::DiscoveryMode::OfflineLoopback,
        relay: mneme_sync::RelayPreference::Disabled,
        bind_addrs: vec![std::net::SocketAddr::from(([127, 0, 0, 1], 0))],
    })
    .await
    .expect("bind client node");
    let unallowed_peer = iroh::SecretKey::from_bytes(&[0x45; 32]).public();
    let peer_remote =
        mneme_sync::IrohBlobsRemote::new(mneme_sync::DiskBlobStore::new().expect("empty store"))
            .expect("peer remote")
            .with_peer(client_node.clone(), unallowed_peer);
    let missing_digest = mneme_core::ContentDigest::of_source_bytes(b"only-on-unallowed-peer");
    let denied = peer_remote
        .get_blob(&missing_digest, TEST_MAX_BLOB_BYTES)
        .await;
    assert!(matches!(
        denied,
        Err(mneme_sync::Failure::UnauthorizedPeer(_))
    ));
    client_node.shutdown().await.expect("shutdown client");
}

#[cfg(all(feature = "s3", feature = "iroh-blobs-remote"))]
#[tokio::test]
async fn hydrate_blob_with_fallback_recovers_from_tampered_primary_and_supports_live_iroh_peer() {
    use mneme_sync::CaRemote;

    let vault_id = "vault-hydrate-resilience";
    let plaintext = b"Resilient hydration test payload across tampered cache and live iroh peer.\n";
    let digest = mneme_core::ContentDigest::of_source_bytes(plaintext);
    let enc_cfg = mneme_sync::BlobTransformConfig::encrypted(test_encryption_key());
    let valid_ct =
        mneme_sync::encode_remote_blob(vault_id, &digest, "text/plain", plaintext, &enc_cfg)
            .expect("encode valid");

    // 1. Primary holds tampered bytes -> hydrate_blob_with_fallback recovers from encrypted S3 fallback!
    let mock = mock_s3::MockS3Server::start(TWO_PER_PAGE).await;
    let s3_fallback = mock.client(None);
    let _put_s3 = s3_fallback
        .put_blob(&digest, &valid_ct)
        .await
        .expect("put valid to S3");

    let mut tampered_ct = valid_ct.clone();
    let last_idx = tampered_ct.len() - 1;
    tampered_ct[last_idx] ^= 0xff;
    let corrupt_primary =
        mneme_sync::IrohBlobsRemote::new(mneme_sync::DiskBlobStore::new().expect("store"))
            .expect("corrupt primary");
    let _put_bad = corrupt_primary
        .put_blob(&digest, &tampered_ct)
        .await
        .expect("put tampered to primary");

    let recovered = mneme_sync::hydrate_blob_with_fallback(
        &corrupt_primary,
        Some(&s3_fallback),
        vault_id,
        &digest,
        TEST_MAX_BLOB_BYTES,
        &enc_cfg,
    )
    .await
    .expect("recover from tampered primary via S3 fallback");
    assert_eq!(recovered.source, mneme_sync::HydratedBlobSource::Fallback);
    assert_eq!(recovered.bytes, plaintext);

    // 2. Live peer IrohBlobsRemote::with_peer succeeds directly via hydrate_blob_with_fallback
    //    even though local has_blob is false!
    let temp = tempfile::tempdir().expect("tempdir");
    let peer_ws_root = temp.path().join("peer-ws");
    let (mut peer_ws, peer_vault_id) = create_base_workspace(&peer_ws_root);
    let live_payload = b"Live peer iroh-blobs raw BLAKE3 blob bytes.\n".to_vec();
    let live_digest = commit_source_note(
        &mut peer_ws,
        "live-peer-blob",
        mneme_core::RecordId::from_bytes([0x61; 16]),
        mneme_core::RevisionId::from_bytes([0x62; 16]),
        "notes/live.adoc",
        "text/asciidoc",
        live_payload.clone(),
    );

    let allow_server = mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new());
    let allow_client = mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new());
    let server_node = mneme_sync::SyncNode::bind(mneme_sync::SyncNodeConfig {
        secret_key: secret_key(0x71),
        allowlist: allow_server.clone(),
        revocations: mneme_sync::SharedRevocationSet::new(mneme_sync::RevocationSet::new()),
        trusted_roots: std::collections::BTreeSet::new(),
        clock: fixed_clock_arc(),
        discovery: mneme_sync::DiscoveryMode::OfflineLoopback,
        relay: mneme_sync::RelayPreference::Disabled,
        bind_addrs: vec![std::net::SocketAddr::from(([127, 0, 0, 1], 0))],
    })
    .await
    .expect("bind server");
    let client_node = mneme_sync::SyncNode::bind(mneme_sync::SyncNodeConfig {
        secret_key: secret_key(0x72),
        allowlist: allow_client.clone(),
        revocations: mneme_sync::SharedRevocationSet::new(mneme_sync::RevocationSet::new()),
        trusted_roots: std::collections::BTreeSet::new(),
        clock: fixed_clock_arc(),
        discovery: mneme_sync::DiscoveryMode::OfflineLoopback,
        relay: mneme_sync::RelayPreference::Disabled,
        bind_addrs: vec![std::net::SocketAddr::from(([127, 0, 0, 1], 0))],
    })
    .await
    .expect("bind client");

    allow_server
        .allow(mneme_sync::AllowedPeer {
            node_id: client_node.node_id(),
            label: Some("client".to_owned()),
            allowance: mneme_sync::ScopeAllowance::from_scopes([scope()]),
        })
        .expect("allow client");
    allow_client
        .allow(mneme_sync::AllowedPeer {
            node_id: server_node.node_id(),
            label: Some("server".to_owned()),
            allowance: mneme_sync::ScopeAllowance::from_scopes([scope()]),
        })
        .expect("allow server");
    client_node.add_peer_addr(server_node.addr());
    server_node.add_peer_addr(client_node.addr());

    let _published = server_node
        .publish_workspace(&peer_ws, &peer_vault_id, &scope())
        .await
        .expect("publish workspace on server");

    let live_iroh_primary =
        mneme_sync::IrohBlobsRemote::new(mneme_sync::DiskBlobStore::new().expect("empty local"))
            .expect("live primary")
            .with_peer(client_node.clone(), server_node.node_id());
    assert!(!live_iroh_primary.has_blob(&live_digest).await.expect("has"));

    let plain_cfg = mneme_sync::BlobTransformConfig::plaintext();
    let hydrated_live = mneme_sync::hydrate_blob_with_fallback(
        &live_iroh_primary,
        None,
        &peer_vault_id,
        &live_digest,
        TEST_MAX_BLOB_BYTES,
        &plain_cfg,
    )
    .await
    .expect("hydrate directly from live allowlisted iroh peer");
    assert_eq!(
        hydrated_live.source,
        mneme_sync::HydratedBlobSource::Primary
    );
    assert_eq!(hydrated_live.bytes, live_payload);

    client_node.shutdown().await.expect("shutdown client");
    server_node.shutdown().await.expect("shutdown server");
    mock.shutdown().await;
}

#[cfg(feature = "s3")]
#[tokio::test]
async fn s3_rejects_virtual_hosted_http_or_ip_bad_akid_and_supports_zero_byte_put() {
    use mneme_sync::CaRemote;

    // 1. Reject '/', ',', and space in access_key_id.
    for bad_akid in ["AKIA/SLASH", "AKIA,COMMA", "AKIA SPACE"] {
        assert!(mneme_sync::S3Credentials::new(bad_akid, MOCK_S3_SECRET_KEY, None).is_err());
    }

    // 2. Reject VirtualHosted addressing on plain HTTP or IP-literal endpoints.
    let creds =
        mneme_sync::S3Credentials::new(MOCK_S3_ACCESS_KEY, MOCK_S3_SECRET_KEY, None).expect("c");
    for bad_vhost in [
        "http://localhost:9000",
        "http://127.0.0.1:9000",
        "http://[::1]:9000",
        "https://127.0.0.1:9000",
        "https://[::1]:9000",
    ] {
        let res = mneme_sync::S3CaRemote::new(mneme_sync::S3RemoteConfig {
            endpoint_url: bad_vhost.to_owned(),
            bucket: MOCK_S3_BUCKET.to_owned(),
            region: MOCK_S3_REGION.to_owned(),
            prefix: None,
            credentials: creds.clone(),
            path_style: false,
            timeout: std::time::Duration::from_secs(S3_TIMEOUT_SECS),
            clock: fixed_clock_arc(),
        });
        assert!(res.is_err());
    }
    // VirtualHosted over HTTPS domain is accepted.
    let ok_vhost = mneme_sync::S3CaRemote::new(mneme_sync::S3RemoteConfig {
        endpoint_url: "https://s3.us-east-1.amazonaws.com".to_owned(),
        bucket: MOCK_S3_BUCKET.to_owned(),
        region: MOCK_S3_REGION.to_owned(),
        prefix: None,
        credentials: creds,
        path_style: false,
        timeout: std::time::Duration::from_secs(S3_TIMEOUT_SECS),
        clock: fixed_clock_arc(),
    });
    assert!(ok_vhost.is_ok());

    // 3. 0-byte PUT attaches explicit Content-Length: 0 and roundtrips cleanly.
    let mock = mock_s3::MockS3Server::start(TWO_PER_PAGE).await;
    let s3_remote = mock.client(None);
    let empty_digest = mneme_core::ContentDigest::of_source_bytes(&[]);
    let disp = s3_remote
        .put_blob(&empty_digest, &[])
        .await
        .expect("0-byte PUT");
    assert_eq!(disp, mneme_sync::PutBlobDisposition::Uploaded);
    let fetched = s3_remote
        .get_blob(&empty_digest, TEST_MAX_BLOB_BYTES)
        .await
        .expect("0-byte GET");
    assert!(fetched.is_empty());

    mock.shutdown().await;
}

#[cfg(feature = "iroh-blobs-remote")]
#[tokio::test]
async fn iroh_blobs_remote_persistent_dir_retains_blobs_and_manifests_and_detects_tampering() {
    use mneme_sync::CaRemote;

    const PERSIST_ISSUED_SECS: u64 = 1_700_000_123;
    const PERSIST_MANIFEST_SEQ: u64 = 9;
    const PERSIST_KEY_SEED: u8 = 0x55;
    const TAMPER_FLIP_MASK: u8 = 0xff;

    let temp = tempfile::tempdir().expect("tempdir");
    let persist_root = temp.path().join("iroh-persistent");
    let vault_id = "vault-iroh-persistent-blobs";

    let raw_blake3 = b"persistent untransformed blake3 blob bytes for restart test";
    let raw_blake3_digest = mneme_core::ContentDigest::of_source_bytes_with(
        raw_blake3,
        mneme_core::HashAlgorithm::Blake3,
    );
    let raw_sha256 = b"persistent untransformed legacy sha256 blob bytes for restart test";
    let raw_sha256_digest = mneme_core::ContentDigest::of_source_bytes_with(
        raw_sha256,
        mneme_core::HashAlgorithm::Sha256,
    );
    let enc_plain = b"persistent encrypted blob payload surviving drop and reopen.\n";
    let enc_digest = mneme_core::ContentDigest::of_source_bytes(enc_plain);
    let enc_cfg = mneme_sync::BlobTransformConfig::encrypted(test_encryption_key());
    let enc_ct1 =
        mneme_sync::encode_remote_blob(vault_id, &enc_digest, "text/plain", enc_plain, &enc_cfg)
            .expect("encode ct1");
    let enc_ct2 =
        mneme_sync::encode_remote_blob(vault_id, &enc_digest, "text/plain", enc_plain, &enc_cfg)
            .expect("encode ct2");
    assert_ne!(enc_ct1, enc_ct2);

    let signer = iroh::SecretKey::from_bytes(&[PERSIST_KEY_SEED; 32]);
    let mut manifest = mneme_sync::SignedRemoteManifest {
        schema: mneme_sync::REMOTE_MANIFEST_SCHEMA.to_owned(),
        vault_id: vault_id.to_owned(),
        scope: "project:cedar".to_owned(),
        sequence: PERSIST_MANIFEST_SEQ,
        revision: mneme_core::WorkspaceRevisionId::from_bytes([0xcd; 16]),
        eligibility_generation: 1,
        manifest_digest: String::new(),
        exchange_bundle_digest: enc_digest,
        suppression_ledger_digest: raw_blake3_digest,
        blob_entries: vec![mneme_sync::RemoteBlobEntry {
            digest: raw_sha256_digest,
            blake3_digest: Some(blake3::hash(raw_sha256).to_hex().to_string()),
            media_type: "application/octet-stream".to_owned(),
            size_bytes: raw_sha256.len() as u64,
            transformed: false,
        }],
        signer: signer.public(),
        issued_at_unix_secs: PERSIST_ISSUED_SECS,
        signature_hex: String::new(),
    };
    manifest.sign(&signer).expect("sign manifest");
    let manifest_key = manifest.object_key().expect("manifest key");

    // 1. Populate persistent IrohBlobsRemote and drop it completely.
    {
        let remote1 =
            mneme_sync::IrohBlobsRemote::with_persistent_dir(&persist_root).expect("open r1");
        assert_eq!(remote1.persistent_dir(), Some(persist_root.as_path()));
        assert_eq!(
            remote1
                .put_blob(&raw_blake3_digest, raw_blake3)
                .await
                .expect("put b3"),
            mneme_sync::PutBlobDisposition::Uploaded
        );
        assert_eq!(
            remote1
                .put_blob(&raw_sha256_digest, raw_sha256)
                .await
                .expect("put sha256"),
            mneme_sync::PutBlobDisposition::Uploaded
        );
        assert_eq!(
            remote1
                .put_blob(&enc_digest, &enc_ct1)
                .await
                .expect("put enc"),
            mneme_sync::PutBlobDisposition::Uploaded
        );
        remote1.put_manifest(&manifest).await.expect("put manifest");
    }

    // Verify canonical on-disk layout under <root>/blobs/ and <root>/manifests/.
    let b3_path = persist_root.join(mneme_sync::blob_object_key(&raw_blake3_digest));
    let sha_path = persist_root.join(mneme_sync::blob_object_key(&raw_sha256_digest));
    let enc_path = persist_root.join(mneme_sync::blob_object_key(&enc_digest));
    let manifest_path = persist_root.join(&manifest_key);
    assert!(b3_path.is_file());
    assert!(sha_path.is_file());
    assert!(enc_path.is_file());
    assert!(manifest_path.is_file());

    // 2. Reopen from persistent dir and verify blobs, SHA-256 mappings, write-once semantics, and manifests survive!
    {
        let remote2 =
            mneme_sync::IrohBlobsRemote::with_persistent_dir(&persist_root).expect("reopen r2");
        assert!(remote2.has_blob(&raw_blake3_digest).await.expect("has b3"));
        assert!(remote2.has_blob(&raw_sha256_digest).await.expect("has sha"));
        assert!(remote2.has_blob(&enc_digest).await.expect("has enc"));

        assert_eq!(
            remote2
                .get_blob(&raw_blake3_digest, TEST_MAX_BLOB_BYTES)
                .await
                .expect("get b3"),
            raw_blake3
        );
        assert_eq!(
            remote2
                .get_blob(&raw_sha256_digest, TEST_MAX_BLOB_BYTES)
                .await
                .expect("get sha"),
            raw_sha256
        );
        assert_eq!(
            remote2
                .digest_map()
                .resolve_transport_hash(&raw_sha256_digest)
                .expect("resolve sha")
                .expect("sha mapped")
                .as_bytes(),
            blake3::hash(raw_sha256).as_bytes()
        );
        // Write-once: re-putting fresh encrypted ciphertext must return AlreadyPresent without overwriting ct1!
        assert_eq!(
            remote2
                .put_blob(&enc_digest, &enc_ct2)
                .await
                .expect("write-once enc"),
            mneme_sync::PutBlobDisposition::AlreadyPresent
        );
        let stored_enc = remote2
            .get_blob(&enc_digest, TEST_MAX_BLOB_BYTES)
            .await
            .expect("get enc");
        assert_eq!(stored_enc, enc_ct1);
        let decoded = mneme_sync::decode_remote_blob(vault_id, &enc_digest, &stored_enc, &enc_cfg)
            .expect("decode enc");
        assert_eq!(decoded, enc_plain);

        let listed = remote2.list_manifests(vault_id).await.expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].key, manifest_key);
        let loaded = remote2
            .get_manifest(vault_id, &manifest_key)
            .await
            .expect("get manifest");
        assert_eq!(loaded, manifest);

        // 3a. Tampering a persisted BLAKE3 blob on disk while open fails closed on get_blob.
        let mut tampered_b3 = raw_blake3.to_vec();
        tampered_b3[0] ^= TAMPER_FLIP_MASK;
        std::fs::write(&b3_path, &tampered_b3).expect("tamper b3 on disk");
        let get_tampered = remote2
            .get_blob(&raw_blake3_digest, TEST_MAX_BLOB_BYTES)
            .await;
        assert!(matches!(
            get_tampered,
            Err(mneme_sync::Failure::VerificationFailed(_))
        ));
    }

    // 3b. Reopening with tampered persisted BLAKE3 blob fails closed immediately!
    let reopen_bad_b3 = mneme_sync::IrohBlobsRemote::with_persistent_dir(&persist_root);
    assert!(matches!(
        reopen_bad_b3,
        Err(mneme_sync::Failure::VerificationFailed(_))
    ));
    std::fs::write(&b3_path, raw_blake3).expect("restore b3");

    // 3c. Tampering a persisted legacy SHA-256 blob fails closed immediately on reopen!
    let mut tampered_sha = raw_sha256.to_vec();
    tampered_sha[0] ^= TAMPER_FLIP_MASK;
    std::fs::write(&sha_path, &tampered_sha).expect("tamper sha on disk");
    let reopen_bad_sha = mneme_sync::IrohBlobsRemote::with_persistent_dir(&persist_root);
    assert!(matches!(
        reopen_bad_sha,
        Err(mneme_sync::Failure::VerificationFailed(_))
    ));
    std::fs::write(&sha_path, raw_sha256).expect("restore sha");

    // 3d. Tampering a persisted encrypted blob fails closed during AEAD decode after reopen!
    let mut tampered_enc = enc_ct1.clone();
    let last_idx = tampered_enc.len() - 1;
    tampered_enc[last_idx] ^= TAMPER_FLIP_MASK;
    std::fs::write(&enc_path, &tampered_enc).expect("tamper enc on disk");
    let remote3 =
        mneme_sync::IrohBlobsRemote::with_persistent_dir(&persist_root).expect("reopen r3");
    let fetched_tampered_enc = remote3
        .get_blob(&enc_digest, TEST_MAX_BLOB_BYTES)
        .await
        .expect("raw get enc");
    let decode_tampered =
        mneme_sync::decode_remote_blob(vault_id, &enc_digest, &fetched_tampered_enc, &enc_cfg);
    assert!(matches!(
        decode_tampered,
        Err(mneme_sync::Failure::VerificationFailed(_))
    ));
}

#[cfg(all(feature = "s3", feature = "iroh-blobs-remote"))]
#[tokio::test]
async fn push_workspace_archive_idempotent_repush_on_timestamp_drift_and_rejects_conflicts() {
    use mneme_sync::CaRemote;

    const TIMESTAMP_DRIFT_SECS: u64 = 300;
    const LATER_PUT_DRIFT_SECS: u64 = 600;
    const CONFLICT_DRIFT_SECS: u64 = 900;

    let temp = tempfile::tempdir().expect("tempdir");
    let source_root = temp.path().join("source");
    let iroh_persist_root = temp.path().join("iroh-persist");
    let restore_root = temp.path().join("restored-from-persist");

    let (source_ws, vault_id) = create_base_workspace(&source_root);
    let signer_key = secret_key(KEY_SEED_PRIMARY);
    let rogue_key = secret_key(KEY_SEED_ROGUE);
    let mut trusted = std::collections::BTreeSet::new();
    trusted.insert(signer_key.public());
    let enc_transform = mneme_sync::BlobTransformConfig::encrypted(test_encryption_key());
    let plain_uncompressed_transform = mneme_sync::BlobTransformConfig {
        encryption_key: None,
        zstd_for_text: false,
        max_decompressed_bytes: mneme_sync::DEFAULT_MAX_DECOMPRESSED_BYTES,
    };

    // --- Part A: S3CaRemote (mock S3) ---
    let mock = mock_s3::MockS3Server::start(TWO_PER_PAGE).await;
    let s3_remote = mock.client(Some("repush-prefix".to_owned()));

    let s3_push1 = mneme_sync::push_workspace_archive(
        &s3_remote,
        &mneme_sync::ArchivePushRequest {
            workspace: &source_ws,
            vault_id: &vault_id,
            scope: &scope(),
            signing_key: &signer_key,
            issued_at_unix_secs: TEST_ISSUED_SECS,
            transform: &enc_transform,
        },
    )
    .await
    .expect("initial S3 push");
    assert!(!s3_push1.already_present);
    assert!(s3_push1.blobs_uploaded >= 3);

    // Re-push unchanged revision at a later timestamp -> idempotent success, returns original manifest!
    let s3_push2 = mneme_sync::push_workspace_archive(
        &s3_remote,
        &mneme_sync::ArchivePushRequest {
            workspace: &source_ws,
            vault_id: &vault_id,
            scope: &scope(),
            signing_key: &signer_key,
            issued_at_unix_secs: TEST_ISSUED_SECS + TIMESTAMP_DRIFT_SECS,
            transform: &enc_transform,
        },
    )
    .await
    .expect("idempotent S3 re-push with timestamp drift");
    assert!(s3_push2.already_present);
    assert_eq!(s3_push2.blobs_uploaded, 0);
    assert_eq!(s3_push2.blobs_deduplicated, s3_push1.blobs_uploaded);
    assert_eq!(s3_push2.manifest, s3_push1.manifest);
    assert_eq!(s3_push2.manifest.issued_at_unix_secs, TEST_ISSUED_SECS);

    // Direct put_manifest at an even later timestamp hits S3 412 and succeeds idempotently!
    let mut later_manifest = s3_push1.manifest.clone();
    later_manifest.issued_at_unix_secs = TEST_ISSUED_SECS + LATER_PUT_DRIFT_SECS;
    later_manifest.sign(&signer_key).expect("re-sign later");
    assert_ne!(
        later_manifest.manifest_digest,
        s3_push1.manifest.manifest_digest
    );
    s3_remote
        .put_manifest(&later_manifest)
        .await
        .expect("direct put_manifest idempotent on 412 with timestamp drift");

    // Conflict 1: different signer at same seq/rev MUST fail closed!
    let s3_rogue = mneme_sync::push_workspace_archive(
        &s3_remote,
        &mneme_sync::ArchivePushRequest {
            workspace: &source_ws,
            vault_id: &vault_id,
            scope: &scope(),
            signing_key: &rogue_key,
            issued_at_unix_secs: TEST_ISSUED_SECS + CONFLICT_DRIFT_SECS,
            transform: &enc_transform,
        },
    )
    .await;
    assert!(matches!(
        s3_rogue,
        Err(mneme_sync::Failure::UnauthorizedPeer(_))
    ));

    // Conflict 2: different payload/transform (untransformed plaintext vs encrypted) at same seq/rev MUST fail closed!
    let s3_plain_conflict = mneme_sync::push_workspace_archive(
        &s3_remote,
        &mneme_sync::ArchivePushRequest {
            workspace: &source_ws,
            vault_id: &vault_id,
            scope: &scope(),
            signing_key: &signer_key,
            issued_at_unix_secs: TEST_ISSUED_SECS + CONFLICT_DRIFT_SECS,
            transform: &plain_uncompressed_transform,
        },
    )
    .await;
    assert!(matches!(
        s3_plain_conflict,
        Err(mneme_sync::Failure::Protocol(_))
    ));

    // Conflict 3: same signer, same seq/rev, mutated exchange_bundle_digest MUST fail closed on put_manifest!
    let mut conflicting_manifest = s3_push1.manifest.clone();
    conflicting_manifest.exchange_bundle_digest =
        mneme_core::ContentDigest::of_source_bytes(b"conflicting-archive-bundle");
    conflicting_manifest.issued_at_unix_secs = TEST_ISSUED_SECS + CONFLICT_DRIFT_SECS;
    conflicting_manifest
        .sign(&signer_key)
        .expect("sign conflicting");
    let s3_conflict_put = s3_remote.put_manifest(&conflicting_manifest).await;
    assert!(matches!(
        s3_conflict_put,
        Err(mneme_sync::Failure::Protocol(_))
    ));

    // Conflict 4: corrupted signature on stored S3 manifest MUST fail closed on re-push!
    let full_s3_manifest_key = format!("repush-prefix/{}", s3_push1.manifest_key);
    let mut bad_sig_manifest = s3_push1.manifest.clone();
    bad_sig_manifest.signature_hex = "00".repeat(64);
    mock.inject_raw_object(
        full_s3_manifest_key,
        serde_json::to_vec(&bad_sig_manifest).expect("encode bad sig"),
    );
    let s3_tampered_repush = mneme_sync::push_workspace_archive(
        &s3_remote,
        &mneme_sync::ArchivePushRequest {
            workspace: &source_ws,
            vault_id: &vault_id,
            scope: &scope(),
            signing_key: &signer_key,
            issued_at_unix_secs: TEST_ISSUED_SECS + TIMESTAMP_DRIFT_SECS,
            transform: &enc_transform,
        },
    )
    .await;
    assert!(matches!(
        s3_tampered_repush,
        Err(mneme_sync::Failure::CapabilityDenied(_))
    ));

    mock.shutdown().await;

    // --- Part B: IrohBlobsRemote::with_persistent_dir (across drop + reopen!) ---
    let iroh_push1 = {
        let iroh_remote1 =
            mneme_sync::IrohBlobsRemote::with_persistent_dir(&iroh_persist_root).expect("iroh r1");
        let report = mneme_sync::push_workspace_archive(
            &iroh_remote1,
            &mneme_sync::ArchivePushRequest {
                workspace: &source_ws,
                vault_id: &vault_id,
                scope: &scope(),
                signing_key: &signer_key,
                issued_at_unix_secs: TEST_ISSUED_SECS,
                transform: &enc_transform,
            },
        )
        .await
        .expect("initial persistent iroh push");
        assert!(!report.already_present);
        assert!(report.blobs_uploaded >= 3);
        report
    };

    // Reopen fresh IrohBlobsRemote from persistent dir and re-push at a later timestamp!
    let iroh_remote2 =
        mneme_sync::IrohBlobsRemote::with_persistent_dir(&iroh_persist_root).expect("iroh r2");
    let iroh_push2 = mneme_sync::push_workspace_archive(
        &iroh_remote2,
        &mneme_sync::ArchivePushRequest {
            workspace: &source_ws,
            vault_id: &vault_id,
            scope: &scope(),
            signing_key: &signer_key,
            issued_at_unix_secs: TEST_ISSUED_SECS + TIMESTAMP_DRIFT_SECS,
            transform: &enc_transform,
        },
    )
    .await
    .expect("idempotent persistent iroh re-push after restart with timestamp drift");
    assert!(iroh_push2.already_present);
    assert_eq!(iroh_push2.blobs_uploaded, 0);
    assert_eq!(iroh_push2.blobs_deduplicated, iroh_push1.blobs_uploaded);
    assert_eq!(iroh_push2.manifest, iroh_push1.manifest);

    // Direct put_manifest at a later timestamp succeeds idempotently on IrohBlobsRemote too!
    let mut later_iroh = iroh_push1.manifest.clone();
    later_iroh.issued_at_unix_secs = TEST_ISSUED_SECS + LATER_PUT_DRIFT_SECS;
    later_iroh.sign(&signer_key).expect("sign later iroh");
    iroh_remote2
        .put_manifest(&later_iroh)
        .await
        .expect("direct put_manifest idempotent on IrohBlobsRemote");

    // Conflicts on IrohBlobsRemote MUST still fail closed!
    let iroh_rogue = mneme_sync::push_workspace_archive(
        &iroh_remote2,
        &mneme_sync::ArchivePushRequest {
            workspace: &source_ws,
            vault_id: &vault_id,
            scope: &scope(),
            signing_key: &rogue_key,
            issued_at_unix_secs: TEST_ISSUED_SECS + CONFLICT_DRIFT_SECS,
            transform: &enc_transform,
        },
    )
    .await;
    assert!(matches!(
        iroh_rogue,
        Err(mneme_sync::Failure::UnauthorizedPeer(_))
    ));

    let iroh_conflict_put = iroh_remote2.put_manifest(&conflicting_manifest).await;
    assert!(matches!(
        iroh_conflict_put,
        Err(mneme_sync::Failure::Protocol(_))
    ));

    // Full restore from the reopened persistent IrohBlobsRemote succeeds cleanly!
    let restored = mneme_sync::restore_workspace_archive(
        &iroh_remote2,
        &mneme_sync::ArchiveRestoreRequest {
            vault_id: &vault_id,
            manifest_key: None,
            destination: &restore_root,
            trusted_signers: &trusted,
            transform: &enc_transform,
            workspace_config: config_factory(),
            max_blob_bytes: TEST_MAX_BLOB_BYTES,
        },
    )
    .await
    .expect("restore from reopened persistent IrohBlobsRemote");
    assert!(restored.verify_report.is_healthy());
    assert_eq!(
        restored.manifest.manifest_digest,
        iroh_push1.manifest.manifest_digest
    );
}
