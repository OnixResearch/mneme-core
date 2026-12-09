//! Encrypted-capable S3 / S3-compatible [`super::CaRemote`] adapter with
//! pure-Rust AWS SigV4 signing, write-once `If-None-Match: *` semantics,
//! streaming byte-limit enforcement, and fail-closed endpoint validation.

use sha2::Digest;
use zeroize::Zeroize;

/// Default HTTP request timeout for S3 operations (seconds).
pub const DEFAULT_S3_TIMEOUT_SECS: u64 = 30;

const MAX_LIST_PAGES: u64 = 100;
const MAX_LIST_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;
const MIN_BUCKET_LEN: usize = 3;
const MAX_BUCKET_LEN: usize = 63;
const MAX_REGION_LEN: usize = 64;
const MAX_CREDENTIAL_LEN: usize = 4096;
const HMAC_BLOCK_SIZE: usize = 64;
const HMAC_IPAD: u8 = 0x36;
const HMAC_OPAD: u8 = 0x5c;
const SHA256_LEN: usize = 32;
const ASCII_CONTROL_LIMIT: u8 = 0x20;
const ASCII_DEL: u8 = 0x7f;
const NANOS_PER_SECOND: i64 = 1_000_000_000;
const SECONDS_PER_DAY: i64 = 86_400;
const SECONDS_PER_HOUR: i64 = 3_600;
const SECONDS_PER_MINUTE: i64 = 60;
const HTTP_DEFAULT_PORT: u16 = 80;
const HTTPS_DEFAULT_PORT: u16 = 443;
const HTTP_STATUS_OK: u16 = 200;
const HTTP_STATUS_CREATED: u16 = 201;
const HTTP_STATUS_NO_CONTENT: u16 = 204;
const HTTP_STATUS_NOT_FOUND: u16 = 404;
const HTTP_STATUS_PRECONDITION_FAILED: u16 = 412;
const SIGV4_SERVICE: &str = "s3";
const SIGV4_TERMINATOR: &str = "aws4_request";
const SIGV4_ALGORITHM: &str = "AWS4-HMAC-SHA256";
const HEX_NIBBLE_SHIFT: u8 = 4;

// Howard Hinnant civil-from-days calendar constants.
const CIVIL_EPOCH_SHIFT_DAYS: i64 = 719_468;
const DAYS_PER_ERA: i64 = 146_097;
const YEARS_PER_ERA: i64 = 400;
const DAYS_IN_4_YEARS_MINUS_1: i64 = 1_460;
const DAYS_IN_100_YEARS: i64 = 36_524;
const DAYS_IN_400_YEARS_MINUS_1: i64 = 146_096;
const DAYS_PER_COMMON_YEAR: i64 = 365;
const MARCH_CYCLE_NUMERATOR: i64 = 5;
const MARCH_CYCLE_OFFSET: i64 = 2;
const MARCH_CYCLE_DENOMINATOR: i64 = 153;
const MONTHS_BEFORE_JANUARY: i64 = 10;
const MONTH_SHIFT_MAR_TO_DEC: i64 = 3;
const MONTH_SHIFT_JAN_FEB: i64 = 9;
const MARCH_MONTH_NUMBER: i64 = 2;

static RUSTLS_PROVIDER_INIT: std::sync::Once = std::sync::Once::new();

/// AWS SigV4 credentials for [`S3CaRemote`], zeroized on drop and strictly
/// redacted from `Debug` output and error messages.
#[derive(Clone)]
pub struct S3Credentials {
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
}

impl Drop for S3Credentials {
    fn drop(&mut self) {
        self.access_key_id.zeroize();
        self.secret_access_key.zeroize();
        if let Some(token) = &mut self.session_token {
            token.zeroize();
        }
    }
}

impl zeroize::ZeroizeOnDrop for S3Credentials {}

impl std::fmt::Debug for S3Credentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("S3Credentials")
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field("has_session_token", &self.session_token.is_some())
            .finish()
    }
}

impl S3Credentials {
    /// Construct validated S3 credentials, rejecting empty keys or control characters.
    pub fn new(
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
        session_token: Option<String>,
    ) -> crate::error::Result<Self> {
        let access_key_id = access_key_id.into();
        let secret_access_key = secret_access_key.into();
        validate_access_key_id(&access_key_id)?;
        validate_credential_field(&secret_access_key, "secret_access_key")?;
        if let Some(token) = &session_token {
            validate_credential_field(token, "session_token")?;
        }
        Ok(Self {
            access_key_id,
            secret_access_key,
            session_token,
        })
    }
}

/// Configuration for constructing an [`S3CaRemote`].
#[derive(Clone)]
pub struct S3RemoteConfig {
    pub endpoint_url: String,
    pub bucket: String,
    pub region: String,
    pub prefix: Option<String>,
    pub credentials: S3Credentials,
    pub path_style: bool,
    pub timeout: std::time::Duration,
    pub clock: std::sync::Arc<dyn mneme_store::Clock>,
}

impl std::fmt::Debug for S3RemoteConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("S3RemoteConfig")
            .field("endpoint_url", &self.endpoint_url)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("prefix", &self.prefix)
            .field("credentials", &self.credentials)
            .field("path_style", &self.path_style)
            .field("timeout", &self.timeout)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AddressingStyle {
    PathStyle,
    VirtualHosted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WriteCondition {
    Unconditional,
    IfNoneMatchStar,
}

struct S3Target {
    url: reqwest::Url,
    host_header: String,
    canonical_uri: String,
    query_params: Vec<(String, String)>,
}

/// S3 / S3-compatible [`super::CaRemote`] adapter using pure-Rust AWS SigV4.
#[derive(Clone)]
pub struct S3CaRemote {
    client: reqwest::Client,
    endpoint: reqwest::Url,
    bucket: String,
    region: String,
    prefix: Option<String>,
    credentials: S3Credentials,
    addressing: AddressingStyle,
    clock: std::sync::Arc<dyn mneme_store::Clock>,
}

impl std::fmt::Debug for S3CaRemote {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("S3CaRemote")
            .field("endpoint", &self.endpoint.as_str())
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("prefix", &self.prefix)
            .field("credentials", &self.credentials)
            .field("addressing", &self.addressing)
            .finish()
    }
}

impl S3CaRemote {
    /// Validate `config` fail-closed and build a redirect-disabled `reqwest` client.
    pub fn new(config: S3RemoteConfig) -> crate::error::Result<Self> {
        let endpoint = validate_endpoint_url(&config.endpoint_url)?;
        validate_bucket_name(&config.bucket)?;
        validate_region(&config.region)?;
        let prefix = normalize_prefix(config.prefix.as_deref())?;
        if config.timeout.is_zero() {
            return Err(crate::error::Failure::InvalidConfig(
                "S3 request timeout must be > 0".to_owned(),
            ));
        }

        ensure_rustls_ring_provider();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(config.timeout)
            .build()
            .map_err(|error| {
                crate::error::Failure::InvalidConfig(format!("build S3 HTTP client: {error}"))
            })?;

        let addressing = if config.path_style {
            AddressingStyle::PathStyle
        } else {
            validate_virtual_hosted_endpoint(&endpoint)?;
            AddressingStyle::VirtualHosted
        };

        let remote = Self {
            client,
            endpoint,
            bucket: config.bucket,
            region: config.region,
            prefix,
            credentials: config.credentials,
            addressing,
            clock: config.clock,
        };
        let _ = remote.bucket_base_url()?;
        Ok(remote)
    }

    fn full_object_key(&self, key: &str) -> crate::error::Result<String> {
        super::validate_remote_key(key)?;
        match &self.prefix {
            Some(prefix) => {
                let full = format!("{prefix}/{key}");
                super::validate_remote_key(&full)?;
                Ok(full)
            }
            None => Ok(key.to_owned()),
        }
    }

    fn strip_configured_prefix<'a>(&self, full_key: &'a str) -> Option<&'a str> {
        match &self.prefix {
            Some(prefix) => full_key
                .strip_prefix(prefix.as_str())
                .and_then(|rest| rest.strip_prefix('/')),
            None => Some(full_key),
        }
    }

    fn object_target(&self, full_key: &str) -> crate::error::Result<S3Target> {
        let (mut url, host_header) = self.bucket_base_url()?;
        let base_path = encode_base_path(url.path());
        let encoded_key = encode_s3_path(full_key);
        let full_path = match self.addressing {
            AddressingStyle::PathStyle => {
                let encoded_bucket = encode_sigv4_component(&self.bucket);
                if base_path.is_empty() {
                    format!("/{encoded_bucket}/{encoded_key}")
                } else {
                    format!("{base_path}/{encoded_bucket}/{encoded_key}")
                }
            }
            AddressingStyle::VirtualHosted => {
                if base_path.is_empty() {
                    format!("/{encoded_key}")
                } else {
                    format!("{base_path}/{encoded_key}")
                }
            }
        };
        url.set_path(&full_path);
        Ok(S3Target {
            url,
            host_header,
            canonical_uri: full_path,
            query_params: Vec::new(),
        })
    }

    fn list_target(
        &self,
        list_prefix: &str,
        continuation_token: Option<&str>,
    ) -> crate::error::Result<S3Target> {
        let (mut url, host_header) = self.bucket_base_url()?;
        let base_path = encode_base_path(url.path());
        let canonical_uri = match self.addressing {
            AddressingStyle::PathStyle => {
                let encoded_bucket = encode_sigv4_component(&self.bucket);
                if base_path.is_empty() {
                    format!("/{encoded_bucket}")
                } else {
                    format!("{base_path}/{encoded_bucket}")
                }
            }
            AddressingStyle::VirtualHosted => {
                if base_path.is_empty() {
                    "/".to_owned()
                } else {
                    base_path
                }
            }
        };
        url.set_path(&canonical_uri);
        let mut query_params = vec![
            ("list-type".to_owned(), "2".to_owned()),
            ("prefix".to_owned(), list_prefix.to_owned()),
        ];
        if let Some(token) = continuation_token {
            query_params.push(("continuation-token".to_owned(), token.to_owned()));
        }
        let canonical_query = build_canonical_query(&query_params);
        url.set_query(Some(&canonical_query));
        Ok(S3Target {
            url,
            host_header,
            canonical_uri,
            query_params,
        })
    }

    fn bucket_base_url(&self) -> crate::error::Result<(reqwest::Url, String)> {
        let mut url = self.endpoint.clone();
        if self.addressing == AddressingStyle::VirtualHosted {
            let host = url.host_str().ok_or_else(|| {
                crate::error::Failure::InvalidConfig("S3 endpoint missing host".to_owned())
            })?;
            let virtual_host = format!("{}.{host}", self.bucket);
            url.set_host(Some(&virtual_host)).map_err(|_| {
                crate::error::Failure::InvalidConfig(
                    "cannot form virtual-hosted S3 bucket URL".to_owned(),
                )
            })?;
        }
        let host_header = format_host_header(&url)?;
        Ok((url, host_header))
    }

    fn build_signed_request(
        &self,
        method: reqwest::Method,
        target: S3Target,
        payload: &[u8],
        condition: WriteCondition,
        content_type: Option<&str>,
    ) -> crate::error::Result<reqwest::Request> {
        let now_secs = self.current_unix_secs()?;
        let (date_stamp, amz_date) = format_sigv4_timestamps(now_secs)?;
        let payload_hash = sha256_hex(payload);

        let mut canonical_headers = vec![
            ("host".to_owned(), target.host_header),
            ("x-amz-content-sha256".to_owned(), payload_hash.clone()),
            ("x-amz-date".to_owned(), amz_date.clone()),
        ];
        if condition == WriteCondition::IfNoneMatchStar {
            canonical_headers.push(("if-none-match".to_owned(), "*".to_owned()));
        }
        if let Some(token) = &self.credentials.session_token {
            canonical_headers.push(("x-amz-security-token".to_owned(), token.clone()));
        }
        canonical_headers.sort_by(|left, right| left.0.cmp(&right.0));

        let canonical_query = build_canonical_query(&target.query_params);
        let signed_headers: String = canonical_headers
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>()
            .join(";");

        let mut canonical_header_block = String::new();
        for (name, value) in &canonical_headers {
            canonical_header_block.push_str(name);
            canonical_header_block.push(':');
            canonical_header_block.push_str(value.trim());
            canonical_header_block.push('\n');
        }

        let canonical_request = format!(
            "{}\n{}\n{canonical_query}\n{canonical_header_block}\n{signed_headers}\n{payload_hash}",
            method.as_str(),
            target.canonical_uri
        );
        let canonical_request_hash = sha256_hex(canonical_request.as_bytes());
        let credential_scope = format!(
            "{date_stamp}/{}/{SIGV4_SERVICE}/{SIGV4_TERMINATOR}",
            self.region
        );
        let string_to_sign =
            format!("{SIGV4_ALGORITHM}\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

        let signature_hex = compute_sigv4_signature(
            &self.credentials.secret_access_key,
            &date_stamp,
            &self.region,
            &string_to_sign,
        );
        let authorization = format!(
            "{SIGV4_ALGORITHM} Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature_hex}",
            self.credentials.access_key_id
        );

        let mut builder = self
            .client
            .request(method.clone(), target.url)
            .header("x-amz-date", amz_date)
            .header("x-amz-content-sha256", payload_hash)
            .header("authorization", authorization);
        if condition == WriteCondition::IfNoneMatchStar {
            builder = builder.header("if-none-match", "*");
        }
        if let Some(token) = &self.credentials.session_token {
            builder = builder.header("x-amz-security-token", token.as_str());
        }
        if let Some(media_type) = content_type {
            builder = builder.header("content-type", media_type);
        }
        if method == reqwest::Method::PUT {
            builder = builder
                .header(reqwest::header::CONTENT_LENGTH, payload.len())
                .body(payload.to_vec());
        } else if !payload.is_empty() {
            builder = builder.body(payload.to_vec());
        }
        builder.build().map_err(|error| {
            crate::error::Failure::Transport(format!("build signed S3 request: {error}"))
        })
    }

    fn current_unix_secs(&self) -> crate::error::Result<u64> {
        let nanos = self.clock.now().nanos();
        if nanos < 0 {
            return Err(crate::error::Failure::InvalidConfig(
                "clock timestamp before Unix epoch is unsupported for SigV4".to_owned(),
            ));
        }
        u64::try_from(nanos / NANOS_PER_SECOND).map_err(|_| {
            crate::error::Failure::InvalidConfig("clock timestamp overflow".to_owned())
        })
    }

    async fn fetch_bounded_bytes(
        &self,
        full_key: &str,
        max_bytes: u64,
    ) -> crate::error::Result<Vec<u8>> {
        let target = self.object_target(full_key)?;
        let request = self.build_signed_request(
            reqwest::Method::GET,
            target,
            &[],
            WriteCondition::Unconditional,
            None,
        )?;
        let response =
            self.client.execute(request).await.map_err(|error| {
                crate::error::Failure::Transport(format!("S3 GET failed: {error}"))
            })?;
        let status = response.status().as_u16();
        if status == HTTP_STATUS_NOT_FOUND {
            return Err(crate::error::Failure::Protocol(format!(
                "S3 object not found: {full_key}"
            )));
        }
        if status != HTTP_STATUS_OK {
            return Err(crate::error::Failure::Transport(format!(
                "S3 GET returned HTTP {status} for {full_key}"
            )));
        }
        read_bounded_response_body(response, max_bytes).await
    }
}

impl super::CaRemote for S3CaRemote {
    fn has_blob<'a>(
        &'a self,
        digest: &'a mneme_core::ContentDigest,
    ) -> super::BoxRemoteFuture<'a, bool> {
        Box::pin(async move {
            let key = super::blob_object_key(digest);
            let full_key = self.full_object_key(&key)?;
            let target = self.object_target(&full_key)?;
            let request = self.build_signed_request(
                reqwest::Method::HEAD,
                target,
                &[],
                WriteCondition::Unconditional,
                None,
            )?;
            let response = self.client.execute(request).await.map_err(|error| {
                crate::error::Failure::Transport(format!("S3 HEAD failed: {error}"))
            })?;
            let status = response.status().as_u16();
            match status {
                HTTP_STATUS_OK => Ok(true),
                HTTP_STATUS_NOT_FOUND => Ok(false),
                other => Err(crate::error::Failure::Transport(format!(
                    "S3 HEAD returned HTTP {other} for {key}"
                ))),
            }
        })
    }

    fn put_blob<'a>(
        &'a self,
        digest: &'a mneme_core::ContentDigest,
        bytes: &'a [u8],
    ) -> super::BoxRemoteFuture<'a, super::PutBlobDisposition> {
        Box::pin(async move {
            let key = super::blob_object_key(digest);
            let full_key = self.full_object_key(&key)?;
            let target = self.object_target(&full_key)?;
            let request = self.build_signed_request(
                reqwest::Method::PUT,
                target,
                bytes,
                WriteCondition::IfNoneMatchStar,
                Some("application/octet-stream"),
            )?;
            let response = self.client.execute(request).await.map_err(|error| {
                crate::error::Failure::Transport(format!("S3 PUT blob failed: {error}"))
            })?;
            let status = response.status().as_u16();
            match status {
                HTTP_STATUS_OK | HTTP_STATUS_CREATED | HTTP_STATUS_NO_CONTENT => {
                    Ok(super::PutBlobDisposition::Uploaded)
                }
                HTTP_STATUS_PRECONDITION_FAILED => Ok(super::PutBlobDisposition::AlreadyPresent),
                other => Err(crate::error::Failure::Transport(format!(
                    "S3 PUT blob returned HTTP {other} for {key}"
                ))),
            }
        })
    }

    fn get_blob<'a>(
        &'a self,
        digest: &'a mneme_core::ContentDigest,
        max_bytes: u64,
    ) -> super::BoxRemoteFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let key = super::blob_object_key(digest);
            let full_key = self.full_object_key(&key)?;
            self.fetch_bounded_bytes(&full_key, max_bytes).await
        })
    }

    fn list_manifests<'a>(
        &'a self,
        vault_id: &'a str,
    ) -> super::BoxRemoteFuture<'a, Vec<super::RemoteManifestSummary>> {
        Box::pin(async move {
            super::validate_vault_id(vault_id)?;
            let relative_prefix = format!("manifests/{vault_id}/");
            let full_prefix = match &self.prefix {
                Some(prefix) => format!("{prefix}/{relative_prefix}"),
                None => relative_prefix.clone(),
            };

            let mut summaries = Vec::new();
            let mut continuation_token: Option<String> = None;
            let mut page_count = 0_u64;

            loop {
                page_count = page_count.saturating_add(1);
                if page_count > MAX_LIST_PAGES {
                    return Err(crate::error::Failure::SizeLimitExceeded {
                        actual_bytes: page_count,
                        limit_bytes: MAX_LIST_PAGES,
                    });
                }
                let target = self.list_target(&full_prefix, continuation_token.as_deref())?;
                let request = self.build_signed_request(
                    reqwest::Method::GET,
                    target,
                    &[],
                    WriteCondition::Unconditional,
                    None,
                )?;
                let response = self.client.execute(request).await.map_err(|error| {
                    crate::error::Failure::Transport(format!("S3 ListObjectsV2 failed: {error}"))
                })?;
                let status = response.status().as_u16();
                if status != HTTP_STATUS_OK {
                    return Err(crate::error::Failure::Transport(format!(
                        "S3 ListObjectsV2 returned HTTP {status}"
                    )));
                }
                let body_bytes =
                    read_bounded_response_body(response, MAX_LIST_RESPONSE_BYTES).await?;
                let xml = std::str::from_utf8(&body_bytes).map_err(|error| {
                    crate::error::Failure::Protocol(format!(
                        "S3 ListObjectsV2 response is not valid UTF-8: {error}"
                    ))
                })?;
                let page = parse_list_objects_v2_xml(xml)?;
                for raw_key in page.keys {
                    let logical_key = self.strip_configured_prefix(&raw_key).ok_or_else(|| {
                        crate::error::Failure::Protocol(
                            "S3 ListObjectsV2 returned key outside configured prefix".to_owned(),
                        )
                    })?;
                    if logical_key == relative_prefix {
                        continue;
                    }
                    let summary = super::parse_manifest_summary_key(vault_id, logical_key)?;
                    if summaries.len() as u64 >= super::MAX_REMOTE_MANIFEST_LIST {
                        return Err(crate::error::Failure::SizeLimitExceeded {
                            actual_bytes: (summaries.len() as u64).saturating_add(1),
                            limit_bytes: super::MAX_REMOTE_MANIFEST_LIST,
                        });
                    }
                    summaries.push(summary);
                }
                if page.is_truncated {
                    let next_token = page.next_continuation_token.ok_or_else(|| {
                        crate::error::Failure::Protocol(
                            "S3 ListObjectsV2 truncated without NextContinuationToken".to_owned(),
                        )
                    })?;
                    continuation_token = Some(next_token);
                } else {
                    break;
                }
            }

            summaries.sort();
            summaries.dedup();
            Ok(summaries)
        })
    }

    fn put_manifest<'a>(
        &'a self,
        manifest: &'a super::SignedRemoteManifest,
    ) -> super::BoxRemoteFuture<'a, ()> {
        Box::pin(async move {
            let key = manifest.object_key()?;
            let full_key = self.full_object_key(&key)?;
            let encoded = serde_json::to_vec(manifest).map_err(|error| {
                crate::error::Failure::Protocol(format!("encode signed remote manifest: {error}"))
            })?;
            if encoded.len() as u64 > super::MAX_REMOTE_MANIFEST_BYTES {
                return Err(crate::error::Failure::SizeLimitExceeded {
                    actual_bytes: encoded.len() as u64,
                    limit_bytes: super::MAX_REMOTE_MANIFEST_BYTES,
                });
            }
            let target = self.object_target(&full_key)?;
            let request = self.build_signed_request(
                reqwest::Method::PUT,
                target,
                &encoded,
                WriteCondition::IfNoneMatchStar,
                Some("application/json"),
            )?;
            let response = self.client.execute(request).await.map_err(|error| {
                crate::error::Failure::Transport(format!("S3 PUT manifest failed: {error}"))
            })?;
            let status = response.status().as_u16();
            match status {
                HTTP_STATUS_OK | HTTP_STATUS_CREATED | HTTP_STATUS_NO_CONTENT => Ok(()),
                HTTP_STATUS_PRECONDITION_FAILED => {
                    let existing_bytes = self
                        .fetch_bounded_bytes(&full_key, super::MAX_REMOTE_MANIFEST_BYTES)
                        .await?;
                    let existing: super::SignedRemoteManifest =
                        serde_json::from_slice(&existing_bytes).map_err(|error| {
                            crate::error::Failure::Protocol(format!(
                                "decode existing remote manifest after 412: {error}"
                            ))
                        })?;
                    if existing == *manifest {
                        Ok(())
                    } else {
                        Err(crate::error::Failure::Protocol(format!(
                            "conflicting manifest already exists at {key}"
                        )))
                    }
                }
                other => Err(crate::error::Failure::Transport(format!(
                    "S3 PUT manifest returned HTTP {other} for {key}"
                ))),
            }
        })
    }

    fn get_manifest<'a>(
        &'a self,
        vault_id: &'a str,
        key: &'a str,
    ) -> super::BoxRemoteFuture<'a, super::SignedRemoteManifest> {
        Box::pin(async move {
            let _ = super::parse_manifest_summary_key(vault_id, key)?;
            let full_key = self.full_object_key(key)?;
            let body = self
                .fetch_bounded_bytes(&full_key, super::MAX_REMOTE_MANIFEST_BYTES)
                .await?;
            let manifest: super::SignedRemoteManifest =
                serde_json::from_slice(&body).map_err(|error| {
                    crate::error::Failure::Protocol(format!("parse remote manifest {key}: {error}"))
                })?;
            if manifest.vault_id != vault_id || manifest.object_key()? != key {
                return Err(crate::error::Failure::VerificationFailed(format!(
                    "remote manifest payload identity disagrees with requested key {key}"
                )));
            }
            Ok(manifest)
        })
    }
}

fn ensure_rustls_ring_provider() {
    RUSTLS_PROVIDER_INIT.call_once(|| {
        if rustls::crypto::ring::default_provider()
            .install_default()
            .is_err()
        {
            tracing::debug!("rustls default crypto provider already installed");
        }
    });
}

async fn read_bounded_response_body(
    mut response: reqwest::Response,
    max_bytes: u64,
) -> crate::error::Result<Vec<u8>> {
    if let Some(declared_len) = response.content_length()
        && declared_len > max_bytes
    {
        return Err(crate::error::Failure::SizeLimitExceeded {
            actual_bytes: declared_len,
            limit_bytes: max_bytes,
        });
    }
    let mut output = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|error| {
        crate::error::Failure::Transport(format!("stream S3 response body: {error}"))
    })? {
        let next_len = (output.len() as u64).saturating_add(chunk.len() as u64);
        if next_len > max_bytes {
            return Err(crate::error::Failure::SizeLimitExceeded {
                actual_bytes: next_len,
                limit_bytes: max_bytes,
            });
        }
        output.extend_from_slice(&chunk);
    }
    Ok(output)
}

fn validate_endpoint_url(raw: &str) -> crate::error::Result<reqwest::Url> {
    let url = reqwest::Url::parse(raw).map_err(|_| {
        crate::error::Failure::InvalidConfig("S3 endpoint_url is not a valid URL".to_owned())
    })?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(crate::error::Failure::InvalidConfig(
            "S3 endpoint_url must not carry embedded credentials".to_owned(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(crate::error::Failure::InvalidConfig(
            "S3 endpoint_url must not carry a query or fragment".to_owned(),
        ));
    }
    let host = url.host_str().ok_or_else(|| {
        crate::error::Failure::InvalidConfig("S3 endpoint_url must specify a host".to_owned())
    })?;
    match url.scheme() {
        "https" => Ok(url),
        "http" => {
            if is_exact_loopback_host(host) {
                Ok(url)
            } else {
                Err(crate::error::Failure::InvalidConfig(
                    "S3 endpoint_url requires https:// (plain http:// is allowed only for exact loopback 127.0.0.1, [::1], or localhost)".to_owned(),
                ))
            }
        }
        _ => Err(crate::error::Failure::InvalidConfig(
            "S3 endpoint_url must use https:// (or loopback http://)".to_owned(),
        )),
    }
}

fn is_exact_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    match unbracketed.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => ip == std::net::Ipv4Addr::LOCALHOST,
        Ok(std::net::IpAddr::V6(ip)) => ip == std::net::Ipv6Addr::LOCALHOST,
        Err(_) => false,
    }
}

fn validate_bucket_name(bucket: &str) -> crate::error::Result<()> {
    let len = bucket.len();
    if !(MIN_BUCKET_LEN..=MAX_BUCKET_LEN).contains(&len) {
        return Err(crate::error::Failure::InvalidConfig(format!(
            "S3 bucket name must be {MIN_BUCKET_LEN}..={MAX_BUCKET_LEN} characters"
        )));
    }
    let bytes = bucket.as_bytes();
    let starts_valid = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    let ends_valid = bytes[len - 1].is_ascii_lowercase() || bytes[len - 1].is_ascii_digit();
    if !starts_valid || !ends_valid || bucket.contains("..") {
        return Err(crate::error::Failure::InvalidConfig(
            "S3 bucket name must start/end with [a-z0-9] and not contain '..'".to_owned(),
        ));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
    {
        return Err(crate::error::Failure::InvalidConfig(
            "S3 bucket name may only contain lowercase ASCII [a-z0-9.-]".to_owned(),
        ));
    }
    Ok(())
}

fn validate_region(region: &str) -> crate::error::Result<()> {
    if region.is_empty()
        || region.len() > MAX_REGION_LEN
        || !region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(crate::error::Failure::InvalidConfig(
            "S3 region must be 1..=64 lowercase ASCII [a-z0-9-] characters".to_owned(),
        ));
    }
    Ok(())
}

fn normalize_prefix(prefix: Option<&str>) -> crate::error::Result<Option<String>> {
    let Some(raw) = prefix else {
        return Ok(None);
    };
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(None);
    }
    super::validate_remote_key(trimmed)?;
    Ok(Some(trimmed.to_owned()))
}

fn validate_virtual_hosted_endpoint(url: &reqwest::Url) -> crate::error::Result<()> {
    if url.scheme() != "https" {
        return Err(crate::error::Failure::InvalidConfig(
            "virtual-hosted S3 addressing requires https:// (use path_style: true for loopback http://)".to_owned(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| crate::error::Failure::InvalidConfig("S3 URL missing host".to_owned()))?;
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    if unbracketed.parse::<std::net::IpAddr>().is_ok() {
        return Err(crate::error::Failure::InvalidConfig(
            "virtual-hosted S3 addressing cannot be used with IP literal endpoints (use path_style: true)".to_owned(),
        ));
    }
    Ok(())
}

fn validate_access_key_id(value: &str) -> crate::error::Result<()> {
    validate_credential_field(value, "access_key_id")?;
    if value
        .bytes()
        .any(|byte| byte == b'/' || byte == b',' || byte == ASCII_CONTROL_LIMIT)
    {
        return Err(crate::error::Failure::InvalidConfig(
            "S3 credential field access_key_id must not contain '/', ',', or space".to_owned(),
        ));
    }
    Ok(())
}

fn validate_credential_field(value: &str, label: &str) -> crate::error::Result<()> {
    if value.is_empty() || value.len() > MAX_CREDENTIAL_LEN {
        return Err(crate::error::Failure::InvalidConfig(format!(
            "S3 credential field {label} must be 1..={MAX_CREDENTIAL_LEN} bytes"
        )));
    }
    if value
        .bytes()
        .any(|byte| byte < ASCII_CONTROL_LIMIT || byte == ASCII_DEL)
    {
        return Err(crate::error::Failure::InvalidConfig(format!(
            "S3 credential field {label} contains forbidden control characters"
        )));
    }
    Ok(())
}

fn format_host_header(url: &reqwest::Url) -> crate::error::Result<String> {
    let host = url
        .host_str()
        .ok_or_else(|| crate::error::Failure::InvalidConfig("S3 URL missing host".to_owned()))?;
    let is_default_port = matches!(
        (url.scheme(), url.port()),
        ("http", Some(HTTP_DEFAULT_PORT)) | ("https", Some(HTTPS_DEFAULT_PORT)) | (_, None)
    );
    if is_default_port {
        Ok(host.to_owned())
    } else if let Some(port) = url.port() {
        Ok(format!("{host}:{port}"))
    } else {
        Ok(host.to_owned())
    }
}

fn encode_base_path(raw_path: &str) -> String {
    let trimmed = raw_path.trim_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    format!("/{}", encode_s3_path(trimmed))
}

fn encode_s3_path(key: &str) -> String {
    key.split('/')
        .map(encode_sigv4_component)
        .collect::<Vec<_>>()
        .join("/")
}

fn encode_sigv4_component(input: &str) -> String {
    const UPPER_HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(input.len());
    for byte in input.bytes() {
        let is_unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if is_unreserved {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(char::from(UPPER_HEX[usize::from(byte >> HEX_NIBBLE_SHIFT)]));
            encoded.push(char::from(UPPER_HEX[usize::from(byte & 0x0f)]));
        }
    }
    encoded
}

fn build_canonical_query(params: &[(String, String)]) -> String {
    let mut pairs: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (encode_sigv4_component(k), encode_sigv4_component(v)))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest: [u8; SHA256_LEN] = sha2::Sha256::digest(bytes).into();
    super::encode_hex(&digest)
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; SHA256_LEN] {
    let mut key_block = [0_u8; HMAC_BLOCK_SIZE];
    if key.len() > HMAC_BLOCK_SIZE {
        let hashed: [u8; SHA256_LEN] = sha2::Sha256::digest(key).into();
        key_block[..SHA256_LEN].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner_pad = [HMAC_IPAD; HMAC_BLOCK_SIZE];
    let mut outer_pad = [HMAC_OPAD; HMAC_BLOCK_SIZE];
    for idx in 0..HMAC_BLOCK_SIZE {
        inner_pad[idx] ^= key_block[idx];
        outer_pad[idx] ^= key_block[idx];
    }

    let mut inner = sha2::Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let inner_digest: [u8; SHA256_LEN] = inner.finalize().into();

    let mut outer = sha2::Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    let result: [u8; SHA256_LEN] = outer.finalize().into();

    key_block.zeroize();
    inner_pad.zeroize();
    outer_pad.zeroize();
    result
}

fn compute_sigv4_signature(
    secret_access_key: &str,
    date_stamp: &str,
    region: &str,
    string_to_sign: &str,
) -> String {
    let mut aws4_secret = format!("AWS4{secret_access_key}");
    let mut k_date = hmac_sha256(aws4_secret.as_bytes(), date_stamp.as_bytes());
    aws4_secret.zeroize();
    let mut k_region = hmac_sha256(&k_date, region.as_bytes());
    k_date.zeroize();
    let mut k_service = hmac_sha256(&k_region, SIGV4_SERVICE.as_bytes());
    k_region.zeroize();
    let mut k_signing = hmac_sha256(&k_service, SIGV4_TERMINATOR.as_bytes());
    k_service.zeroize();
    let signature = hmac_sha256(&k_signing, string_to_sign.as_bytes());
    k_signing.zeroize();
    super::encode_hex(&signature)
}

fn format_sigv4_timestamps(unix_secs: u64) -> crate::error::Result<(String, String)> {
    let secs_i64 = i64::try_from(unix_secs).map_err(|_| {
        crate::error::Failure::InvalidConfig("SigV4 timestamp exceeds i64 range".to_owned())
    })?;
    let days = secs_i64.div_euclid(SECONDS_PER_DAY);
    let sec_of_day = secs_i64.rem_euclid(SECONDS_PER_DAY);
    let hour = sec_of_day / SECONDS_PER_HOUR;
    let minute = (sec_of_day % SECONDS_PER_HOUR) / SECONDS_PER_MINUTE;
    let second = sec_of_day % SECONDS_PER_MINUTE;
    let (year, month, day) = civil_from_days(days);
    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    Ok((date_stamp, amz_date))
}

fn civil_from_days(days_since_epoch: i64) -> (i64, i64, i64) {
    let z = days_since_epoch + CIVIL_EPOCH_SHIFT_DAYS;
    let era = if z >= 0 {
        z / DAYS_PER_ERA
    } else {
        (z - DAYS_PER_ERA + 1) / DAYS_PER_ERA
    };
    let doe = z - era * DAYS_PER_ERA;
    let yoe = (doe - doe / DAYS_IN_4_YEARS_MINUS_1 + doe / DAYS_IN_100_YEARS
        - doe / DAYS_IN_400_YEARS_MINUS_1)
        / DAYS_PER_COMMON_YEAR;
    let y = yoe + era * YEARS_PER_ERA;
    let doy = doe - (DAYS_PER_COMMON_YEAR * yoe + yoe / 4 - yoe / 100);
    let mp = (MARCH_CYCLE_NUMERATOR * doy + MARCH_CYCLE_OFFSET) / MARCH_CYCLE_DENOMINATOR;
    let d = doy - (MARCH_CYCLE_DENOMINATOR * mp + MARCH_CYCLE_OFFSET) / MARCH_CYCLE_NUMERATOR + 1;
    let m = if mp < MONTHS_BEFORE_JANUARY {
        mp + MONTH_SHIFT_MAR_TO_DEC
    } else {
        mp - MONTH_SHIFT_JAN_FEB
    };
    let year = if m <= MARCH_MONTH_NUMBER { y + 1 } else { y };
    (year, m, d)
}

struct ListObjectsV2Page {
    keys: Vec<String>,
    is_truncated: bool,
    next_continuation_token: Option<String>,
}

fn parse_list_objects_v2_xml(xml: &str) -> crate::error::Result<ListObjectsV2Page> {
    let mut keys = Vec::new();
    let mut search = xml;
    while let Some(start) = search.find("<Contents>") {
        let after_open = &search[start + "<Contents>".len()..];
        let Some(end) = after_open.find("</Contents>") else {
            return Err(crate::error::Failure::Protocol(
                "unterminated <Contents> element in S3 ListObjectsV2 XML".to_owned(),
            ));
        };
        let block = &after_open[..end];
        if let Some(raw_key) = extract_xml_tag(block, "Key")? {
            keys.push(unescape_xml_entities(&raw_key));
        }
        search = &after_open[end + "</Contents>".len()..];
    }
    let is_truncated = extract_xml_tag(xml, "IsTruncated")?
        .is_some_and(|val| val.trim().eq_ignore_ascii_case("true"));
    let next_continuation_token = extract_xml_tag(xml, "NextContinuationToken")?
        .map(|val| unescape_xml_entities(&val))
        .filter(|val| !val.is_empty());
    Ok(ListObjectsV2Page {
        keys,
        is_truncated,
        next_continuation_token,
    })
}

fn extract_xml_tag(xml: &str, tag: &str) -> crate::error::Result<Option<String>> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let Some(start) = xml.find(&open) else {
        return Ok(None);
    };
    let rest = &xml[start + open.len()..];
    let Some(end) = rest.find(&close) else {
        return Err(crate::error::Failure::Protocol(format!(
            "unterminated <{tag}> element in S3 XML response"
        )));
    };
    Ok(Some(rest[..end].to_owned()))
}

fn unescape_xml_entities(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp_idx) = rest.find('&') {
        output.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx..];
        if let Some(tail) = after_amp.strip_prefix("&amp;") {
            output.push('&');
            rest = tail;
        } else if let Some(tail) = after_amp.strip_prefix("&lt;") {
            output.push('<');
            rest = tail;
        } else if let Some(tail) = after_amp.strip_prefix("&gt;") {
            output.push('>');
            rest = tail;
        } else if let Some(tail) = after_amp.strip_prefix("&quot;") {
            output.push('"');
            rest = tail;
        } else if let Some(tail) = after_amp.strip_prefix("&apos;") {
            output.push('\'');
            rest = tail;
        } else {
            output.push('&');
            rest = &after_amp[1..];
        }
    }
    output.push_str(rest);
    output
}

#[cfg(test)]
mod tests {
    #[test]
    fn xml_entity_unescaping_is_single_pass() {
        assert_eq!(super::unescape_xml_entities("&amp;lt;"), "&lt;");
        assert_eq!(super::unescape_xml_entities("&amp;amp;gt;"), "&amp;gt;");
        assert_eq!(
            super::unescape_xml_entities("a&lt;b&gt;c&quot;d&apos;e&amp;f"),
            "a<b>c\"d'e&f"
        );
        assert_eq!(
            super::unescape_xml_entities("plain&unknown;text"),
            "plain&unknown;text"
        );
    }
}
