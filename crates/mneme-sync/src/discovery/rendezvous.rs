//! Self-hosted private topic rendezvous protocol (`iroh-lighthouse`-inspired).
//!
//! Peers holding a shared 32-byte `topic_key` authenticate to a self-hosted
//! [`RendezvousServer`] over [`RENDEZVOUS_ALPN`] (`/mneme/rendezvous/1`) using
//! single-round-trip [`RendezvousRequest::AnnounceAndQuery`]. The raw
//! `topic_key` is never transmitted on the wire; peers prove possession via a
//! keyed BLAKE3 `topic_proof` MAC bound inside an Ed25519-signed
//! [`RendezvousAnnouncement`].
//!
//! Discovery never grants trust: [`RendezvousClient`] and [`crate::SyncNode`]
//! strictly filter returned peers against [`crate::trust::PeerAllowlist`].

use super::{
    BoundedReplayGuard, ReplayCheckMode, append_canonical_addrs, canonical_endpoint_addrs,
    decode_hex_exact, encode_hex, generate_random_bytes, is_all_zero_key,
    validate_and_build_endpoint_addr, wipe_key_bytes,
};

/// Dedicated Iroh ALPN for Mneme private topic rendezvous.
pub const RENDEZVOUS_ALPN: &[u8] = b"/mneme/rendezvous/1";
/// Wire version for [`RendezvousAnnouncement`].
pub const RENDEZVOUS_ANNOUNCEMENT_VERSION: u8 = 1;
/// Maximum byte length of one serialized [`RendezvousAnnouncement`] (2 KiB).
pub const MAX_RENDEZVOUS_ANNOUNCEMENT_BYTES: u64 = 2_048;
/// Maximum byte length of one rendezvous request or response frame (64 KiB).
pub const MAX_RENDEZVOUS_MESSAGE_BYTES: u64 = 64 * 1024;
/// Maximum peers returned in a single rendezvous response (prevents amplification DoS).
pub const MAX_RENDEZVOUS_PEERS_PER_RESPONSE: u64 = 32;
/// Default maximum peers requested per rendezvous query.
pub const DEFAULT_RENDEZVOUS_MAX_PEERS: u64 = 16;
/// Maximum rendezvous servers permitted in one [`PrivateRendezvousConfig`].
pub const MAX_RENDEZVOUS_SERVERS: u64 = 8;
/// Maximum transport addresses carried in one [`RendezvousAnnouncement`].
pub const MAX_RENDEZVOUS_ADDRS_PER_PEER: u64 = 16;
/// Default rendezvous announcement TTL in seconds (5 minutes).
pub const DEFAULT_RENDEZVOUS_TTL_SECS: u64 = 300;
/// Minimum permitted rendezvous announcement TTL in seconds.
pub const MIN_RENDEZVOUS_TTL_SECS: u64 = 15;
/// Maximum permitted rendezvous announcement TTL in seconds (1 hour).
pub const MAX_RENDEZVOUS_TTL_SECS: u64 = 3_600;
/// Default tolerated clock skew for rendezvous announcements in seconds.
pub const DEFAULT_RENDEZVOUS_CLOCK_SKEW_SECS: u64 = 60;
/// Maximum permitted clock skew for rendezvous announcements in seconds.
pub const MAX_RENDEZVOUS_CLOCK_SKEW_SECS: u64 = 300;
/// Default per-request round-trip timeout in seconds.
pub const DEFAULT_RENDEZVOUS_TIMEOUT_SECS: u64 = 10;
/// Maximum configurable per-request timeout in seconds.
pub const MAX_RENDEZVOUS_TIMEOUT_SECS: u64 = 60;
/// Maximum distinct topic buckets retained by one [`RendezvousServer`].
pub const MAX_RENDEZVOUS_TOPICS: u64 = 256;
/// Maximum active peers retained per topic bucket by one [`RendezvousServer`].
pub const MAX_RENDEZVOUS_PEERS_PER_TOPIC: u64 = 128;
/// Maximum announcement nonces tracked by one [`RendezvousReplayGuard`].
pub const MAX_RENDEZVOUS_REPLAY_NONCES: u64 = 4_096;

const RENDEZVOUS_TOPIC_TAG_DOMAIN: &[u8] = b"mneme.sync.rendezvous.topic-tag.v1\0";
const RENDEZVOUS_TOPIC_PROOF_DOMAIN: &[u8] = b"mneme.sync.rendezvous.topic-proof.v1\0";
const RENDEZVOUS_SIG_DOMAIN: &[u8] = b"mneme.sync.rendezvous.sig.v1\0";

const TOPIC_TAG_BYTES: usize = 32;
const TOPIC_PROOF_BYTES: usize = 32;
const NONCE_BYTES: usize = 16;
const MAX_RENDEZVOUS_ANNOUNCEMENT_USIZE: usize = 2_048;
const MAX_RENDEZVOUS_MESSAGE_USIZE: usize = 64 * 1024;
const MAX_RENDEZVOUS_RESPONSE_BUDGET_USIZE: usize = 60 * 1024;
const RENDEZVOUS_RESPONSE_ENVELOPE_OVERHEAD: usize = 128;
const RENDEZVOUS_RESPONSE_ITEM_SEPARATOR_BYTES: usize = 1;
const MAX_CONCURRENT_RENDEZVOUS_CONNS: usize = 64;
const MAX_RENDEZVOUS_TOPICS_USIZE: usize = 256;
const MAX_RENDEZVOUS_PEERS_PER_TOPIC_USIZE: usize = 128;
const MAX_RENDEZVOUS_REPLAY_USIZE: usize = 4_096;
const RENDEZVOUS_UNAUTHORIZED_CLOSE_CODE: u32 = 403;
const RENDEZVOUS_RATE_LIMITED_CLOSE_CODE: u32 = 429;
const RENDEZVOUS_CLOSE_WAIT_MS: u64 = 250;

/// Derive the 32-byte public topic tag from a secret 32-byte `topic_key`.
///
/// The raw `topic_key` is never sent over the wire; servers index topic buckets
/// by this one-way tag while clients prove key possession via a keyed MAC.
pub fn derive_rendezvous_topic_tag(topic_key: &[u8; 32]) -> [u8; TOPIC_TAG_BYTES] {
    let mut hasher = blake3::Hasher::new_keyed(topic_key);
    hasher.update(RENDEZVOUS_TOPIC_TAG_DOMAIN);
    *hasher.finalize().as_bytes()
}

/// Configuration for [`crate::protocol::DiscoveryMode::PrivateRendezvous`].
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateRendezvousConfig {
    /// 32-byte shared secret authenticating peers on the private rendezvous topic.
    pub topic_key: [u8; 32],
    /// Self-hosted rendezvous server endpoint addresses (`EndpointId` + direct IP/relay addrs).
    pub servers: Vec<iroh::EndpointAddr>,
    /// Lifetime of each signed peer announcement in seconds.
    pub announcement_ttl_secs: u64,
    /// Maximum tolerated clock skew in seconds.
    pub max_clock_skew_secs: u64,
    /// Maximum peers requested and accepted per round trip.
    pub max_peers_per_query: u64,
    /// Timeout for a single `AnnounceAndQuery` round trip in seconds.
    pub request_timeout_secs: u64,
}

impl Drop for PrivateRendezvousConfig {
    fn drop(&mut self) {
        wipe_key_bytes(&mut self.topic_key);
    }
}

impl std::fmt::Debug for PrivateRendezvousConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateRendezvousConfig")
            .field("topic_key", &"<redacted>")
            .field("servers_count", &self.servers.len())
            .field("announcement_ttl_secs", &self.announcement_ttl_secs)
            .field("max_clock_skew_secs", &self.max_clock_skew_secs)
            .field("max_peers_per_query", &self.max_peers_per_query)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .finish()
    }
}

impl PrivateRendezvousConfig {
    /// Build a validated [`PrivateRendezvousConfig`] with safe defaults.
    pub fn new(
        topic_key: [u8; 32],
        servers: Vec<iroh::EndpointAddr>,
    ) -> crate::error::Result<Self> {
        let config = Self {
            topic_key,
            servers,
            announcement_ttl_secs: DEFAULT_RENDEZVOUS_TTL_SECS,
            max_clock_skew_secs: DEFAULT_RENDEZVOUS_CLOCK_SKEW_SECS,
            max_peers_per_query: DEFAULT_RENDEZVOUS_MAX_PEERS,
            request_timeout_secs: DEFAULT_RENDEZVOUS_TIMEOUT_SECS,
        };
        config.validate()?;
        Ok(config)
    }

    /// Override the announcement TTL (seconds) and validate fail-closed.
    pub fn with_announcement_ttl_secs(
        mut self,
        announcement_ttl_secs: u64,
    ) -> crate::error::Result<Self> {
        self.announcement_ttl_secs = announcement_ttl_secs;
        self.validate()?;
        Ok(self)
    }

    /// Override the tolerated clock skew (seconds) and validate fail-closed.
    pub fn with_max_clock_skew_secs(
        mut self,
        max_clock_skew_secs: u64,
    ) -> crate::error::Result<Self> {
        self.max_clock_skew_secs = max_clock_skew_secs;
        self.validate()?;
        Ok(self)
    }

    /// Override the per-query peer bound and validate fail-closed.
    pub fn with_max_peers_per_query(
        mut self,
        max_peers_per_query: u64,
    ) -> crate::error::Result<Self> {
        self.max_peers_per_query = max_peers_per_query;
        self.validate()?;
        Ok(self)
    }

    /// Override the per-request round-trip timeout (seconds) and validate fail-closed.
    pub fn with_request_timeout_secs(
        mut self,
        request_timeout_secs: u64,
    ) -> crate::error::Result<Self> {
        self.request_timeout_secs = request_timeout_secs;
        self.validate()?;
        Ok(self)
    }

    /// Derive this configuration's 32-byte public topic tag.
    pub fn topic_tag(&self) -> [u8; TOPIC_TAG_BYTES] {
        derive_rendezvous_topic_tag(&self.topic_key)
    }

    /// Validate all security, addressing, and DoS bounds fail-closed.
    pub fn validate(&self) -> crate::error::Result<()> {
        if is_all_zero_key(&self.topic_key) {
            return Err(crate::error::Failure::InvalidConfig(
                "private rendezvous topic_key must not be all zeros".to_owned(),
            ));
        }
        if self.servers.is_empty() {
            return Err(crate::error::Failure::InvalidConfig(
                "private rendezvous requires at least one server endpoint".to_owned(),
            ));
        }
        if (self.servers.len() as u64) > MAX_RENDEZVOUS_SERVERS {
            return Err(crate::error::Failure::InvalidConfig(format!(
                "private rendezvous server count {} exceeds maximum {}",
                self.servers.len(),
                MAX_RENDEZVOUS_SERVERS
            )));
        }
        for (index, server) in self.servers.iter().enumerate() {
            if server.addrs.is_empty() {
                return Err(crate::error::Failure::InvalidConfig(format!(
                    "private rendezvous server #{index} must specify at least one direct IP or relay address"
                )));
            }
        }
        if self.announcement_ttl_secs < MIN_RENDEZVOUS_TTL_SECS
            || self.announcement_ttl_secs > MAX_RENDEZVOUS_TTL_SECS
        {
            return Err(crate::error::Failure::InvalidConfig(format!(
                "private rendezvous announcement_ttl_secs {} must be in {}..={}",
                self.announcement_ttl_secs, MIN_RENDEZVOUS_TTL_SECS, MAX_RENDEZVOUS_TTL_SECS
            )));
        }
        if self.max_clock_skew_secs > MAX_RENDEZVOUS_CLOCK_SKEW_SECS {
            return Err(crate::error::Failure::InvalidConfig(format!(
                "private rendezvous max_clock_skew_secs {} exceeds maximum {}",
                self.max_clock_skew_secs, MAX_RENDEZVOUS_CLOCK_SKEW_SECS
            )));
        }
        if self.max_peers_per_query == 0
            || self.max_peers_per_query > MAX_RENDEZVOUS_PEERS_PER_RESPONSE
        {
            return Err(crate::error::Failure::InvalidConfig(format!(
                "private rendezvous max_peers_per_query {} must be in 1..={}",
                self.max_peers_per_query, MAX_RENDEZVOUS_PEERS_PER_RESPONSE
            )));
        }
        if self.request_timeout_secs == 0 || self.request_timeout_secs > MAX_RENDEZVOUS_TIMEOUT_SECS
        {
            return Err(crate::error::Failure::InvalidConfig(format!(
                "private rendezvous request_timeout_secs {} must be in 1..={}",
                self.request_timeout_secs, MAX_RENDEZVOUS_TIMEOUT_SECS
            )));
        }
        Ok(())
    }
}

/// Signed, timestamped, nonce-protected peer announcement exchanged with a [`RendezvousServer`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RendezvousAnnouncement {
    pub version: u8,
    pub topic_tag: String,
    pub peer_id: iroh::EndpointId,
    pub ip_addrs: Vec<std::net::SocketAddr>,
    pub relay_urls: Vec<iroh::RelayUrl>,
    pub published_at_secs: u64,
    pub expires_at_secs: u64,
    pub nonce: String,
    pub topic_proof: String,
    pub signature: crate::capability::CapabilitySignature,
}

/// Verified, allowlisted peer discovered via [`RendezvousClient`] or [`crate::SyncNode`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRendezvousPeer {
    pub peer_id: iroh::EndpointId,
    pub addr: iroh::EndpointAddr,
    pub published_at_secs: u64,
    pub expires_at_secs: u64,
    pub nonce: [u8; NONCE_BYTES],
}

impl RendezvousAnnouncement {
    /// Create and sign a fresh [`RendezvousAnnouncement`] using an OS CSPRNG nonce.
    pub fn create(
        config: &PrivateRendezvousConfig,
        secret_key: &iroh::SecretKey,
        addr: &iroh::EndpointAddr,
        now_secs: u64,
    ) -> crate::error::Result<Self> {
        let nonce = generate_random_bytes::<NONCE_BYTES>()?;
        Self::create_with_nonce(config, secret_key, addr, now_secs, nonce)
    }

    /// Deterministic announcement constructor for tests and simulation using an explicit nonce.
    pub fn create_with_nonce(
        config: &PrivateRendezvousConfig,
        secret_key: &iroh::SecretKey,
        addr: &iroh::EndpointAddr,
        now_secs: u64,
        nonce: [u8; NONCE_BYTES],
    ) -> crate::error::Result<Self> {
        config.validate()?;
        let peer_id = secret_key.public();
        if addr.id != peer_id {
            return Err(crate::error::Failure::InvalidConfig(
                "rendezvous announcement EndpointAddr id must match signing key".to_owned(),
            ));
        }
        let (ip_addrs, relay_urls) = canonical_endpoint_addrs(addr, MAX_RENDEZVOUS_ADDRS_PER_PEER)?;
        let expires_at_secs = now_secs
            .checked_add(config.announcement_ttl_secs)
            .ok_or_else(|| {
                crate::error::Failure::InvalidConfig(
                    "rendezvous announcement expiry overflow".to_owned(),
                )
            })?;
        let topic_tag = derive_rendezvous_topic_tag(&config.topic_key);
        let topic_proof = compute_topic_proof(
            &config.topic_key,
            &RendezvousProofFields {
                version: RENDEZVOUS_ANNOUNCEMENT_VERSION,
                topic_tag,
                peer_id,
                published_at_secs: now_secs,
                expires_at_secs,
                nonce,
                ip_addrs: &ip_addrs,
                relay_urls: &relay_urls,
            },
        );
        let signing_bytes = rendezvous_signing_payload(
            &RendezvousProofFields {
                version: RENDEZVOUS_ANNOUNCEMENT_VERSION,
                topic_tag,
                peer_id,
                published_at_secs: now_secs,
                expires_at_secs,
                nonce,
                ip_addrs: &ip_addrs,
                relay_urls: &relay_urls,
            },
            &topic_proof,
        );
        let signature =
            crate::capability::CapabilitySignature::from_iroh(secret_key.sign(&signing_bytes));
        let announcement = Self {
            version: RENDEZVOUS_ANNOUNCEMENT_VERSION,
            topic_tag: encode_hex(&topic_tag),
            peer_id,
            ip_addrs,
            relay_urls,
            published_at_secs: now_secs,
            expires_at_secs,
            nonce: encode_hex(&nonce),
            topic_proof: encode_hex(&topic_proof),
            signature,
        };
        let _ = announcement.serialized_byte_len()?;
        Ok(announcement)
    }

    /// Return the serialized JSON byte length of this announcement, failing closed if it
    /// exceeds [`MAX_RENDEZVOUS_ANNOUNCEMENT_BYTES`].
    pub(crate) fn serialized_byte_len(&self) -> crate::error::Result<usize> {
        let encoded = serde_json::to_vec(self).map_err(|error| {
            crate::error::Failure::Protocol(format!("encode rendezvous announcement: {error}"))
        })?;
        if encoded.len() > MAX_RENDEZVOUS_ANNOUNCEMENT_USIZE {
            return Err(crate::error::Failure::SizeLimitExceeded {
                actual_bytes: encoded.len() as u64,
                limit_bytes: MAX_RENDEZVOUS_ANNOUNCEMENT_BYTES,
            });
        }
        Ok(encoded.len())
    }

    /// Verify Ed25519 signature, structure, address bounds, and timestamp/TTL bounds
    /// without requiring possession of the raw `topic_key`.
    pub fn verify_structural(
        &self,
        now_secs: u64,
        max_ttl_secs: u64,
        max_clock_skew_secs: u64,
    ) -> crate::error::Result<VerifiedRendezvousPeer> {
        let _ = self.serialized_byte_len()?;
        if self.version != RENDEZVOUS_ANNOUNCEMENT_VERSION {
            return Err(crate::error::Failure::VerificationFailed(format!(
                "unsupported rendezvous announcement version {}",
                self.version
            )));
        }
        let topic_tag = decode_hex_exact::<TOPIC_TAG_BYTES>(&self.topic_tag, "topicTag")?;
        let topic_proof = decode_hex_exact::<TOPIC_PROOF_BYTES>(&self.topic_proof, "topicProof")?;
        let nonce = decode_hex_exact::<NONCE_BYTES>(&self.nonce, "nonce")?;
        if self.published_at_secs > now_secs.saturating_add(max_clock_skew_secs) {
            return Err(crate::error::Failure::VerificationFailed(format!(
                "rendezvous announcement timestamp {} exceeds future clock skew at {now_secs}",
                self.published_at_secs
            )));
        }
        if self.expires_at_secs <= self.published_at_secs {
            return Err(crate::error::Failure::VerificationFailed(
                "rendezvous announcement expires_at_secs must be after published_at_secs"
                    .to_owned(),
            ));
        }
        let ttl_secs = self.expires_at_secs.saturating_sub(self.published_at_secs);
        if ttl_secs > max_ttl_secs {
            return Err(crate::error::Failure::VerificationFailed(format!(
                "rendezvous announcement TTL {ttl_secs}s exceeds maximum {max_ttl_secs}s"
            )));
        }
        if now_secs > self.expires_at_secs.saturating_add(max_clock_skew_secs) {
            return Err(crate::error::Failure::VerificationFailed(format!(
                "rendezvous announcement expired at {} (now {now_secs})",
                self.expires_at_secs
            )));
        }
        let addr = validate_and_build_endpoint_addr(
            self.peer_id,
            &self.ip_addrs,
            &self.relay_urls,
            MAX_RENDEZVOUS_ADDRS_PER_PEER,
        )?;
        let fields = RendezvousProofFields {
            version: self.version,
            topic_tag,
            peer_id: self.peer_id,
            published_at_secs: self.published_at_secs,
            expires_at_secs: self.expires_at_secs,
            nonce,
            ip_addrs: &self.ip_addrs,
            relay_urls: &self.relay_urls,
        };
        let signing_bytes = rendezvous_signing_payload(&fields, &topic_proof);
        self.peer_id
            .verify(&signing_bytes, self.signature.as_iroh())
            .map_err(|_| {
                crate::error::Failure::VerificationFailed(
                    "rendezvous announcement Ed25519 signature verification failed".to_owned(),
                )
            })?;
        Ok(VerifiedRendezvousPeer {
            peer_id: self.peer_id,
            addr,
            published_at_secs: self.published_at_secs,
            expires_at_secs: self.expires_at_secs,
            nonce,
        })
    }

    /// Verify Ed25519 signature, timestamp/TTL bounds, AND constant-time `topic_key` MAC proof.
    pub fn verify_with_topic_key(
        &self,
        topic_key: &[u8; 32],
        now_secs: u64,
        max_ttl_secs: u64,
        max_clock_skew_secs: u64,
    ) -> crate::error::Result<VerifiedRendezvousPeer> {
        if is_all_zero_key(topic_key) {
            return Err(crate::error::Failure::InvalidConfig(
                "rendezvous topic_key must not be all zeros".to_owned(),
            ));
        }
        let verified = self.verify_structural(now_secs, max_ttl_secs, max_clock_skew_secs)?;
        let expected_tag = derive_rendezvous_topic_tag(topic_key);
        let actual_tag = decode_hex_exact::<TOPIC_TAG_BYTES>(&self.topic_tag, "topicTag")?;
        if blake3::Hash::from(actual_tag) != blake3::Hash::from(expected_tag) {
            return Err(crate::error::Failure::VerificationFailed(
                "rendezvous announcement topic tag does not match configured topic_key".to_owned(),
            ));
        }
        let actual_proof = decode_hex_exact::<TOPIC_PROOF_BYTES>(&self.topic_proof, "topicProof")?;
        let expected_proof = compute_topic_proof(
            topic_key,
            &RendezvousProofFields {
                version: self.version,
                topic_tag: actual_tag,
                peer_id: self.peer_id,
                published_at_secs: self.published_at_secs,
                expires_at_secs: self.expires_at_secs,
                nonce: verified.nonce,
                ip_addrs: &self.ip_addrs,
                relay_urls: &self.relay_urls,
            },
        );
        if blake3::Hash::from(actual_proof) != blake3::Hash::from(expected_proof) {
            return Err(crate::error::Failure::VerificationFailed(
                "rendezvous announcement topic proof MAC verification failed".to_owned(),
            ));
        }
        Ok(verified)
    }

    /// Verify against `config`, `allowlist`, `now_secs`, and `replay_guard`.
    pub fn verify_checked(
        &self,
        config: &PrivateRendezvousConfig,
        allowlist: &crate::trust::PeerAllowlist,
        now_secs: u64,
        replay_guard: &mut RendezvousReplayGuard,
    ) -> crate::error::Result<VerifiedRendezvousPeer> {
        config.validate()?;
        if !allowlist.is_allowed(self.peer_id) {
            return Err(crate::error::Failure::UnauthorizedPeer(
                self.peer_id.to_string(),
            ));
        }
        let verified = self.verify_with_topic_key(
            &config.topic_key,
            now_secs,
            MAX_RENDEZVOUS_TTL_SECS,
            config.max_clock_skew_secs,
        )?;
        replay_guard.check_and_record(&verified)?;
        Ok(verified)
    }

    /// Parse the announcement's 32-byte topic tag.
    pub fn parsed_topic_tag(&self) -> crate::error::Result<[u8; TOPIC_TAG_BYTES]> {
        decode_hex_exact::<TOPIC_TAG_BYTES>(&self.topic_tag, "topicTag")
    }
}

/// Single-round-trip wire request sent over [`RENDEZVOUS_ALPN`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum RendezvousRequest {
    /// Atomically announce this peer and query active peers on the same private topic.
    AnnounceAndQuery {
        announcement: Box<RendezvousAnnouncement>,
        max_peers: u64,
    },
}

/// Wire response returned by [`RendezvousServer`] over [`RENDEZVOUS_ALPN`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum RendezvousResponse {
    /// Active peers registered under the matching private topic tag.
    Peers {
        peers: Vec<RendezvousAnnouncement>,
        server_time_secs: u64,
    },
    /// Announcement or query was rejected fail-closed.
    Rejected { reason: String },
}

/// Replay and timestamp-rollback guard for [`RendezvousAnnouncement`]s.
#[derive(Clone, Debug)]
pub struct RendezvousReplayGuard {
    inner: BoundedReplayGuard,
}

impl Default for RendezvousReplayGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl RendezvousReplayGuard {
    /// Construct an empty bounded replay guard.
    pub fn new() -> Self {
        Self {
            inner: BoundedReplayGuard::new(MAX_RENDEZVOUS_REPLAY_USIZE),
        }
    }

    /// Reject replayed nonces or rolled-back timestamps and record `verified`.
    pub fn check_and_record(
        &mut self,
        verified: &VerifiedRendezvousPeer,
    ) -> crate::error::Result<()> {
        self.inner
            .check_and_record(verified.peer_id, verified.nonce, verified.published_at_secs)
    }

    /// Atomically accept a fresh announcement or idempotent poll of the latest nonce,
    /// rejecting older nonces and timestamp rollbacks.
    pub(crate) fn check_and_record_poll(
        &mut self,
        verified: &VerifiedRendezvousPeer,
    ) -> crate::error::Result<()> {
        self.inner.check_and_record_with_mode(
            verified.peer_id,
            verified.nonce,
            verified.published_at_secs,
            ReplayCheckMode::AllowIdempotentLatest,
        )
    }

    /// Return whether `(peer_id, nonce)` was already accepted.
    pub fn has_seen(&self, peer_id: iroh::EndpointId, nonce: [u8; NONCE_BYTES]) -> bool {
        self.inner.contains_nonce(peer_id, nonce)
    }

    /// Return the count of tracked nonces.
    pub fn len_u64(&self) -> u64 {
        self.inner.len_u64()
    }

    /// Return the count of tracked peers (bounded by cache capacity).
    pub fn peer_count_u64(&self) -> u64 {
        self.inner.peer_count_u64()
    }
}

/// Thread-safe shared [`RendezvousReplayGuard`].
#[derive(Clone, Debug, Default)]
pub struct SharedRendezvousReplayGuard {
    inner: std::sync::Arc<std::sync::Mutex<RendezvousReplayGuard>>,
}

impl SharedRendezvousReplayGuard {
    /// Construct a fresh shared replay guard.
    pub fn new() -> Self {
        Self {
            inner: std::sync::Arc::new(std::sync::Mutex::new(RendezvousReplayGuard::new())),
        }
    }

    /// Check and record `verified`, failing closed on replay or rollback.
    pub fn check_and_record(&self, verified: &VerifiedRendezvousPeer) -> crate::error::Result<()> {
        let mut guard = self.inner.lock().map_err(|_| {
            crate::error::Failure::Protocol("rendezvous replay guard lock poisoned".to_owned())
        })?;
        guard.check_and_record(verified)
    }

    /// Atomically check and record a polled peer announcement under a single lock acquisition.
    pub(crate) fn check_and_record_poll(
        &self,
        verified: &VerifiedRendezvousPeer,
    ) -> crate::error::Result<()> {
        let mut guard = self.inner.lock().map_err(|_| {
            crate::error::Failure::Protocol("rendezvous replay guard lock poisoned".to_owned())
        })?;
        guard.check_and_record_poll(verified)
    }

    /// Return whether `(peer_id, nonce)` was already seen.
    pub fn has_seen(&self, peer_id: iroh::EndpointId, nonce: [u8; NONCE_BYTES]) -> bool {
        self.inner
            .lock()
            .map(|guard| guard.has_seen(peer_id, nonce))
            .unwrap_or(false)
    }
}

/// Configuration for hosting a private [`RendezvousServer`].
#[derive(Clone)]
pub struct RendezvousServerConfig {
    pub secret_key: iroh::SecretKey,
    pub clock: std::sync::Arc<dyn mneme_store::Clock>,
    pub bind_addrs: Vec<std::net::SocketAddr>,
    pub relay: crate::protocol::RelayPreference,
    /// Optional explicit set of permitted 32-byte `topic_key`s.
    ///
    /// When non-empty, the server cryptographically verifies every request's
    /// `topic_proof` MAC and rejects unknown or mismatched topics fail-closed.
    pub allowed_topic_keys: Vec<[u8; 32]>,
    /// Optional server-side peer allowlist restricting who may register or query.
    pub allowlist: Option<crate::trust::SharedAllowlist>,
    pub max_clock_skew_secs: u64,
    pub max_ttl_secs: u64,
    pub max_peers_per_response: u64,
}

impl Drop for RendezvousServerConfig {
    fn drop(&mut self) {
        for key in &mut self.allowed_topic_keys {
            wipe_key_bytes(key);
        }
    }
}

impl std::fmt::Debug for RendezvousServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RendezvousServerConfig")
            .field("server_id", &self.secret_key.public())
            .field("bind_addrs", &self.bind_addrs)
            .field("relay", &self.relay)
            .field("allowed_topic_keys_count", &self.allowed_topic_keys.len())
            .field("has_allowlist", &self.allowlist.is_some())
            .field("max_clock_skew_secs", &self.max_clock_skew_secs)
            .field("max_ttl_secs", &self.max_ttl_secs)
            .field("max_peers_per_response", &self.max_peers_per_response)
            .finish()
    }
}

impl RendezvousServerConfig {
    /// Construct a [`RendezvousServerConfig`] with safe defaults (loopback-ready, no relays).
    pub fn new(
        secret_key: iroh::SecretKey,
        clock: std::sync::Arc<dyn mneme_store::Clock>,
        bind_addrs: Vec<std::net::SocketAddr>,
    ) -> Self {
        Self {
            secret_key,
            clock,
            bind_addrs,
            relay: crate::protocol::RelayPreference::Disabled,
            allowed_topic_keys: Vec::new(),
            allowlist: None,
            max_clock_skew_secs: DEFAULT_RENDEZVOUS_CLOCK_SKEW_SECS,
            max_ttl_secs: MAX_RENDEZVOUS_TTL_SECS,
            max_peers_per_response: MAX_RENDEZVOUS_PEERS_PER_RESPONSE,
        }
    }

    /// Restrict the server to the given secret 32-byte `topic_key`s.
    pub fn with_allowed_topic_keys(
        mut self,
        keys: impl IntoIterator<Item = [u8; 32]>,
    ) -> crate::error::Result<Self> {
        self.allowed_topic_keys = keys.into_iter().collect();
        self.validate()?;
        Ok(self)
    }

    /// Restrict the server to peers enrolled in `allowlist`.
    pub fn with_allowlist(mut self, allowlist: crate::trust::SharedAllowlist) -> Self {
        self.allowlist = Some(allowlist);
        self
    }

    /// Configure the relay preference for the server's endpoint.
    pub fn with_relay(mut self, relay: crate::protocol::RelayPreference) -> Self {
        self.relay = relay;
        self
    }

    /// Override the maximum accepted announcement TTL (seconds).
    pub fn with_max_ttl_secs(mut self, max_ttl_secs: u64) -> crate::error::Result<Self> {
        self.max_ttl_secs = max_ttl_secs;
        self.validate()?;
        Ok(self)
    }

    /// Override the maximum tolerated clock skew (seconds).
    pub fn with_max_clock_skew_secs(
        mut self,
        max_clock_skew_secs: u64,
    ) -> crate::error::Result<Self> {
        self.max_clock_skew_secs = max_clock_skew_secs;
        self.validate()?;
        Ok(self)
    }

    /// Override the maximum peers returned per response.
    pub fn with_max_peers_per_response(
        mut self,
        max_peers_per_response: u64,
    ) -> crate::error::Result<Self> {
        self.max_peers_per_response = max_peers_per_response;
        self.validate()?;
        Ok(self)
    }

    /// Validate server configuration fail-closed.
    ///
    /// Requires at least one explicit authentication boundary (`allowed_topic_keys` or
    /// `allowlist`) so a rendezvous server never runs open and unauthenticated by default.
    pub fn validate(&self) -> crate::error::Result<()> {
        if self.allowed_topic_keys.is_empty() && self.allowlist.is_none() {
            return Err(crate::error::Failure::InvalidConfig(
                "rendezvous server requires at least one allowed_topic_key or an explicit allowlist"
                    .to_owned(),
            ));
        }
        if (self.allowed_topic_keys.len() as u64) > MAX_RENDEZVOUS_TOPICS {
            return Err(crate::error::Failure::InvalidConfig(format!(
                "allowed_topic_keys count {} exceeds maximum {}",
                self.allowed_topic_keys.len(),
                MAX_RENDEZVOUS_TOPICS
            )));
        }
        for (index, key) in self.allowed_topic_keys.iter().enumerate() {
            if is_all_zero_key(key) {
                return Err(crate::error::Failure::InvalidConfig(format!(
                    "rendezvous server allowed_topic_keys[{index}] must not be all zeros"
                )));
            }
        }
        if self.max_ttl_secs < MIN_RENDEZVOUS_TTL_SECS
            || self.max_ttl_secs > MAX_RENDEZVOUS_TTL_SECS
        {
            return Err(crate::error::Failure::InvalidConfig(format!(
                "rendezvous server max_ttl_secs {} must be in {}..={}",
                self.max_ttl_secs, MIN_RENDEZVOUS_TTL_SECS, MAX_RENDEZVOUS_TTL_SECS
            )));
        }
        if self.max_clock_skew_secs > MAX_RENDEZVOUS_CLOCK_SKEW_SECS {
            return Err(crate::error::Failure::InvalidConfig(format!(
                "rendezvous server max_clock_skew_secs {} exceeds maximum {}",
                self.max_clock_skew_secs, MAX_RENDEZVOUS_CLOCK_SKEW_SECS
            )));
        }
        if self.max_peers_per_response == 0
            || self.max_peers_per_response > MAX_RENDEZVOUS_PEERS_PER_RESPONSE
        {
            return Err(crate::error::Failure::InvalidConfig(format!(
                "rendezvous server max_peers_per_response {} must be in 1..={}",
                self.max_peers_per_response, MAX_RENDEZVOUS_PEERS_PER_RESPONSE
            )));
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct StoredRendezvousPeer {
    announcement: RendezvousAnnouncement,
    encoded_bytes: usize,
    expires_at_secs: u64,
}

#[derive(Debug)]
struct RendezvousDirectory {
    topics: std::collections::BTreeMap<
        [u8; TOPIC_TAG_BYTES],
        std::collections::BTreeMap<iroh::EndpointId, StoredRendezvousPeer>,
    >,
    replay: RendezvousReplayGuard,
}

impl RendezvousDirectory {
    fn new() -> Self {
        Self {
            topics: std::collections::BTreeMap::new(),
            replay: RendezvousReplayGuard::new(),
        }
    }

    fn prune_expired(&mut self, now_secs: u64, skew_secs: u64) {
        self.topics.retain(|_, peers| {
            peers.retain(|_, entry| now_secs <= entry.expires_at_secs.saturating_add(skew_secs));
            !peers.is_empty()
        });
    }
}

/// [`iroh::protocol::ProtocolHandler`] implementing [`RENDEZVOUS_ALPN`].
///
/// Can be hosted by [`RendezvousServer`] or invoked synchronously via
/// [`Self::handle_request`] in deterministic simulation tests.
#[derive(Clone)]
pub struct RendezvousProtocolHandler {
    clock: std::sync::Arc<dyn mneme_store::Clock>,
    allowed_topics: std::collections::BTreeMap<[u8; TOPIC_TAG_BYTES], [u8; 32]>,
    allowlist: Option<crate::trust::SharedAllowlist>,
    max_clock_skew_secs: u64,
    max_ttl_secs: u64,
    max_peers_per_response: u64,
    directory: std::sync::Arc<std::sync::Mutex<RendezvousDirectory>>,
    connection_limit: std::sync::Arc<tokio::sync::Semaphore>,
}

impl Drop for RendezvousProtocolHandler {
    fn drop(&mut self) {
        for key in self.allowed_topics.values_mut() {
            wipe_key_bytes(key);
        }
    }
}

impl std::fmt::Debug for RendezvousProtocolHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RendezvousProtocolHandler")
            .field("allowed_topics_count", &self.allowed_topics.len())
            .field("has_allowlist", &self.allowlist.is_some())
            .field("max_peers_per_response", &self.max_peers_per_response)
            .finish()
    }
}

impl RendezvousProtocolHandler {
    /// Construct a validated [`RendezvousProtocolHandler`] from `config`.
    pub fn from_config(config: &RendezvousServerConfig) -> crate::error::Result<Self> {
        config.validate()?;
        let mut allowed_topics = std::collections::BTreeMap::new();
        for &key in &config.allowed_topic_keys {
            allowed_topics.insert(derive_rendezvous_topic_tag(&key), key);
        }
        Ok(Self {
            clock: std::sync::Arc::clone(&config.clock),
            allowed_topics,
            allowlist: config.allowlist.clone(),
            max_clock_skew_secs: config.max_clock_skew_secs,
            max_ttl_secs: config.max_ttl_secs,
            max_peers_per_response: config.max_peers_per_response,
            directory: std::sync::Arc::new(std::sync::Mutex::new(RendezvousDirectory::new())),
            connection_limit: std::sync::Arc::new(tokio::sync::Semaphore::new(
                MAX_CONCURRENT_RENDEZVOUS_CONNS,
            )),
        })
    }

    /// Return the current count of non-expired peers stored for `topic_key`.
    pub fn active_peer_count(&self, topic_key: &[u8; 32]) -> crate::error::Result<u64> {
        let now_secs = crate::capability::timestamp_to_epoch_secs(self.clock.now())?;
        let tag = derive_rendezvous_topic_tag(topic_key);
        let mut guard = self.directory.lock().map_err(|_| {
            crate::error::Failure::Protocol("rendezvous directory lock poisoned".to_owned())
        })?;
        guard.prune_expired(now_secs, self.max_clock_skew_secs);
        Ok(guard.topics.get(&tag).map_or(0, |peers| peers.len() as u64))
    }

    /// Process one [`RendezvousRequest`] authenticated as `remote`.
    pub fn handle_request(
        &self,
        remote: iroh::EndpointId,
        request: &RendezvousRequest,
    ) -> RendezvousResponse {
        let now_secs = match crate::capability::timestamp_to_epoch_secs(self.clock.now()) {
            Ok(secs) => secs,
            Err(error) => {
                return RendezvousResponse::Rejected {
                    reason: format!("rendezvous server clock unavailable: {error}"),
                };
            }
        };
        if let Some(allowlist) = &self.allowlist
            && !allowlist.is_allowed(remote)
        {
            return RendezvousResponse::Rejected {
                reason: format!("peer {remote} is not in the rendezvous server allowlist"),
            };
        }
        match request {
            RendezvousRequest::AnnounceAndQuery {
                announcement,
                max_peers,
            } => self.handle_announce_and_query(remote, announcement, *max_peers, now_secs),
        }
    }

    fn handle_announce_and_query(
        &self,
        remote: iroh::EndpointId,
        announcement: &RendezvousAnnouncement,
        requested_max_peers: u64,
        now_secs: u64,
    ) -> RendezvousResponse {
        if announcement.peer_id != remote {
            return RendezvousResponse::Rejected {
                reason: format!(
                    "announcement peer_id {} does not match authenticated QUIC identity {remote}",
                    announcement.peer_id
                ),
            };
        }
        let topic_tag = match announcement.parsed_topic_tag() {
            Ok(tag) => tag,
            Err(error) => {
                return RendezvousResponse::Rejected {
                    reason: error.to_string(),
                };
            }
        };
        let encoded_bytes = match announcement.serialized_byte_len() {
            Ok(len) => len,
            Err(error) => {
                return RendezvousResponse::Rejected {
                    reason: error.to_string(),
                };
            }
        };
        let verified = if self.allowed_topics.is_empty() {
            announcement.verify_structural(now_secs, self.max_ttl_secs, self.max_clock_skew_secs)
        } else {
            let Some(topic_key) = self.allowed_topics.get(&topic_tag) else {
                return RendezvousResponse::Rejected {
                    reason: "unknown or unauthorized rendezvous topic".to_owned(),
                };
            };
            announcement.verify_with_topic_key(
                topic_key,
                now_secs,
                self.max_ttl_secs,
                self.max_clock_skew_secs,
            )
        };
        let verified = match verified {
            Ok(verified) => verified,
            Err(error) => {
                return RendezvousResponse::Rejected {
                    reason: error.to_string(),
                };
            }
        };

        let effective_limit_u64 = requested_max_peers
            .min(self.max_peers_per_response)
            .min(MAX_RENDEZVOUS_PEERS_PER_RESPONSE);
        let Ok(effective_limit) = usize::try_from(effective_limit_u64) else {
            return RendezvousResponse::Rejected {
                reason: "invalid max_peers bound".to_owned(),
            };
        };

        let Ok(mut guard) = self.directory.lock() else {
            return RendezvousResponse::Rejected {
                reason: "rendezvous directory unavailable".to_owned(),
            };
        };
        guard.prune_expired(now_secs, self.max_clock_skew_secs);
        // Check admission/topic capacity BEFORE mutating the replay cache so rejected
        // requests cannot pollute replay tracking or evict active peers' state.
        if !guard.topics.contains_key(&topic_tag)
            && guard.topics.len() >= MAX_RENDEZVOUS_TOPICS_USIZE
        {
            return RendezvousResponse::Rejected {
                reason: "rendezvous server topic capacity reached".to_owned(),
            };
        }
        if let Err(error) = guard.replay.check_and_record(&verified) {
            return RendezvousResponse::Rejected {
                reason: error.to_string(),
            };
        }
        let bucket = guard.topics.entry(topic_tag).or_default();
        if !bucket.contains_key(&remote)
            && bucket.len() >= MAX_RENDEZVOUS_PEERS_PER_TOPIC_USIZE
            && let Some(soonest_peer) = bucket
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at_secs)
                .map(|(peer, _)| *peer)
        {
            bucket.remove(&soonest_peer);
        }
        bucket.insert(
            remote,
            StoredRendezvousPeer {
                announcement: announcement.clone(),
                encoded_bytes,
                expires_at_secs: verified.expires_at_secs,
            },
        );
        let mut peers = Vec::with_capacity(effective_limit.min(bucket.len()));
        let mut budget_used = RENDEZVOUS_RESPONSE_ENVELOPE_OVERHEAD;
        for (peer_id, entry) in bucket.iter() {
            if *peer_id == remote {
                continue;
            }
            if peers.len() >= effective_limit {
                break;
            }
            let item_cost = entry
                .encoded_bytes
                .saturating_add(RENDEZVOUS_RESPONSE_ITEM_SEPARATOR_BYTES);
            if budget_used.saturating_add(item_cost) > MAX_RENDEZVOUS_RESPONSE_BUDGET_USIZE {
                break;
            }
            budget_used = budget_used.saturating_add(item_cost);
            peers.push(entry.announcement.clone());
        }
        RendezvousResponse::Peers {
            peers,
            server_time_secs: now_secs,
        }
    }
}

impl iroh::protocol::ProtocolHandler for RendezvousProtocolHandler {
    async fn accept(
        &self,
        connection: iroh::endpoint::Connection,
    ) -> std::result::Result<(), iroh::protocol::AcceptError> {
        let remote = connection.remote_id();
        if let Some(allowlist) = &self.allowlist
            && !allowlist.is_allowed(remote)
        {
            connection.close(
                iroh::endpoint::VarInt::from_u32(RENDEZVOUS_UNAUTHORIZED_CLOSE_CODE),
                b"peer not allowlisted",
            );
            return Err(iroh::protocol::AcceptError::from_err(
                crate::error::Failure::UnauthorizedPeer(remote.to_string()),
            ));
        }
        let Ok(_permit) = std::sync::Arc::clone(&self.connection_limit).try_acquire_owned() else {
            connection.close(
                iroh::endpoint::VarInt::from_u32(RENDEZVOUS_RATE_LIMITED_CLOSE_CODE),
                b"rendezvous connection capacity exceeded",
            );
            return Err(iroh::protocol::AcceptError::from_err(
                crate::error::Failure::Transport(
                    "rendezvous connection capacity exceeded".to_owned(),
                ),
            ));
        };
        let timeout = std::time::Duration::from_secs(DEFAULT_RENDEZVOUS_TIMEOUT_SECS);
        let (mut send, mut recv) = tokio::time::timeout(timeout, connection.accept_bi())
            .await
            .map_err(|_| {
                iroh::protocol::AcceptError::from_err(crate::error::Failure::Transport(
                    "rendezvous accept stream timeout".to_owned(),
                ))
            })?
            .map_err(iroh::protocol::AcceptError::from_err)?;
        let request_bytes =
            tokio::time::timeout(timeout, recv.read_to_end(MAX_RENDEZVOUS_MESSAGE_USIZE))
                .await
                .map_err(|_| {
                    iroh::protocol::AcceptError::from_err(crate::error::Failure::Transport(
                        "rendezvous read timeout".to_owned(),
                    ))
                })?
                .map_err(iroh::protocol::AcceptError::from_err)?;
        let response = match serde_json::from_slice::<RendezvousRequest>(&request_bytes) {
            Ok(req) => self.handle_request(remote, &req),
            Err(error) => RendezvousResponse::Rejected {
                reason: format!("invalid rendezvous request: {error}"),
            },
        };
        let encoded =
            serde_json::to_vec(&response).map_err(iroh::protocol::AcceptError::from_err)?;
        if encoded.len() > MAX_RENDEZVOUS_MESSAGE_USIZE {
            return Err(iroh::protocol::AcceptError::from_err(
                crate::error::Failure::SizeLimitExceeded {
                    actual_bytes: encoded.len() as u64,
                    limit_bytes: MAX_RENDEZVOUS_MESSAGE_BYTES,
                },
            ));
        }
        tokio::time::timeout(timeout, send.write_all(&encoded))
            .await
            .map_err(|_| {
                iroh::protocol::AcceptError::from_err(crate::error::Failure::Transport(
                    "rendezvous write timeout".to_owned(),
                ))
            })?
            .map_err(iroh::protocol::AcceptError::from_err)?;
        send.finish()
            .map_err(iroh::protocol::AcceptError::from_err)?;
        let _stopped = tokio::time::timeout(
            std::time::Duration::from_millis(RENDEZVOUS_CLOSE_WAIT_MS),
            send.stopped(),
        )
        .await
        .is_ok();
        Ok(())
    }
}

/// Self-hosted private topic rendezvous service running over a confined Iroh endpoint.
///
/// Always binds with zero ambient mDNS, zero Mainline DHT, and zero n0 DNS lookups.
pub struct RendezvousServer {
    endpoint: iroh::Endpoint,
    router: iroh::protocol::Router,
    handler: RendezvousProtocolHandler,
}

impl std::fmt::Debug for RendezvousServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RendezvousServer")
            .field("node_id", &self.endpoint.id())
            .finish()
    }
}

impl RendezvousServer {
    /// Bind and start a self-hosted [`RendezvousServer`] accepting [`RENDEZVOUS_ALPN`].
    pub async fn bind(config: RendezvousServerConfig) -> crate::error::Result<Self> {
        let handler = RendezvousProtocolHandler::from_config(&config)?;
        let memory_lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let mut builder = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
            .secret_key(config.secret_key.clone())
            .relay_mode(config.relay.clone().into_iroh())
            .address_lookup(memory_lookup);
        if matches!(
            config.relay,
            crate::protocol::RelayPreference::Disabled
                | crate::protocol::RelayPreference::PrivateOnly(_)
        ) {
            let mut net_report = iroh::NetReportConfig::minimal();
            if config.relay.private_allowlist().is_some() {
                net_report.https_probes = true;
            }
            let resolver = iroh::dns::DnsResolver::builder()
                .with_system_defaults()
                .disable_fallback()
                .build();
            builder = builder
                .net_report_config(net_report)
                .portmapper_config(iroh::endpoint::PortmapperConfig::Disabled)
                .dns_resolver(resolver);
        }
        for addr in &config.bind_addrs {
            builder = builder.bind_addr(*addr).map_err(|error| {
                crate::error::Failure::InvalidConfig(format!(
                    "invalid rendezvous bind addr: {error}"
                ))
            })?;
        }
        let endpoint = builder.bind().await.map_err(|error| {
            crate::error::Failure::Transport(format!("rendezvous endpoint bind: {error}"))
        })?;
        let router = iroh::protocol::Router::builder(endpoint.clone())
            .accept(RENDEZVOUS_ALPN, handler.clone())
            .spawn();
        Ok(Self {
            endpoint,
            router,
            handler,
        })
    }

    /// Return the server's Ed25519 identity.
    pub fn node_id(&self) -> iroh::EndpointId {
        self.endpoint.id()
    }

    /// Return the server's current endpoint address for client configuration.
    pub fn addr(&self) -> iroh::EndpointAddr {
        self.endpoint.addr()
    }

    /// Access the underlying protocol handler.
    pub const fn handler(&self) -> &RendezvousProtocolHandler {
        &self.handler
    }

    /// Return the count of non-expired peers registered for `topic_key`.
    pub fn active_peer_count(&self, topic_key: &[u8; 32]) -> crate::error::Result<u64> {
        self.handler.active_peer_count(topic_key)
    }

    /// Gracefully shut down the rendezvous router and endpoint.
    pub async fn shutdown(self) -> crate::error::Result<()> {
        self.router.shutdown().await.map_err(|error| {
            crate::error::Failure::Transport(format!("rendezvous server shutdown: {error}"))
        })
    }
}

/// Client for single-round-trip `AnnounceAndQuery` exchanges over [`RENDEZVOUS_ALPN`].
#[derive(Clone, Debug, Default)]
pub struct RendezvousClient;

impl RendezvousClient {
    /// Send a raw [`RendezvousRequest`] over `endpoint` to `server` with `timeout`.
    pub async fn send_raw_request_on_endpoint(
        endpoint: &iroh::Endpoint,
        server: &iroh::EndpointAddr,
        request: &RendezvousRequest,
        timeout: std::time::Duration,
    ) -> crate::error::Result<RendezvousResponse> {
        let encoded = serde_json::to_vec(request).map_err(|error| {
            crate::error::Failure::Protocol(format!("encode rendezvous request: {error}"))
        })?;
        if encoded.len() > MAX_RENDEZVOUS_MESSAGE_USIZE {
            return Err(crate::error::Failure::SizeLimitExceeded {
                actual_bytes: encoded.len() as u64,
                limit_bytes: MAX_RENDEZVOUS_MESSAGE_BYTES,
            });
        }
        let conn = tokio::time::timeout(timeout, endpoint.connect(server.clone(), RENDEZVOUS_ALPN))
            .await
            .map_err(|_| {
                crate::error::Failure::Transport(format!(
                    "rendezvous server {} timed out during connect",
                    server.id
                ))
            })?
            .map_err(|error| {
                crate::error::Failure::Transport(format!(
                    "connect to rendezvous server {}: {error}",
                    server.id
                ))
            })?;
        let outcome = tokio::time::timeout(timeout, async {
            let (mut send, mut recv) = conn.open_bi().await.map_err(|error| {
                crate::error::Failure::Transport(format!("open rendezvous stream: {error}"))
            })?;
            send.write_all(&encoded).await.map_err(|error| {
                crate::error::Failure::Transport(format!("write rendezvous request: {error}"))
            })?;
            send.finish().map_err(|error| {
                crate::error::Failure::Transport(format!("finish rendezvous write: {error}"))
            })?;
            let response_bytes = recv
                .read_to_end(MAX_RENDEZVOUS_MESSAGE_USIZE)
                .await
                .map_err(|error| {
                    crate::error::Failure::Transport(format!("read rendezvous response: {error}"))
                })?;
            serde_json::from_slice::<RendezvousResponse>(&response_bytes).map_err(|error| {
                crate::error::Failure::Protocol(format!("decode rendezvous response: {error}"))
            })
        })
        .await;
        conn.close(0_u32.into(), b"done");
        outcome.map_err(|_| {
            crate::error::Failure::Transport(format!(
                "rendezvous round-trip with {} timed out",
                server.id
            ))
        })?
    }

    /// Perform one authenticated `AnnounceAndQuery` round trip against `server`,
    /// returning only peers that verify under `config.topic_key` AND are enrolled in `allowlist`.
    pub async fn announce_and_query_on_endpoint(
        endpoint: &iroh::Endpoint,
        server: &iroh::EndpointAddr,
        config: &PrivateRendezvousConfig,
        announcement: RendezvousAnnouncement,
        allowlist: &crate::trust::PeerAllowlist,
        now_secs: u64,
    ) -> crate::error::Result<Vec<VerifiedRendezvousPeer>> {
        Self::announce_and_query_with_replay_on_endpoint(
            endpoint,
            server,
            config,
            announcement,
            allowlist,
            None,
            now_secs,
        )
        .await
    }

    /// Perform one authenticated `AnnounceAndQuery` round trip enforcing optional
    /// client-side replay/timestamp-rollback protection via `replay_guard`.
    pub(crate) async fn announce_and_query_with_replay_on_endpoint(
        endpoint: &iroh::Endpoint,
        server: &iroh::EndpointAddr,
        config: &PrivateRendezvousConfig,
        announcement: RendezvousAnnouncement,
        allowlist: &crate::trust::PeerAllowlist,
        replay_guard: Option<&SharedRendezvousReplayGuard>,
        now_secs: u64,
    ) -> crate::error::Result<Vec<VerifiedRendezvousPeer>> {
        config.validate()?;
        let local_id = announcement.peer_id;
        let timeout = std::time::Duration::from_secs(config.request_timeout_secs);
        let request = RendezvousRequest::AnnounceAndQuery {
            announcement: Box::new(announcement),
            max_peers: config.max_peers_per_query,
        };
        let response =
            Self::send_raw_request_on_endpoint(endpoint, server, &request, timeout).await?;
        filter_verified_response(
            local_id,
            config,
            allowlist,
            replay_guard,
            now_secs,
            response,
        )
    }
}

/// Verify, allowlist-filter, and replay/rollback-check peers returned in a [`RendezvousResponse`].
///
/// Invalid, forged, expired, or rolled-back per-peer announcements are skipped and logged
/// so a single poisoned entry cannot abort discovery of healthy allowlisted peers.
pub(crate) fn filter_verified_response(
    local_id: iroh::EndpointId,
    config: &PrivateRendezvousConfig,
    allowlist: &crate::trust::PeerAllowlist,
    replay_guard: Option<&SharedRendezvousReplayGuard>,
    now_secs: u64,
    response: RendezvousResponse,
) -> crate::error::Result<Vec<VerifiedRendezvousPeer>> {
    let raw_peers = match response {
        RendezvousResponse::Peers { peers, .. } => peers,
        RendezvousResponse::Rejected { reason } => {
            return Err(crate::error::Failure::VerificationFailed(format!(
                "rendezvous server rejected request: {reason}"
            )));
        }
    };
    let peer_limit = config
        .max_peers_per_query
        .min(MAX_RENDEZVOUS_PEERS_PER_RESPONSE);
    if (raw_peers.len() as u64) > peer_limit {
        return Err(crate::error::Failure::SizeLimitExceeded {
            actual_bytes: raw_peers.len() as u64,
            limit_bytes: peer_limit,
        });
    }
    let mut verified_peers = Vec::with_capacity(raw_peers.len());
    let mut seen_ids = std::collections::BTreeSet::new();
    for peer_ann in raw_peers {
        if peer_ann.peer_id == local_id {
            continue;
        }
        if !allowlist.is_allowed(peer_ann.peer_id) {
            tracing::debug!(
                peer = %peer_ann.peer_id,
                "ignoring rendezvous peer not enrolled in PeerAllowlist"
            );
            continue;
        }
        let verified = match peer_ann.verify_with_topic_key(
            &config.topic_key,
            now_secs,
            MAX_RENDEZVOUS_TTL_SECS,
            config.max_clock_skew_secs,
        ) {
            Ok(verified) => verified,
            Err(error) => {
                tracing::warn!(
                    peer = %peer_ann.peer_id,
                    %error,
                    "ignoring invalid rendezvous peer announcement"
                );
                continue;
            }
        };
        if let Some(guard) = replay_guard
            && let Err(error) = guard.check_and_record_poll(&verified)
        {
            tracing::warn!(
                peer = %verified.peer_id,
                %error,
                "ignoring replayed or rolled-back rendezvous peer announcement"
            );
            continue;
        }
        if seen_ids.insert(verified.peer_id) {
            verified_peers.push(verified);
        }
    }
    Ok(verified_peers)
}

struct RendezvousProofFields<'a> {
    version: u8,
    topic_tag: [u8; TOPIC_TAG_BYTES],
    peer_id: iroh::EndpointId,
    published_at_secs: u64,
    expires_at_secs: u64,
    nonce: [u8; NONCE_BYTES],
    ip_addrs: &'a [std::net::SocketAddr],
    relay_urls: &'a [iroh::RelayUrl],
}

fn append_proof_fields(out: &mut Vec<u8>, fields: &RendezvousProofFields<'_>) {
    out.push(fields.version);
    out.extend_from_slice(&fields.topic_tag);
    out.extend_from_slice(fields.peer_id.as_bytes());
    out.extend_from_slice(&fields.published_at_secs.to_be_bytes());
    out.extend_from_slice(&fields.expires_at_secs.to_be_bytes());
    out.extend_from_slice(&fields.nonce);
    append_canonical_addrs(out, fields.ip_addrs, fields.relay_urls);
}

fn compute_topic_proof(
    topic_key: &[u8; 32],
    fields: &RendezvousProofFields<'_>,
) -> [u8; TOPIC_PROOF_BYTES] {
    let mut msg = Vec::new();
    msg.extend_from_slice(RENDEZVOUS_TOPIC_PROOF_DOMAIN);
    append_proof_fields(&mut msg, fields);
    let mut hasher = blake3::Hasher::new_keyed(topic_key);
    hasher.update(&msg);
    *hasher.finalize().as_bytes()
}

fn rendezvous_signing_payload(
    fields: &RendezvousProofFields<'_>,
    topic_proof: &[u8; TOPIC_PROOF_BYTES],
) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(RENDEZVOUS_SIG_DOMAIN);
    append_proof_fields(&mut msg, fields);
    msg.extend_from_slice(topic_proof);
    msg
}
