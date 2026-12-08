//! Tor-style time-epoch rotating blinded DHT discovery.
//!
//! Peers sharing a secret 32-byte `namespace_key` publish encrypted,
//! Ed25519-signed [`BlindedAnnouncement`] envelopes under deterministic,
//! epoch-rotating lookup keys derived via [`derive_blinded_slot_key`].
//! Neither a peer's stable [`iroh::EndpointId`] nor its socket/relay addresses
//! are ever emitted in plaintext into the lookup slot.

use super::{
    BoundedReplayGuard, ReplayCheckMode, append_canonical_addrs, canonical_endpoint_addrs,
    decode_hex_exact, decode_hex_vec, encode_hex, generate_random_bytes, is_all_zero_key,
    validate_and_build_endpoint_addr, wipe_key_bytes,
};

/// Wire format version for [`BlindedAnnouncement`].
pub const BLINDED_ANNOUNCEMENT_VERSION: u8 = 1;
/// Default blinded epoch duration in seconds (1 hour).
pub const DEFAULT_BLINDED_EPOCH_SECS: u64 = 3_600;
/// Minimum permitted blinded epoch duration in seconds (1 minute).
pub const MIN_BLINDED_EPOCH_SECS: u64 = 60;
/// Maximum permitted blinded epoch duration in seconds (24 hours).
pub const MAX_BLINDED_EPOCH_SECS: u64 = 86_400;
/// Default blinded announcement TTL in seconds (15 minutes).
pub const DEFAULT_BLINDED_TTL_SECS: u64 = 900;
/// Minimum permitted blinded announcement TTL in seconds.
pub const MIN_BLINDED_TTL_SECS: u64 = 30;
/// Maximum permitted blinded announcement TTL in seconds (24 hours).
pub const MAX_BLINDED_TTL_SECS: u64 = 86_400;
/// Maximum permitted ratio `announcement_ttl_secs / epoch_secs` (bounds lookup epoch fanout).
pub const MAX_BLINDED_TTL_TO_EPOCH_RATIO: u64 = 8;
/// Default tolerated clock skew for blinded announcements in seconds.
pub const DEFAULT_BLINDED_CLOCK_SKEW_SECS: u64 = 120;
/// Maximum permitted clock skew for blinded announcements in seconds.
pub const MAX_BLINDED_CLOCK_SKEW_SECS: u64 = 600;
/// Default maximum peers resolved in a single blinded discovery sweep.
pub const DEFAULT_BLINDED_MAX_PEERS_PER_QUERY: u64 = 64;
/// Maximum permitted peer count per blinded discovery sweep (bounds work/amplification).
pub const MAX_BLINDED_PEERS_PER_QUERY: u64 = 256;
/// Maximum encoded byte length of one [`BlindedAnnouncement`] envelope (8 KiB).
pub const MAX_BLINDED_ENVELOPE_BYTES: u64 = 8_192;
/// Maximum transport addresses carried in one blinded announcement.
pub const MAX_BLINDED_ADDRS_PER_ANNOUNCEMENT: u64 = 16;
/// Maximum slots retained in one [`InMemoryBlindedStore`].
pub const MAX_BLINDED_STORE_ENTRIES: u64 = 4_096;
/// Maximum nonces tracked by one [`BlindedReplayGuard`].
pub const MAX_BLINDED_REPLAY_CACHE_ENTRIES: u64 = 4_096;

const BLINDED_PAYLOAD_SCHEMA: &str = "mneme.sync.blinded-announcement.v1";
const BLINDED_SLOT_DOMAIN: &[u8] = b"mneme.sync.blinded-dht.slot.v1\0";
const BLINDED_EPOCH_KEY_DOMAIN: &[u8] = b"mneme.sync.blinded-dht.epoch-key.v1\0";
const BLINDED_AAD_DOMAIN: &[u8] = b"mneme.sync.blinded-dht.aad.v1\0";
const BLINDED_AEAD_ENC_DOMAIN: &[u8] = b"mneme.sync.blinded-dht.aead.enc.v1\0";
const BLINDED_AEAD_MAC_DOMAIN: &[u8] = b"mneme.sync.blinded-dht.aead.mac.v1\0";
const BLINDED_AEAD_STREAM_DOMAIN: &[u8] = b"mneme.sync.blinded-dht.aead.stream.v1\0";
const BLINDED_AEAD_TAG_DOMAIN: &[u8] = b"mneme.sync.blinded-dht.aead.tag.v1\0";
const BLINDED_SIG_DOMAIN: &[u8] = b"mneme.sync.blinded-dht.sig.v1\0";

const AEAD_NONCE_BYTES: usize = 24;
const PAYLOAD_NONCE_BYTES: usize = 16;
const AUTH_TAG_BYTES: usize = 32;
const SLOT_KEY_BYTES: usize = 32;
const MAX_BLINDED_REPLAY_ENTRIES_USIZE: usize = 4_096;
const MAX_BLINDED_STORE_ENTRIES_USIZE: usize = 4_096;

/// Opaque 32-byte blinded lookup slot key for one `(namespace_key, peer_id, epoch)`.
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct BlindedSlotKey([u8; SLOT_KEY_BYTES]);

impl BlindedSlotKey {
    /// Construct a slot key from raw 32 bytes.
    pub const fn from_bytes(bytes: [u8; SLOT_KEY_BYTES]) -> Self {
        Self(bytes)
    }

    /// Return the raw 32-byte slot key.
    pub const fn as_bytes(&self) -> &[u8; SLOT_KEY_BYTES] {
        &self.0
    }

    /// Encode this slot key as 64 lowercase hex characters.
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Parse a 64-character hex string into a [`BlindedSlotKey`].
    pub fn from_hex(text: &str) -> crate::error::Result<Self> {
        let bytes = decode_hex_exact::<SLOT_KEY_BYTES>(text, "blinded slot key")?;
        Ok(Self(bytes))
    }
}

impl std::fmt::Display for BlindedSlotKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl std::fmt::Debug for BlindedSlotKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("BlindedSlotKey")
            .field(&self.to_hex())
            .finish()
    }
}

/// Derive a deterministic, epoch-rotating blinded DHT lookup key for `peer_id`.
///
/// Observers without `namespace_key` cannot link slots across epochs or map a
/// slot key back to `peer_id`.
pub fn derive_blinded_slot_key(
    namespace_key: &[u8; 32],
    peer_id: iroh::EndpointId,
    epoch: u64,
) -> BlindedSlotKey {
    let mut hasher = blake3::Hasher::new_keyed(namespace_key);
    hasher.update(BLINDED_SLOT_DOMAIN);
    hasher.update(peer_id.as_bytes());
    hasher.update(&epoch.to_be_bytes());
    BlindedSlotKey(*hasher.finalize().as_bytes())
}

/// Configuration for [`crate::protocol::DiscoveryMode::BlindedDht`].
#[derive(Clone, PartialEq, Eq)]
pub struct BlindedDhtConfig {
    /// 32-byte shared secret key isolating blinded lookup slots and AEAD encryption.
    pub namespace_key: [u8; 32],
    /// Epoch rotation period in seconds.
    pub epoch_secs: u64,
    /// Maximum announcement lifetime in seconds.
    pub announcement_ttl_secs: u64,
    /// Maximum tolerated clock skew in seconds.
    pub max_clock_skew_secs: u64,
    /// Maximum allowlisted peers queried per discovery sweep.
    pub max_peers_per_query: u64,
}

impl Drop for BlindedDhtConfig {
    fn drop(&mut self) {
        wipe_key_bytes(&mut self.namespace_key);
    }
}

impl std::fmt::Debug for BlindedDhtConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlindedDhtConfig")
            .field("namespace_key", &"<redacted>")
            .field("epoch_secs", &self.epoch_secs)
            .field("announcement_ttl_secs", &self.announcement_ttl_secs)
            .field("max_clock_skew_secs", &self.max_clock_skew_secs)
            .field("max_peers_per_query", &self.max_peers_per_query)
            .finish()
    }
}

impl BlindedDhtConfig {
    /// Construct a validated [`BlindedDhtConfig`] with safe defaults.
    pub fn new(namespace_key: [u8; 32]) -> crate::error::Result<Self> {
        let config = Self {
            namespace_key,
            epoch_secs: DEFAULT_BLINDED_EPOCH_SECS,
            announcement_ttl_secs: DEFAULT_BLINDED_TTL_SECS,
            max_clock_skew_secs: DEFAULT_BLINDED_CLOCK_SKEW_SECS,
            max_peers_per_query: DEFAULT_BLINDED_MAX_PEERS_PER_QUERY,
        };
        config.validate()?;
        Ok(config)
    }

    /// Override the epoch rotation interval (seconds) and validate fail-closed.
    pub fn with_epoch_secs(mut self, epoch_secs: u64) -> crate::error::Result<Self> {
        self.epoch_secs = epoch_secs;
        self.validate()?;
        Ok(self)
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

    /// Override both epoch duration and announcement TTL atomically and validate fail-closed.
    pub fn with_epoch_and_ttl(
        mut self,
        epoch_secs: u64,
        announcement_ttl_secs: u64,
    ) -> crate::error::Result<Self> {
        self.epoch_secs = epoch_secs;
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

    /// Override the per-sweep peer limit and validate fail-closed.
    pub fn with_max_peers_per_query(
        mut self,
        max_peers_per_query: u64,
    ) -> crate::error::Result<Self> {
        self.max_peers_per_query = max_peers_per_query;
        self.validate()?;
        Ok(self)
    }

    /// Validate all security and resource bounds fail-closed.
    pub fn validate(&self) -> crate::error::Result<()> {
        if is_all_zero_key(&self.namespace_key) {
            return Err(crate::error::Failure::InvalidConfig(
                "blinded DHT namespace_key must not be all zeros".to_owned(),
            ));
        }
        if self.epoch_secs < MIN_BLINDED_EPOCH_SECS || self.epoch_secs > MAX_BLINDED_EPOCH_SECS {
            return Err(crate::error::Failure::InvalidConfig(format!(
                "blinded DHT epoch_secs {} must be in {}..={}",
                self.epoch_secs, MIN_BLINDED_EPOCH_SECS, MAX_BLINDED_EPOCH_SECS
            )));
        }
        if self.announcement_ttl_secs < MIN_BLINDED_TTL_SECS
            || self.announcement_ttl_secs > MAX_BLINDED_TTL_SECS
        {
            return Err(crate::error::Failure::InvalidConfig(format!(
                "blinded DHT announcement_ttl_secs {} must be in {}..={}",
                self.announcement_ttl_secs, MIN_BLINDED_TTL_SECS, MAX_BLINDED_TTL_SECS
            )));
        }
        let max_ttl_for_epoch = self
            .epoch_secs
            .saturating_mul(MAX_BLINDED_TTL_TO_EPOCH_RATIO);
        if self.announcement_ttl_secs > max_ttl_for_epoch {
            return Err(crate::error::Failure::InvalidConfig(format!(
                "blinded DHT announcement_ttl_secs {} exceeds {}x epoch_secs ({max_ttl_for_epoch})",
                self.announcement_ttl_secs, MAX_BLINDED_TTL_TO_EPOCH_RATIO
            )));
        }
        if self.max_clock_skew_secs > MAX_BLINDED_CLOCK_SKEW_SECS {
            return Err(crate::error::Failure::InvalidConfig(format!(
                "blinded DHT max_clock_skew_secs {} exceeds maximum {}",
                self.max_clock_skew_secs, MAX_BLINDED_CLOCK_SKEW_SECS
            )));
        }
        if self.max_peers_per_query == 0 || self.max_peers_per_query > MAX_BLINDED_PEERS_PER_QUERY {
            return Err(crate::error::Failure::InvalidConfig(format!(
                "blinded DHT max_peers_per_query {} must be in 1..={}",
                self.max_peers_per_query, MAX_BLINDED_PEERS_PER_QUERY
            )));
        }
        Ok(())
    }

    /// Compute the blinded epoch index for Unix timestamp `now_secs`.
    pub fn epoch_for_secs(&self, now_secs: u64) -> crate::error::Result<u64> {
        self.validate()?;
        Ok(now_secs / self.epoch_secs)
    }

    /// Return the ordered epochs that may carry a still-valid announcement at `now_secs`,
    /// starting with the current epoch followed by any boundary-overlapping epochs.
    pub fn lookup_epochs(&self, now_secs: u64) -> crate::error::Result<Vec<u64>> {
        self.validate()?;
        let current = now_secs / self.epoch_secs;
        let earliest_secs = now_secs
            .saturating_sub(self.announcement_ttl_secs)
            .saturating_sub(self.max_clock_skew_secs);
        let latest_secs = now_secs.saturating_add(self.max_clock_skew_secs);
        let earliest_epoch = earliest_secs / self.epoch_secs;
        let latest_epoch = latest_secs / self.epoch_secs;

        let mut epochs = Vec::with_capacity(
            usize::try_from(
                latest_epoch
                    .saturating_sub(earliest_epoch)
                    .saturating_add(1),
            )
            .map_err(|_| {
                crate::error::Failure::InvalidConfig("blinded epoch range overflow".to_owned())
            })?,
        );
        epochs.push(current);
        let mut cursor = current;
        while cursor > earliest_epoch {
            cursor = cursor.saturating_sub(1);
            epochs.push(cursor);
        }
        let mut forward = current;
        while forward < latest_epoch {
            forward = forward.saturating_add(1);
            epochs.push(forward);
        }
        Ok(epochs)
    }
}

/// Encrypted, authenticated peer announcement envelope stored under a blinded slot key.
///
/// Neither the peer's stable [`iroh::EndpointId`] nor any socket/relay address
/// appears in plaintext in this structure.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BlindedAnnouncement {
    pub version: u8,
    pub slot_key: String,
    pub epoch: u64,
    pub aead_nonce: String,
    pub ciphertext: String,
    pub auth_tag: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct BlindedPayload {
    schema: String,
    peer_id: iroh::EndpointId,
    ip_addrs: Vec<std::net::SocketAddr>,
    relay_urls: Vec<iroh::RelayUrl>,
    published_at_secs: u64,
    expires_at_secs: u64,
    epoch: u64,
    nonce: String,
    signature: crate::capability::CapabilitySignature,
}

/// Verified and decrypted peer announcement obtained from a [`BlindedAnnouncement`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedBlindedAnnouncement {
    pub peer_id: iroh::EndpointId,
    pub addr: iroh::EndpointAddr,
    pub slot_key: BlindedSlotKey,
    pub epoch: u64,
    pub published_at_secs: u64,
    pub expires_at_secs: u64,
    pub nonce: [u8; PAYLOAD_NONCE_BYTES],
}

impl BlindedAnnouncement {
    /// Sign and encrypt `addr` for `secret_key` at `now_secs` using OS CSPRNG nonces.
    pub fn seal(
        config: &BlindedDhtConfig,
        secret_key: &iroh::SecretKey,
        addr: &iroh::EndpointAddr,
        now_secs: u64,
    ) -> crate::error::Result<Self> {
        let aead_nonce = generate_random_bytes::<AEAD_NONCE_BYTES>()?;
        let payload_nonce = generate_random_bytes::<PAYLOAD_NONCE_BYTES>()?;
        Self::seal_with_nonces(
            config,
            secret_key,
            addr,
            now_secs,
            aead_nonce,
            payload_nonce,
        )
    }

    /// Deterministic sealing variant for crate-internal tests using explicit nonces.
    pub(crate) fn seal_with_nonces(
        config: &BlindedDhtConfig,
        secret_key: &iroh::SecretKey,
        addr: &iroh::EndpointAddr,
        now_secs: u64,
        aead_nonce: [u8; AEAD_NONCE_BYTES],
        payload_nonce: [u8; PAYLOAD_NONCE_BYTES],
    ) -> crate::error::Result<Self> {
        config.validate()?;
        let peer_id = secret_key.public();
        if addr.id != peer_id {
            return Err(crate::error::Failure::InvalidConfig(
                "blinded announcement EndpointAddr id must match signing key".to_owned(),
            ));
        }
        let (ip_addrs, relay_urls) =
            canonical_endpoint_addrs(addr, MAX_BLINDED_ADDRS_PER_ANNOUNCEMENT)?;
        let epoch = config.epoch_for_secs(now_secs)?;
        let slot_key = derive_blinded_slot_key(&config.namespace_key, peer_id, epoch);
        let expires_at_secs = now_secs
            .checked_add(config.announcement_ttl_secs)
            .ok_or_else(|| {
                crate::error::Failure::InvalidConfig(
                    "blinded announcement expiry overflow".to_owned(),
                )
            })?;

        let signing_bytes = blinded_signing_payload(&BlindedSigningFields {
            slot_key,
            peer_id,
            epoch,
            published_at_secs: now_secs,
            expires_at_secs,
            nonce: payload_nonce,
            ip_addrs: &ip_addrs,
            relay_urls: &relay_urls,
        });
        let signature =
            crate::capability::CapabilitySignature::from_iroh(secret_key.sign(&signing_bytes));
        let payload = BlindedPayload {
            schema: BLINDED_PAYLOAD_SCHEMA.to_owned(),
            peer_id,
            ip_addrs,
            relay_urls,
            published_at_secs: now_secs,
            expires_at_secs,
            epoch,
            nonce: encode_hex(&payload_nonce),
            signature,
        };
        let plaintext = serde_json::to_vec(&payload).map_err(|error| {
            crate::error::Failure::Protocol(format!("encode blinded payload: {error}"))
        })?;

        let mut epoch_key = derive_blinded_epoch_key(&config.namespace_key, slot_key, epoch);
        let aad = blinded_aead_aad(BLINDED_ANNOUNCEMENT_VERSION, slot_key, epoch);
        let (ciphertext, tag) = aead_seal(&epoch_key, &aead_nonce, &aad, &plaintext);
        wipe_key_bytes(&mut epoch_key);

        let announcement = Self {
            version: BLINDED_ANNOUNCEMENT_VERSION,
            slot_key: slot_key.to_hex(),
            epoch,
            aead_nonce: encode_hex(&aead_nonce),
            ciphertext: encode_hex(&ciphertext),
            auth_tag: encode_hex(&tag),
        };
        let encoded_len = announcement.encode()?.len() as u64;
        if encoded_len > MAX_BLINDED_ENVELOPE_BYTES {
            return Err(crate::error::Failure::SizeLimitExceeded {
                actual_bytes: encoded_len,
                limit_bytes: MAX_BLINDED_ENVELOPE_BYTES,
            });
        }
        Ok(announcement)
    }

    /// Authenticate, decrypt, and verify this envelope against `config`, `expected_peer`,
    /// `allowlist`, and `now_secs`.
    pub fn open(
        &self,
        config: &BlindedDhtConfig,
        expected_peer: iroh::EndpointId,
        allowlist: &crate::trust::PeerAllowlist,
        now_secs: u64,
    ) -> crate::error::Result<VerifiedBlindedAnnouncement> {
        config.validate()?;
        if !allowlist.is_allowed(expected_peer) {
            return Err(crate::error::Failure::UnauthorizedPeer(
                expected_peer.to_string(),
            ));
        }
        if self.version != BLINDED_ANNOUNCEMENT_VERSION {
            return Err(crate::error::Failure::VerificationFailed(format!(
                "unsupported blinded announcement version {}",
                self.version
            )));
        }
        let encoded_len = self.encode()?.len() as u64;
        if encoded_len > MAX_BLINDED_ENVELOPE_BYTES {
            return Err(crate::error::Failure::SizeLimitExceeded {
                actual_bytes: encoded_len,
                limit_bytes: MAX_BLINDED_ENVELOPE_BYTES,
            });
        }
        let slot_key = BlindedSlotKey::from_hex(&self.slot_key)?;
        let expected_slot =
            derive_blinded_slot_key(&config.namespace_key, expected_peer, self.epoch);
        if slot_key != expected_slot {
            return Err(crate::error::Failure::VerificationFailed(
                "blinded announcement slot key does not match expected peer and epoch".to_owned(),
            ));
        }
        let allowed_epochs = config.lookup_epochs(now_secs)?;
        if !allowed_epochs.contains(&self.epoch) {
            return Err(crate::error::Failure::VerificationFailed(format!(
                "blinded announcement epoch {} is outside active window at {now_secs}",
                self.epoch
            )));
        }
        let aead_nonce = decode_hex_exact::<AEAD_NONCE_BYTES>(&self.aead_nonce, "aeadNonce")?;
        let auth_tag = decode_hex_exact::<AUTH_TAG_BYTES>(&self.auth_tag, "authTag")?;
        let ciphertext =
            decode_hex_vec(&self.ciphertext, MAX_BLINDED_ENVELOPE_BYTES, "ciphertext")?;

        let mut epoch_key = derive_blinded_epoch_key(&config.namespace_key, slot_key, self.epoch);
        let aad = blinded_aead_aad(self.version, slot_key, self.epoch);
        let plaintext = aead_open(&epoch_key, &aead_nonce, &aad, &ciphertext, &auth_tag);
        wipe_key_bytes(&mut epoch_key);
        let plaintext = plaintext?;

        let payload: BlindedPayload = serde_json::from_slice(&plaintext).map_err(|error| {
            crate::error::Failure::VerificationFailed(format!(
                "decode decrypted blinded payload: {error}"
            ))
        })?;
        verify_decrypted_payload(
            config,
            expected_peer,
            allowlist,
            slot_key,
            self.epoch,
            now_secs,
            payload,
        )
    }

    /// Authenticate, decrypt, verify, and enforce replay/rollback protection via `replay_guard`.
    pub fn open_checked(
        &self,
        config: &BlindedDhtConfig,
        expected_peer: iroh::EndpointId,
        allowlist: &crate::trust::PeerAllowlist,
        now_secs: u64,
        replay_guard: &mut BlindedReplayGuard,
    ) -> crate::error::Result<VerifiedBlindedAnnouncement> {
        let verified = self.open(config, expected_peer, allowlist, now_secs)?;
        replay_guard.check_and_record(&verified)?;
        Ok(verified)
    }

    /// Parse the envelope's [`BlindedSlotKey`].
    pub fn parsed_slot_key(&self) -> crate::error::Result<BlindedSlotKey> {
        BlindedSlotKey::from_hex(&self.slot_key)
    }

    /// Serialize this envelope to bounded JSON bytes.
    pub fn encode(&self) -> crate::error::Result<Vec<u8>> {
        let encoded = serde_json::to_vec(self).map_err(|error| {
            crate::error::Failure::Protocol(format!("encode blinded announcement: {error}"))
        })?;
        if (encoded.len() as u64) > MAX_BLINDED_ENVELOPE_BYTES {
            return Err(crate::error::Failure::SizeLimitExceeded {
                actual_bytes: encoded.len() as u64,
                limit_bytes: MAX_BLINDED_ENVELOPE_BYTES,
            });
        }
        Ok(encoded)
    }

    /// Deserialize a bounded JSON [`BlindedAnnouncement`] envelope.
    pub fn decode(bytes: &[u8]) -> crate::error::Result<Self> {
        if (bytes.len() as u64) > MAX_BLINDED_ENVELOPE_BYTES {
            return Err(crate::error::Failure::SizeLimitExceeded {
                actual_bytes: bytes.len() as u64,
                limit_bytes: MAX_BLINDED_ENVELOPE_BYTES,
            });
        }
        serde_json::from_slice(bytes).map_err(|error| {
            crate::error::Failure::Protocol(format!("decode blinded announcement: {error}"))
        })
    }
}

fn verify_decrypted_payload(
    config: &BlindedDhtConfig,
    expected_peer: iroh::EndpointId,
    allowlist: &crate::trust::PeerAllowlist,
    slot_key: BlindedSlotKey,
    envelope_epoch: u64,
    now_secs: u64,
    payload: BlindedPayload,
) -> crate::error::Result<VerifiedBlindedAnnouncement> {
    if payload.schema != BLINDED_PAYLOAD_SCHEMA {
        return Err(crate::error::Failure::VerificationFailed(format!(
            "unsupported blinded payload schema {}",
            payload.schema
        )));
    }
    if payload.peer_id != expected_peer {
        return Err(crate::error::Failure::VerificationFailed(
            "blinded payload peer_id does not match expected slot owner".to_owned(),
        ));
    }
    if !allowlist.is_allowed(payload.peer_id) {
        return Err(crate::error::Failure::UnauthorizedPeer(
            payload.peer_id.to_string(),
        ));
    }
    if payload.epoch != envelope_epoch {
        return Err(crate::error::Failure::VerificationFailed(
            "blinded payload epoch disagrees with outer envelope".to_owned(),
        ));
    }
    let derived_epoch = payload.published_at_secs / config.epoch_secs;
    if derived_epoch != payload.epoch {
        return Err(crate::error::Failure::VerificationFailed(
            "blinded payload published_at_secs does not belong to its declared epoch".to_owned(),
        ));
    }
    if payload.published_at_secs > now_secs.saturating_add(config.max_clock_skew_secs) {
        return Err(crate::error::Failure::VerificationFailed(format!(
            "blinded announcement timestamp {} exceeds future clock skew at {now_secs}",
            payload.published_at_secs
        )));
    }
    if payload.expires_at_secs <= payload.published_at_secs {
        return Err(crate::error::Failure::VerificationFailed(
            "blinded announcement expires_at_secs must be after published_at_secs".to_owned(),
        ));
    }
    let ttl_secs = payload
        .expires_at_secs
        .saturating_sub(payload.published_at_secs);
    if ttl_secs > config.announcement_ttl_secs {
        return Err(crate::error::Failure::VerificationFailed(format!(
            "blinded announcement TTL {ttl_secs}s exceeds configured bound {}s",
            config.announcement_ttl_secs
        )));
    }
    if now_secs
        > payload
            .expires_at_secs
            .saturating_add(config.max_clock_skew_secs)
    {
        return Err(crate::error::Failure::VerificationFailed(format!(
            "blinded announcement expired at {} (now {now_secs})",
            payload.expires_at_secs
        )));
    }

    let nonce = decode_hex_exact::<PAYLOAD_NONCE_BYTES>(&payload.nonce, "blinded payload nonce")?;
    let addr = validate_and_build_endpoint_addr(
        payload.peer_id,
        &payload.ip_addrs,
        &payload.relay_urls,
        MAX_BLINDED_ADDRS_PER_ANNOUNCEMENT,
    )?;
    let signing_bytes = blinded_signing_payload(&BlindedSigningFields {
        slot_key,
        peer_id: payload.peer_id,
        epoch: payload.epoch,
        published_at_secs: payload.published_at_secs,
        expires_at_secs: payload.expires_at_secs,
        nonce,
        ip_addrs: &payload.ip_addrs,
        relay_urls: &payload.relay_urls,
    });
    payload
        .peer_id
        .verify(&signing_bytes, payload.signature.as_iroh())
        .map_err(|_| {
            crate::error::Failure::VerificationFailed(
                "blinded announcement Ed25519 signature verification failed".to_owned(),
            )
        })?;

    Ok(VerifiedBlindedAnnouncement {
        peer_id: payload.peer_id,
        addr,
        slot_key,
        epoch: payload.epoch,
        published_at_secs: payload.published_at_secs,
        expires_at_secs: payload.expires_at_secs,
        nonce,
    })
}

/// Replay and timestamp-rollback guard for verified blinded announcements.
#[derive(Clone, Debug)]
pub struct BlindedReplayGuard {
    inner: BoundedReplayGuard,
}

impl Default for BlindedReplayGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl BlindedReplayGuard {
    /// Construct an empty bounded replay guard.
    pub fn new() -> Self {
        Self {
            inner: BoundedReplayGuard::new(MAX_BLINDED_REPLAY_ENTRIES_USIZE),
        }
    }

    /// Reject replayed nonces or rolled-back timestamps and record `verified`.
    pub fn check_and_record(
        &mut self,
        verified: &VerifiedBlindedAnnouncement,
    ) -> crate::error::Result<()> {
        self.inner
            .check_and_record(verified.peer_id, verified.nonce, verified.published_at_secs)
    }

    /// Atomically accept a fresh announcement or idempotent poll of the latest nonce,
    /// rejecting older nonces and timestamp rollbacks.
    pub(crate) fn check_and_record_poll(
        &mut self,
        verified: &VerifiedBlindedAnnouncement,
    ) -> crate::error::Result<()> {
        self.inner.check_and_record_with_mode(
            verified.peer_id,
            verified.nonce,
            verified.published_at_secs,
            ReplayCheckMode::AllowIdempotentLatest,
        )
    }

    /// Return whether `(peer_id, nonce)` was already accepted.
    pub fn has_seen(&self, peer_id: iroh::EndpointId, nonce: [u8; PAYLOAD_NONCE_BYTES]) -> bool {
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

/// Thread-safe shared [`BlindedReplayGuard`] owned by [`crate::SyncNode`].
#[derive(Clone, Debug, Default)]
pub struct SharedBlindedReplayGuard {
    inner: std::sync::Arc<std::sync::Mutex<BlindedReplayGuard>>,
}

impl SharedBlindedReplayGuard {
    /// Create a fresh shared replay guard.
    pub fn new() -> Self {
        Self {
            inner: std::sync::Arc::new(std::sync::Mutex::new(BlindedReplayGuard::new())),
        }
    }

    /// Check and record `verified`, failing closed on replay or timestamp rollback.
    pub fn check_and_record(
        &self,
        verified: &VerifiedBlindedAnnouncement,
    ) -> crate::error::Result<()> {
        let mut guard = self.inner.lock().map_err(|_| {
            crate::error::Failure::Protocol("blinded replay guard lock poisoned".to_owned())
        })?;
        guard.check_and_record(verified)
    }

    /// Atomically check and record a polled announcement under a single lock acquisition.
    pub(crate) fn check_and_record_poll(
        &self,
        verified: &VerifiedBlindedAnnouncement,
    ) -> crate::error::Result<()> {
        let mut guard = self.inner.lock().map_err(|_| {
            crate::error::Failure::Protocol("blinded replay guard lock poisoned".to_owned())
        })?;
        guard.check_and_record_poll(verified)
    }

    /// Check whether `(peer_id, nonce)` was already accepted.
    pub fn has_seen(&self, peer_id: iroh::EndpointId, nonce: [u8; PAYLOAD_NONCE_BYTES]) -> bool {
        self.inner
            .lock()
            .map(|guard| guard.has_seen(peer_id, nonce))
            .unwrap_or(false)
    }
}

/// Abstract slot store for blinded DHT announcements (implemented in-memory for
/// local/loopback/simulation tests or backed by a custom blinded DHT backend).
pub trait BlindedDiscoveryStore: Send + Sync {
    /// Store an encrypted [`BlindedAnnouncement`] under its blinded slot key.
    fn put(&self, announcement: BlindedAnnouncement, now_secs: u64) -> crate::error::Result<()>;

    /// Look up the encrypted [`BlindedAnnouncement`] at `slot_key`, if present.
    fn get(
        &self,
        slot_key: &BlindedSlotKey,
        now_secs: u64,
    ) -> crate::error::Result<Option<BlindedAnnouncement>>;

    /// Evict expired or stale slot entries older than `cutoff_secs`.
    fn prune_before(&self, cutoff_secs: u64) -> crate::error::Result<u64>;
}

#[derive(Clone, Debug)]
struct StoredBlindedEntry {
    announcement: BlindedAnnouncement,
    stored_at_secs: u64,
}

#[derive(Debug)]
struct BlindedStoreInner {
    max_entries: usize,
    entries: std::collections::BTreeMap<BlindedSlotKey, StoredBlindedEntry>,
    seen_nonces: std::collections::BTreeSet<(BlindedSlotKey, [u8; AEAD_NONCE_BYTES])>,
    nonce_order: std::collections::VecDeque<(BlindedSlotKey, [u8; AEAD_NONCE_BYTES])>,
}

/// Thread-safe, bounded, replay-checked in-memory [`BlindedDiscoveryStore`].
#[derive(Clone, Debug)]
pub struct InMemoryBlindedStore {
    inner: std::sync::Arc<std::sync::RwLock<BlindedStoreInner>>,
}

impl Default for InMemoryBlindedStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryBlindedStore {
    /// Construct an empty bounded blinded slot store.
    pub fn new() -> Self {
        Self {
            inner: std::sync::Arc::new(std::sync::RwLock::new(BlindedStoreInner {
                max_entries: MAX_BLINDED_STORE_ENTRIES_USIZE,
                entries: std::collections::BTreeMap::new(),
                seen_nonces: std::collections::BTreeSet::new(),
                nonce_order: std::collections::VecDeque::new(),
            })),
        }
    }

    /// Return the number of stored blinded slot entries.
    pub fn len_u64(&self) -> crate::error::Result<u64> {
        let guard = self.inner.read().map_err(|_| {
            crate::error::Failure::Protocol("blinded store lock poisoned".to_owned())
        })?;
        Ok(guard.entries.len() as u64)
    }

    /// Return all currently stored raw slot keys (for auditing blindness in tests).
    pub fn slot_keys(&self) -> crate::error::Result<Vec<BlindedSlotKey>> {
        let guard = self.inner.read().map_err(|_| {
            crate::error::Failure::Protocol("blinded store lock poisoned".to_owned())
        })?;
        Ok(guard.entries.keys().copied().collect())
    }
}

impl BlindedDiscoveryStore for InMemoryBlindedStore {
    fn put(&self, announcement: BlindedAnnouncement, now_secs: u64) -> crate::error::Result<()> {
        let encoded_len = announcement.encode()?.len() as u64;
        if encoded_len > MAX_BLINDED_ENVELOPE_BYTES {
            return Err(crate::error::Failure::SizeLimitExceeded {
                actual_bytes: encoded_len,
                limit_bytes: MAX_BLINDED_ENVELOPE_BYTES,
            });
        }
        let slot_key = announcement.parsed_slot_key()?;
        let aead_nonce =
            decode_hex_exact::<AEAD_NONCE_BYTES>(&announcement.aead_nonce, "aeadNonce")?;
        let _ = decode_hex_exact::<AUTH_TAG_BYTES>(&announcement.auth_tag, "authTag")?;

        let mut guard = self.inner.write().map_err(|_| {
            crate::error::Failure::Protocol("blinded store lock poisoned".to_owned())
        })?;
        let replay_key = (slot_key, aead_nonce);
        if guard.seen_nonces.contains(&replay_key) {
            return Err(crate::error::Failure::VerificationFailed(
                "replayed blinded announcement envelope rejected by store".to_owned(),
            ));
        }
        if !guard.entries.contains_key(&slot_key)
            && guard.entries.len() >= guard.max_entries
            && let Some(oldest_key) = guard
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.stored_at_secs)
                .map(|(key, _)| *key)
        {
            guard.entries.remove(&oldest_key);
        }
        if guard.nonce_order.len() >= MAX_BLINDED_REPLAY_ENTRIES_USIZE
            && let Some(evicted) = guard.nonce_order.pop_front()
        {
            guard.seen_nonces.remove(&evicted);
        }
        guard.seen_nonces.insert(replay_key);
        guard.nonce_order.push_back(replay_key);
        guard.entries.insert(
            slot_key,
            StoredBlindedEntry {
                announcement,
                stored_at_secs: now_secs,
            },
        );
        Ok(())
    }

    fn get(
        &self,
        slot_key: &BlindedSlotKey,
        _now_secs: u64,
    ) -> crate::error::Result<Option<BlindedAnnouncement>> {
        let guard = self.inner.read().map_err(|_| {
            crate::error::Failure::Protocol("blinded store lock poisoned".to_owned())
        })?;
        Ok(guard
            .entries
            .get(slot_key)
            .map(|entry| entry.announcement.clone()))
    }

    fn prune_before(&self, cutoff_secs: u64) -> crate::error::Result<u64> {
        let mut guard = self.inner.write().map_err(|_| {
            crate::error::Failure::Protocol("blinded store lock poisoned".to_owned())
        })?;
        let before = guard.entries.len();
        guard
            .entries
            .retain(|_, entry| entry.stored_at_secs >= cutoff_secs);
        Ok(before.saturating_sub(guard.entries.len()) as u64)
    }
}

struct BlindedSigningFields<'a> {
    slot_key: BlindedSlotKey,
    peer_id: iroh::EndpointId,
    epoch: u64,
    published_at_secs: u64,
    expires_at_secs: u64,
    nonce: [u8; PAYLOAD_NONCE_BYTES],
    ip_addrs: &'a [std::net::SocketAddr],
    relay_urls: &'a [iroh::RelayUrl],
}

fn blinded_signing_payload(fields: &BlindedSigningFields<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(BLINDED_SIG_DOMAIN);
    out.extend_from_slice(fields.slot_key.as_bytes());
    out.extend_from_slice(fields.peer_id.as_bytes());
    out.extend_from_slice(&fields.epoch.to_be_bytes());
    out.extend_from_slice(&fields.published_at_secs.to_be_bytes());
    out.extend_from_slice(&fields.expires_at_secs.to_be_bytes());
    out.extend_from_slice(&fields.nonce);
    append_canonical_addrs(&mut out, fields.ip_addrs, fields.relay_urls);
    out
}

fn derive_blinded_epoch_key(
    namespace_key: &[u8; 32],
    slot_key: BlindedSlotKey,
    epoch: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(namespace_key);
    hasher.update(BLINDED_EPOCH_KEY_DOMAIN);
    hasher.update(slot_key.as_bytes());
    hasher.update(&epoch.to_be_bytes());
    *hasher.finalize().as_bytes()
}

fn blinded_aead_aad(version: u8, slot_key: BlindedSlotKey, epoch: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        BLINDED_AAD_DOMAIN
            .len()
            .saturating_add(1)
            .saturating_add(SLOT_KEY_BYTES)
            .saturating_add(std::mem::size_of::<u64>()),
    );
    aad.extend_from_slice(BLINDED_AAD_DOMAIN);
    aad.push(version);
    aad.extend_from_slice(slot_key.as_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad
}

fn derive_aead_subkeys(
    epoch_key: &[u8; 32],
    nonce: &[u8; AEAD_NONCE_BYTES],
) -> ([u8; 32], [u8; 32]) {
    let mut enc = blake3::Hasher::new_keyed(epoch_key);
    enc.update(BLINDED_AEAD_ENC_DOMAIN);
    enc.update(nonce);
    let enc_key = *enc.finalize().as_bytes();

    let mut mac = blake3::Hasher::new_keyed(epoch_key);
    mac.update(BLINDED_AEAD_MAC_DOMAIN);
    mac.update(nonce);
    let mac_key = *mac.finalize().as_bytes();

    (enc_key, mac_key)
}

fn compute_aead_tag(
    mac_key: &[u8; 32],
    aad: &[u8],
    nonce: &[u8; AEAD_NONCE_BYTES],
    ciphertext: &[u8],
) -> blake3::Hash {
    let mut mac = blake3::Hasher::new_keyed(mac_key);
    mac.update(BLINDED_AEAD_TAG_DOMAIN);
    mac.update(&(aad.len() as u64).to_be_bytes());
    mac.update(aad);
    mac.update(nonce);
    mac.update(&(ciphertext.len() as u64).to_be_bytes());
    mac.update(ciphertext);
    mac.finalize()
}

fn apply_keystream(enc_key: &[u8; 32], nonce: &[u8; AEAD_NONCE_BYTES], data: &[u8]) -> Vec<u8> {
    let mut keystream = vec![0_u8; data.len()];
    let mut stream = blake3::Hasher::new_keyed(enc_key);
    stream.update(BLINDED_AEAD_STREAM_DOMAIN);
    stream.update(nonce);
    stream.finalize_xof().fill(&mut keystream);
    for (dst, &src) in keystream.iter_mut().zip(data.iter()) {
        *dst ^= src;
    }
    keystream
}

/// Encrypt-then-MAC AEAD built solely on BLAKE3 keyed XOF + BLAKE3 keyed MAC.
fn aead_seal(
    epoch_key: &[u8; 32],
    nonce: &[u8; AEAD_NONCE_BYTES],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; AUTH_TAG_BYTES]) {
    let (mut enc_key, mut mac_key) = derive_aead_subkeys(epoch_key, nonce);
    let ciphertext = apply_keystream(&enc_key, nonce, plaintext);
    let tag = compute_aead_tag(&mac_key, aad, nonce, &ciphertext);
    wipe_key_bytes(&mut enc_key);
    wipe_key_bytes(&mut mac_key);
    (ciphertext, *tag.as_bytes())
}

/// Constant-time authenticated decryption (MAC verified before keystream XOR).
fn aead_open(
    epoch_key: &[u8; 32],
    nonce: &[u8; AEAD_NONCE_BYTES],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; AUTH_TAG_BYTES],
) -> crate::error::Result<Vec<u8>> {
    let (mut enc_key, mut mac_key) = derive_aead_subkeys(epoch_key, nonce);
    let expected = compute_aead_tag(&mac_key, aad, nonce, ciphertext);
    wipe_key_bytes(&mut mac_key);
    if expected != blake3::Hash::from(*tag) {
        wipe_key_bytes(&mut enc_key);
        return Err(crate::error::Failure::VerificationFailed(
            "blinded announcement AEAD authentication failed".to_owned(),
        ));
    }
    let plaintext = apply_keystream(&enc_key, nonce, ciphertext);
    wipe_key_bytes(&mut enc_key);
    Ok(plaintext)
}
