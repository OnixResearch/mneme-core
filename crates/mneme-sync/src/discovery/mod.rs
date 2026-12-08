//! Opt-in privacy-preserving peer discovery: epoch-rotating blinded DHT slots
//! and self-hosted private topic rendezvous (`iroh-lighthouse`-style).
//!
//! Both modes are strictly fail-closed:
//! - ambient unblinded Mainline DHT and mDNS are disabled whenever either mode
//!   is active on [`crate::SyncNode`];
//! - discovery **never** grants trust — every discovered peer must already be
//!   enrolled in [`crate::trust::PeerAllowlist`];
//! - all envelopes enforce Ed25519 signature verification, replay protection,
//!   bounded clock-skew/TTL validation, and bounded peer-list limits.

pub mod blinded;
pub mod rendezvous;

pub use blinded::{
    BLINDED_ANNOUNCEMENT_VERSION, BlindedAnnouncement, BlindedDhtConfig, BlindedDiscoveryStore,
    BlindedReplayGuard, BlindedSlotKey, DEFAULT_BLINDED_CLOCK_SKEW_SECS,
    DEFAULT_BLINDED_EPOCH_SECS, DEFAULT_BLINDED_MAX_PEERS_PER_QUERY, DEFAULT_BLINDED_TTL_SECS,
    InMemoryBlindedStore, MAX_BLINDED_ADDRS_PER_ANNOUNCEMENT, MAX_BLINDED_CLOCK_SKEW_SECS,
    MAX_BLINDED_ENVELOPE_BYTES, MAX_BLINDED_EPOCH_SECS, MAX_BLINDED_PEERS_PER_QUERY,
    MAX_BLINDED_REPLAY_CACHE_ENTRIES, MAX_BLINDED_STORE_ENTRIES, MAX_BLINDED_TTL_SECS,
    MAX_BLINDED_TTL_TO_EPOCH_RATIO, MIN_BLINDED_EPOCH_SECS, MIN_BLINDED_TTL_SECS,
    SharedBlindedReplayGuard, VerifiedBlindedAnnouncement, derive_blinded_slot_key,
};
pub use rendezvous::{
    DEFAULT_RENDEZVOUS_CLOCK_SKEW_SECS, DEFAULT_RENDEZVOUS_MAX_PEERS,
    DEFAULT_RENDEZVOUS_TIMEOUT_SECS, DEFAULT_RENDEZVOUS_TTL_SECS, MAX_RENDEZVOUS_ADDRS_PER_PEER,
    MAX_RENDEZVOUS_ANNOUNCEMENT_BYTES, MAX_RENDEZVOUS_CLOCK_SKEW_SECS,
    MAX_RENDEZVOUS_MESSAGE_BYTES, MAX_RENDEZVOUS_PEERS_PER_RESPONSE,
    MAX_RENDEZVOUS_PEERS_PER_TOPIC, MAX_RENDEZVOUS_REPLAY_NONCES, MAX_RENDEZVOUS_SERVERS,
    MAX_RENDEZVOUS_TIMEOUT_SECS, MAX_RENDEZVOUS_TOPICS, MAX_RENDEZVOUS_TTL_SECS,
    MIN_RENDEZVOUS_TTL_SECS, PrivateRendezvousConfig, RENDEZVOUS_ALPN,
    RENDEZVOUS_ANNOUNCEMENT_VERSION, RendezvousAnnouncement, RendezvousClient,
    RendezvousProtocolHandler, RendezvousReplayGuard, RendezvousRequest, RendezvousResponse,
    RendezvousServer, RendezvousServerConfig, SharedRendezvousReplayGuard, VerifiedRendezvousPeer,
    derive_rendezvous_topic_tag,
};

/// Maximum per-peer announcement nonces retained in one replay guard ring.
pub const MAX_REPLAY_NONCES_PER_PEER: u64 = 32;

const HEX_CHARS_PER_BYTE: usize = 2;
const HEX_NIBBLE_SHIFT: u8 = 4;
const HEX_NIBBLE_MASK: u8 = 0x0f;
const HEX_ALPHA_OFFSET: u8 = 10;
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
const MAX_REPLAY_NONCES_PER_PEER_USIZE: usize = 32;

/// Best-effort safe zeroization of a 32-byte secret key buffer.
pub(crate) fn wipe_key_bytes(bytes: &mut [u8; 32]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
}

/// Returns `true` when every byte of `key` is zero.
pub(crate) fn is_all_zero_key(key: &[u8; 32]) -> bool {
    key.iter().all(|&byte| byte == 0)
}

/// Generate `N` cryptographically secure random bytes from the OS CSPRNG.
pub(crate) fn generate_random_bytes<const N: usize>() -> crate::error::Result<[u8; N]> {
    let mut bytes = [0_u8; N];
    getrandom::fill(&mut bytes).map_err(|error| {
        crate::error::Failure::CsprngUnavailable(format!("generate discovery nonce: {error}"))
    })?;
    Ok(bytes)
}

/// Encode `bytes` as lowercase hexadecimal.
pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(HEX_CHARS_PER_BYTE));
    for &byte in bytes {
        out.push(char::from(
            HEX_DIGITS[usize::from(byte >> HEX_NIBBLE_SHIFT)],
        ));
        out.push(char::from(HEX_DIGITS[usize::from(byte & HEX_NIBBLE_MASK)]));
    }
    out
}

/// Decode a fixed-length lowercase/uppercase hex string into `[u8; N]`.
pub(crate) fn decode_hex_exact<const N: usize>(
    text: &str,
    label: &str,
) -> crate::error::Result<[u8; N]> {
    let raw = text.trim().as_bytes();
    let expected_len = N.saturating_mul(HEX_CHARS_PER_BYTE);
    if raw.len() != expected_len {
        return Err(crate::error::Failure::Protocol(format!(
            "{label} must be {expected_len} hex characters, got {}",
            raw.len()
        )));
    }
    let mut out = [0_u8; N];
    for (index, slot) in out.iter_mut().enumerate() {
        let start = index
            .checked_mul(HEX_CHARS_PER_BYTE)
            .ok_or_else(|| crate::error::Failure::Protocol(format!("{label} index overflow")))?;
        let next = start
            .checked_add(1)
            .ok_or_else(|| crate::error::Failure::Protocol(format!("{label} index overflow")))?;
        let (Some(&high), Some(&low)) = (raw.get(start), raw.get(next)) else {
            return Err(crate::error::Failure::Protocol(format!(
                "{label} slice out of bounds"
            )));
        };
        let (Some(hi), Some(lo)) = (hex_nibble(high), hex_nibble(low)) else {
            return Err(crate::error::Failure::Protocol(format!(
                "{label} contains non-hex characters"
            )));
        };
        *slot = (hi << HEX_NIBBLE_SHIFT) | lo;
    }
    Ok(out)
}

/// Decode a bounded variable-length hex string into raw bytes.
pub(crate) fn decode_hex_vec(
    text: &str,
    max_bytes: u64,
    label: &str,
) -> crate::error::Result<Vec<u8>> {
    let raw = text.trim().as_bytes();
    if !raw.len().is_multiple_of(HEX_CHARS_PER_BYTE) {
        return Err(crate::error::Failure::Protocol(format!(
            "{label} hex length must be even"
        )));
    }
    let byte_len = raw.len() / HEX_CHARS_PER_BYTE;
    if (byte_len as u64) > max_bytes {
        return Err(crate::error::Failure::SizeLimitExceeded {
            actual_bytes: byte_len as u64,
            limit_bytes: max_bytes,
        });
    }
    let mut out = Vec::with_capacity(byte_len);
    for pair in raw.as_chunks::<HEX_CHARS_PER_BYTE>().0 {
        let (Some(hi), Some(lo)) = (hex_nibble(pair[0]), hex_nibble(pair[1])) else {
            return Err(crate::error::Failure::Protocol(format!(
                "{label} contains non-hex characters"
            )));
        };
        out.push((hi << HEX_NIBBLE_SHIFT) | lo);
    }
    Ok(out)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => match byte.checked_sub(b'a') {
            Some(offset) => offset.checked_add(HEX_ALPHA_OFFSET),
            None => None,
        },
        b'A'..=b'F' => match byte.checked_sub(b'A') {
            Some(offset) => offset.checked_add(HEX_ALPHA_OFFSET),
            None => None,
        },
        _ => None,
    }
}

/// Extract deterministic, sorted, deduplicated transport addresses from `addr`.
pub(crate) fn canonical_endpoint_addrs(
    addr: &iroh::EndpointAddr,
    max_addrs: u64,
) -> crate::error::Result<(Vec<std::net::SocketAddr>, Vec<iroh::RelayUrl>)> {
    let mut ip_set = std::collections::BTreeSet::new();
    let mut relay_set = std::collections::BTreeSet::new();
    for transport in &addr.addrs {
        match transport {
            iroh::TransportAddr::Ip(sock) => {
                ip_set.insert(*sock);
            }
            iroh::TransportAddr::Relay(url) => {
                relay_set.insert(url.clone());
            }
            _ => {}
        }
    }
    let total = (ip_set.len() as u64).saturating_add(relay_set.len() as u64);
    if total == 0 {
        return Err(crate::error::Failure::InvalidConfig(
            "announcement endpoint address must carry at least one IP or relay address".to_owned(),
        ));
    }
    if total > max_addrs {
        return Err(crate::error::Failure::SizeLimitExceeded {
            actual_bytes: total,
            limit_bytes: max_addrs,
        });
    }
    Ok((
        ip_set.into_iter().collect(),
        relay_set.into_iter().collect(),
    ))
}

/// Validate address list bounds and build an [`iroh::EndpointAddr`].
pub(crate) fn validate_and_build_endpoint_addr(
    peer_id: iroh::EndpointId,
    ip_addrs: &[std::net::SocketAddr],
    relay_urls: &[iroh::RelayUrl],
    max_addrs: u64,
) -> crate::error::Result<iroh::EndpointAddr> {
    let total = (ip_addrs.len() as u64).saturating_add(relay_urls.len() as u64);
    if total == 0 {
        return Err(crate::error::Failure::VerificationFailed(
            "announcement carries no transport addresses".to_owned(),
        ));
    }
    if total > max_addrs {
        return Err(crate::error::Failure::SizeLimitExceeded {
            actual_bytes: total,
            limit_bytes: max_addrs,
        });
    }
    let mut transports = Vec::with_capacity(ip_addrs.len().saturating_add(relay_urls.len()));
    for &sock in ip_addrs {
        transports.push(iroh::TransportAddr::Ip(sock));
    }
    for url in relay_urls {
        transports.push(iroh::TransportAddr::Relay(url.clone()));
    }
    Ok(iroh::EndpointAddr::from_parts(peer_id, transports))
}

/// Write length-prefixed canonical IP and relay lists into `buf` for signing/MACing.
pub(crate) fn append_canonical_addrs(
    buf: &mut Vec<u8>,
    ip_addrs: &[std::net::SocketAddr],
    relay_urls: &[iroh::RelayUrl],
) {
    let mut sorted_ips: Vec<String> = ip_addrs.iter().map(ToString::to_string).collect();
    sorted_ips.sort();
    buf.extend_from_slice(&(sorted_ips.len() as u64).to_be_bytes());
    for ip in &sorted_ips {
        let bytes = ip.as_bytes();
        buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        buf.extend_from_slice(bytes);
    }
    let mut sorted_relays: Vec<String> = relay_urls.iter().map(ToString::to_string).collect();
    sorted_relays.sort();
    buf.extend_from_slice(&(sorted_relays.len() as u64).to_be_bytes());
    for url in &sorted_relays {
        let bytes = url.as_bytes();
        buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        buf.extend_from_slice(bytes);
    }
}

const INITIAL_REPLAY_DEQUE_CAP: usize = 1024;

#[derive(Clone, Debug)]
struct PeerReplayState {
    latest_published_at: u64,
    latest_nonce: [u8; 16],
    seen_nonces: std::collections::BTreeSet<[u8; 16]>,
    nonce_order: std::collections::VecDeque<[u8; 16]>,
    evicted_at_latest: bool,
}

impl PeerReplayState {
    fn new(nonce: [u8; 16], published_at_secs: u64) -> Self {
        let mut seen_nonces = std::collections::BTreeSet::new();
        seen_nonces.insert(nonce);
        let mut nonce_order =
            std::collections::VecDeque::with_capacity(MAX_REPLAY_NONCES_PER_PEER_USIZE);
        nonce_order.push_back(nonce);
        Self {
            latest_published_at: published_at_secs,
            latest_nonce: nonce,
            seen_nonces,
            nonce_order,
            evicted_at_latest: false,
        }
    }

    fn record_fresh(&mut self, nonce: [u8; 16], published_at_secs: u64) {
        if published_at_secs > self.latest_published_at {
            // All strictly older timestamps are permanently rejected by
            // `published_at_secs < self.latest_published_at`, so we only need
            // to track nonces at the new `latest_published_at` timestamp.
            self.seen_nonces.clear();
            self.nonce_order.clear();
            self.latest_published_at = published_at_secs;
            self.evicted_at_latest = false;
        }
        if self.nonce_order.len() >= MAX_REPLAY_NONCES_PER_PEER_USIZE
            && let Some(evicted) = self.nonce_order.pop_front()
        {
            self.seen_nonces.remove(&evicted);
            self.evicted_at_latest = true;
        }
        self.seen_nonces.insert(nonce);
        self.nonce_order.push_back(nonce);
        self.latest_nonce = nonce;
    }
}

/// Mode controlling how [`BoundedReplayGuard`] handles an already-seen latest nonce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReplayCheckMode {
    /// Reject every previously seen nonce (used for server ingestion & explicit single-envelope checks).
    StrictRejectDuplicate,
    /// Permit idempotent re-reading of the exact latest `(peer_id, latest_nonce)` while still
    /// rejecting older nonces and timestamp rollbacks (used for atomic client discovery polls).
    AllowIdempotentLatest,
}

/// Bounded per-peer replay and timestamp-rollback guard for signed discovery announcements.
///
/// Bounding both total tracked peers (`max_peers`) and per-peer nonce rings prevents
/// both unbounded memory growth from ephemeral identities and cross-peer replay-eviction attacks.
#[derive(Clone, Debug)]
pub(crate) struct BoundedReplayGuard {
    max_peers: usize,
    peers: std::collections::BTreeMap<iroh::EndpointId, PeerReplayState>,
    peer_order: std::collections::VecDeque<iroh::EndpointId>,
}

impl BoundedReplayGuard {
    pub(crate) fn new(max_peers: usize) -> Self {
        let cap = max_peers.max(1);
        Self {
            max_peers: cap,
            peers: std::collections::BTreeMap::new(),
            peer_order: std::collections::VecDeque::with_capacity(
                cap.min(INITIAL_REPLAY_DEQUE_CAP),
            ),
        }
    }

    /// Verify and record `(peer_id, nonce, published_at_secs)` under `mode`.
    pub(crate) fn check_and_record_with_mode(
        &mut self,
        peer_id: iroh::EndpointId,
        nonce: [u8; 16],
        published_at_secs: u64,
        mode: ReplayCheckMode,
    ) -> crate::error::Result<()> {
        if let Some(state) = self.peers.get_mut(&peer_id) {
            if state.seen_nonces.contains(&nonce) {
                if mode == ReplayCheckMode::AllowIdempotentLatest
                    && nonce == state.latest_nonce
                    && published_at_secs == state.latest_published_at
                {
                    return Ok(());
                }
                return Err(crate::error::Failure::VerificationFailed(format!(
                    "replayed discovery announcement nonce from peer {peer_id}"
                )));
            }
            if published_at_secs < state.latest_published_at {
                return Err(crate::error::Failure::VerificationFailed(format!(
                    "stale discovery announcement timestamp rollback from peer {peer_id}: {published_at_secs} < {}",
                    state.latest_published_at
                )));
            }
            if state.evicted_at_latest && published_at_secs <= state.latest_published_at {
                return Err(crate::error::Failure::VerificationFailed(format!(
                    "same-second replay protection triggered for peer {peer_id} after per-peer nonce ring saturation at {}",
                    state.latest_published_at
                )));
            }
            state.record_fresh(nonce, published_at_secs);
            return Ok(());
        }

        if self.peers.len() >= self.max_peers
            && let Some(evicted_peer) = self.peer_order.pop_front()
        {
            self.peers.remove(&evicted_peer);
        }
        self.peers
            .insert(peer_id, PeerReplayState::new(nonce, published_at_secs));
        self.peer_order.push_back(peer_id);
        Ok(())
    }

    /// Strictly verify that `(peer_id, nonce)` has not been replayed and `published_at_secs`
    /// does not roll back behind the latest accepted timestamp for `peer_id`.
    pub(crate) fn check_and_record(
        &mut self,
        peer_id: iroh::EndpointId,
        nonce: [u8; 16],
        published_at_secs: u64,
    ) -> crate::error::Result<()> {
        self.check_and_record_with_mode(
            peer_id,
            nonce,
            published_at_secs,
            ReplayCheckMode::StrictRejectDuplicate,
        )
    }

    /// Check whether `(peer_id, nonce)` was already accepted in this guard.
    pub(crate) fn contains_nonce(&self, peer_id: iroh::EndpointId, nonce: [u8; 16]) -> bool {
        self.peers
            .get(&peer_id)
            .is_some_and(|state| state.seen_nonces.contains(&nonce))
    }

    /// Return the total number of tracked nonces across all peers.
    pub(crate) fn len_u64(&self) -> u64 {
        self.peers
            .values()
            .map(|state| state.seen_nonces.len() as u64)
            .sum()
    }

    /// Return the total number of tracked peers (bounded by `max_peers`).
    pub(crate) fn peer_count_u64(&self) -> u64 {
        self.peers.len() as u64
    }
}
