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
    MIN_BLINDED_EPOCH_SECS, MIN_BLINDED_TTL_SECS, SharedBlindedReplayGuard,
    VerifiedBlindedAnnouncement, derive_blinded_slot_key,
};
pub use rendezvous::{
    DEFAULT_RENDEZVOUS_CLOCK_SKEW_SECS, DEFAULT_RENDEZVOUS_MAX_PEERS,
    DEFAULT_RENDEZVOUS_TIMEOUT_SECS, DEFAULT_RENDEZVOUS_TTL_SECS, MAX_RENDEZVOUS_ADDRS_PER_PEER,
    MAX_RENDEZVOUS_CLOCK_SKEW_SECS, MAX_RENDEZVOUS_MESSAGE_BYTES,
    MAX_RENDEZVOUS_PEERS_PER_RESPONSE, MAX_RENDEZVOUS_PEERS_PER_TOPIC,
    MAX_RENDEZVOUS_REPLAY_NONCES, MAX_RENDEZVOUS_SERVERS, MAX_RENDEZVOUS_TIMEOUT_SECS,
    MAX_RENDEZVOUS_TOPICS, MAX_RENDEZVOUS_TTL_SECS, MIN_RENDEZVOUS_TTL_SECS,
    PrivateRendezvousConfig, RENDEZVOUS_ALPN, RENDEZVOUS_ANNOUNCEMENT_VERSION,
    RendezvousAnnouncement, RendezvousClient, RendezvousProtocolHandler, RendezvousReplayGuard,
    RendezvousRequest, RendezvousResponse, RendezvousServer, RendezvousServerConfig,
    SharedRendezvousReplayGuard, VerifiedRendezvousPeer, derive_rendezvous_topic_tag,
};

const HEX_CHARS_PER_BYTE: usize = 2;
const HEX_NIBBLE_SHIFT: u8 = 4;
const HEX_NIBBLE_MASK: u8 = 0x0f;
const HEX_ALPHA_OFFSET: u8 = 10;
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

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

/// Bounded replay and timestamp-rollback guard for signed discovery announcements.
#[derive(Clone, Debug)]
pub(crate) struct BoundedReplayGuard {
    capacity: usize,
    seen_nonces: std::collections::BTreeSet<(iroh::EndpointId, [u8; 16])>,
    order: std::collections::VecDeque<(iroh::EndpointId, [u8; 16])>,
    latest_published_at: std::collections::BTreeMap<iroh::EndpointId, u64>,
}

impl BoundedReplayGuard {
    pub(crate) fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            seen_nonces: std::collections::BTreeSet::new(),
            order: std::collections::VecDeque::with_capacity(cap.min(INITIAL_REPLAY_DEQUE_CAP)),
            latest_published_at: std::collections::BTreeMap::new(),
        }
    }

    /// Verify that `(peer_id, nonce)` has not been replayed and `published_at_secs`
    /// does not roll back behind the latest accepted timestamp for `peer_id`.
    pub(crate) fn check_and_record(
        &mut self,
        peer_id: iroh::EndpointId,
        nonce: [u8; 16],
        published_at_secs: u64,
    ) -> crate::error::Result<()> {
        let key = (peer_id, nonce);
        if self.seen_nonces.contains(&key) {
            return Err(crate::error::Failure::VerificationFailed(format!(
                "replayed discovery announcement nonce from peer {peer_id}"
            )));
        }
        if let Some(&prev_ts) = self.latest_published_at.get(&peer_id)
            && published_at_secs < prev_ts
        {
            return Err(crate::error::Failure::VerificationFailed(format!(
                "stale discovery announcement timestamp rollback from peer {peer_id}: {published_at_secs} < {prev_ts}"
            )));
        }
        if self.order.len() >= self.capacity
            && let Some(evicted) = self.order.pop_front()
        {
            self.seen_nonces.remove(&evicted);
        }
        self.seen_nonces.insert(key);
        self.order.push_back(key);
        self.latest_published_at
            .entry(peer_id)
            .and_modify(|ts| {
                if published_at_secs > *ts {
                    *ts = published_at_secs;
                }
            })
            .or_insert(published_at_secs);
        Ok(())
    }

    /// Check whether `(peer_id, nonce)` was already accepted in this guard.
    pub(crate) fn contains_nonce(&self, peer_id: iroh::EndpointId, nonce: [u8; 16]) -> bool {
        self.seen_nonces.contains(&(peer_id, nonce))
    }

    /// Return the number of tracked nonces.
    pub(crate) fn len_u64(&self) -> u64 {
        self.seen_nonces.len() as u64
    }
}
