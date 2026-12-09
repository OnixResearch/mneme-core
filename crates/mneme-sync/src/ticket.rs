//! Canonical, secret-free vault pairing tickets implementing [`iroh_tickets::Ticket`].
//!
//! A [`VaultPairingTicket`] carries only public connection hints (endpoint identity/addresses,
//! canonical vault ID, bounded scope list, secret-free discovery/relay configuration, and issue
//! timestamp). Secret keys (`iroh::SecretKey`, blinded DHT `namespace_key`, private rendezvous
//! `topic_key`) and capability tokens are NEVER included in a pairing ticket.

/// Wire format version for [`VaultPairingTicket`].
pub const PAIRING_TICKET_VERSION: u8 = 1;
/// Lowercase ASCII ticket kind prefix required by [`iroh_tickets::Ticket::KIND`].
pub const PAIRING_TICKET_KIND: &str = "mnemepair";
/// Maximum decoded binary payload size for one [`VaultPairingTicket`] (16 KiB).
pub const MAX_PAIRING_TICKET_BYTES: u64 = 16 * 1024;
/// Maximum UTF-8 byte length of a canonical `vault_id` in a pairing ticket.
pub const MAX_PAIRING_VAULT_ID_BYTES: u64 = 256;
/// Maximum number of scopes carried in one [`VaultPairingTicket`].
pub const MAX_PAIRING_SCOPES: u64 = 64;
/// Maximum number of transport addresses carried in the ticket's [`iroh::EndpointAddr`].
pub const MAX_PAIRING_ENDPOINT_ADDRS: u64 = 32;

const MAX_PAIRING_TICKET_BYTES_USIZE: usize = 16 * 1024;
const MAX_PAIRING_VAULT_ID_BYTES_USIZE: usize = 256;
const MAX_PAIRING_SCOPES_USIZE: usize = 64;
const MAX_PAIRING_ENDPOINT_ADDRS_USIZE: usize = 32;
// Base32 expands 5 bytes -> 8 ASCII chars; add kind prefix overhead and rounding slack.
const MAX_PAIRING_TICKET_STRING_BYTES_USIZE: usize =
    PAIRING_TICKET_KIND.len() + ((MAX_PAIRING_TICKET_BYTES_USIZE * 8) / 5) + 16;
const TOPIC_TAG_BYTES: usize = 32;
const BASE32_BITS_PER_CHAR: u8 = 5;
const BASE32_BYTE_BITS: u8 = 8;
const BASE32_QUANTUM_CHARS: usize = 8;
const BASE32_DIGIT_OFFSET: u8 = 26;
const BASE32_BYTE_MASK: u32 = 0xff;
const MAX_RENDEZVOUS_ADDRS_PER_PEER_USIZE: usize = 16;

/// Secret-free discovery configuration embedded inside a [`VaultPairingTicket`].
///
/// For [`crate::protocol::DiscoveryMode::BlindedDht`] and
/// [`crate::protocol::DiscoveryMode::PrivateRendezvous`], shared secret keys
/// (`namespace_key`, `topic_key`) are strictly excluded; private rendezvous carries only the
/// one-way public [`crate::discovery::derive_rendezvous_topic_tag`] digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairingDiscoveryMode {
    /// No LAN multicast or internet DHT; peers exchange addresses explicitly.
    OfflineLoopback,
    /// Local-first mDNS discovery on LAN.
    MdnsOnly,
    /// Local-first mDNS plus Mainline DHT address lookup.
    MdnsAndDht,
    /// Blinded DHT parameters without the shared `namespace_key` secret.
    BlindedDht {
        epoch_secs: u64,
        announcement_ttl_secs: u64,
        max_clock_skew_secs: u64,
        max_peers_per_query: u64,
    },
    /// Private rendezvous parameters carrying only the one-way `topic_tag` (never `topic_key`).
    PrivateRendezvous {
        topic_tag: [u8; TOPIC_TAG_BYTES],
        servers: Vec<iroh::EndpointAddr>,
        announcement_ttl_secs: u64,
        max_clock_skew_secs: u64,
        max_peers_per_query: u64,
        request_timeout_secs: u64,
    },
}

impl PairingDiscoveryMode {
    /// Convert a live [`crate::protocol::DiscoveryMode`] into its secret-free pairing form.
    pub fn from_discovery_mode(
        mode: &crate::protocol::DiscoveryMode,
    ) -> crate::error::Result<Self> {
        mode.validate()?;
        let converted = match mode {
            crate::protocol::DiscoveryMode::OfflineLoopback => Self::OfflineLoopback,
            crate::protocol::DiscoveryMode::MdnsOnly => Self::MdnsOnly,
            crate::protocol::DiscoveryMode::MdnsAndDht => Self::MdnsAndDht,
            crate::protocol::DiscoveryMode::BlindedDht(cfg) => Self::BlindedDht {
                epoch_secs: cfg.epoch_secs,
                announcement_ttl_secs: cfg.announcement_ttl_secs,
                max_clock_skew_secs: cfg.max_clock_skew_secs,
                max_peers_per_query: cfg.max_peers_per_query,
            },
            crate::protocol::DiscoveryMode::PrivateRendezvous(cfg) => Self::PrivateRendezvous {
                topic_tag: cfg.topic_tag(),
                servers: cfg.servers.clone(),
                announcement_ttl_secs: cfg.announcement_ttl_secs,
                max_clock_skew_secs: cfg.max_clock_skew_secs,
                max_peers_per_query: cfg.max_peers_per_query,
                request_timeout_secs: cfg.request_timeout_secs,
            },
        };
        converted.validate()?;
        Ok(converted)
    }

    /// Return `true` when this discovery mode enables ambient LAN mDNS or public Mainline DHT.
    pub const fn is_ambient(&self) -> bool {
        matches!(self, Self::MdnsOnly | Self::MdnsAndDht)
    }

    /// Validate all bounds and rendezvous server transport URLs fail-closed.
    pub fn validate(&self) -> crate::error::Result<()> {
        match self {
            Self::OfflineLoopback | Self::MdnsOnly | Self::MdnsAndDht => Ok(()),
            Self::BlindedDht {
                epoch_secs,
                announcement_ttl_secs,
                max_clock_skew_secs,
                max_peers_per_query,
            } => validate_blinded_params(
                *epoch_secs,
                *announcement_ttl_secs,
                *max_clock_skew_secs,
                *max_peers_per_query,
            ),
            Self::PrivateRendezvous {
                topic_tag,
                servers,
                announcement_ttl_secs,
                max_clock_skew_secs,
                max_peers_per_query,
                request_timeout_secs,
            } => validate_rendezvous_params(
                topic_tag,
                servers,
                *announcement_ttl_secs,
                *max_clock_skew_secs,
                *max_peers_per_query,
                *request_timeout_secs,
            ),
        }
    }
}

/// Canonical, versioned, secret-free vault pairing ticket implementing [`iroh_tickets::Ticket`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultPairingTicket {
    pub version: u8,
    pub endpoint: iroh::EndpointAddr,
    pub vault_id: String,
    pub scopes: Vec<mneme_core::ScopeId>,
    pub discovery: PairingDiscoveryMode,
    pub relay: crate::protocol::RelayPreference,
    pub issued_at_unix_secs: u64,
}

impl VaultPairingTicket {
    /// Construct a validated, canonically ordered [`VaultPairingTicket`].
    ///
    /// `vault_id` is trimmed, `scopes` are deduplicated and sorted canonically, and every URL,
    /// bound, and discovery/relay policy constraint is validated fail-closed.
    pub fn new(
        endpoint: iroh::EndpointAddr,
        vault_id: impl Into<String>,
        scopes: Vec<mneme_core::ScopeId>,
        discovery: PairingDiscoveryMode,
        relay: crate::protocol::RelayPreference,
        issued_at_unix_secs: u64,
    ) -> crate::error::Result<Self> {
        let canonical_vault_id = vault_id.into().trim().to_owned();
        let mut canonical_scopes = scopes;
        canonical_scopes.sort();
        canonical_scopes.dedup();

        let ticket = Self {
            version: PAIRING_TICKET_VERSION,
            endpoint,
            vault_id: canonical_vault_id,
            scopes: canonical_scopes,
            discovery,
            relay,
            issued_at_unix_secs,
        };
        ticket.validate()?;
        let encoded_len = iroh_tickets::Ticket::encode_bytes(&ticket).len();
        if encoded_len > MAX_PAIRING_TICKET_BYTES_USIZE {
            return Err(crate::error::Failure::SizeLimitExceeded {
                actual_bytes: encoded_len as u64,
                limit_bytes: MAX_PAIRING_TICKET_BYTES,
            });
        }
        Ok(ticket)
    }

    /// Validate every field, bound, URL hygiene rule, and cross-field policy constraint fail-closed.
    pub fn validate(&self) -> crate::error::Result<()> {
        if self.version != PAIRING_TICKET_VERSION {
            return Err(crate::error::Failure::Protocol(format!(
                "unsupported pairing ticket version {}",
                self.version
            )));
        }
        validate_vault_id(&self.vault_id)?;
        validate_scopes(&self.scopes)?;
        validate_endpoint_addr(&self.endpoint, MAX_PAIRING_ENDPOINT_ADDRS_USIZE, "endpoint")?;
        validate_relay_preference(&self.relay)?;
        self.discovery.validate()?;
        validate_ticket_relay_compatibility(&self.endpoint, &self.discovery, &self.relay)?;
        Ok(())
    }

    /// Validate this ticket and encode it into its canonical `mnemepair...` string form.
    pub fn encode_checked(&self) -> crate::error::Result<String> {
        self.validate()?;
        let bytes = iroh_tickets::Ticket::encode_bytes(self);
        if bytes.len() > MAX_PAIRING_TICKET_BYTES_USIZE {
            return Err(crate::error::Failure::SizeLimitExceeded {
                actual_bytes: bytes.len() as u64,
                limit_bytes: MAX_PAIRING_TICKET_BYTES,
            });
        }
        Ok(iroh_tickets::Ticket::encode_string(self))
    }

    /// Decode a canonical pairing ticket string and enforce that its `vault_id` matches `expected_vault_id`.
    pub fn decode_for_vault(raw: &str, expected_vault_id: &str) -> crate::error::Result<Self> {
        decode_for_vault(raw, expected_vault_id)
    }
}

/// Decode a canonical [`VaultPairingTicket`] string and fail closed on any parse, validation,
/// size-bound, or cross-vault mismatch error.
pub fn decode_for_vault(
    raw: &str,
    expected_vault_id: &str,
) -> crate::error::Result<VaultPairingTicket> {
    let expected = expected_vault_id.trim();
    validate_vault_id(expected)?;
    if raw.len() > MAX_PAIRING_TICKET_STRING_BYTES_USIZE {
        return Err(crate::error::Failure::SizeLimitExceeded {
            actual_bytes: raw.len() as u64,
            limit_bytes: MAX_PAIRING_TICKET_STRING_BYTES_USIZE as u64,
        });
    }
    let ticket =
        <VaultPairingTicket as iroh_tickets::Ticket>::decode_string(raw).map_err(|error| {
            crate::error::Failure::Protocol(format!("decode vault pairing ticket: {error}"))
        })?;
    if ticket.vault_id != expected {
        return Err(crate::error::Failure::Protocol(format!(
            "pairing ticket vault '{}' does not match expected vault '{expected}'",
            ticket.vault_id
        )));
    }
    Ok(ticket)
}

impl std::fmt::Display for VaultPairingTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&iroh_tickets::Ticket::encode_string(self))
    }
}

impl std::str::FromStr for VaultPairingTicket {
    type Err = iroh_tickets::ParseError;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        if s.len() > MAX_PAIRING_TICKET_STRING_BYTES_USIZE {
            return Err(iroh_tickets::ParseError::verification_failed(
                "pairing ticket string exceeds maximum size",
            ));
        }
        iroh_tickets::Ticket::decode_string(s)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct WireEndpointAddr {
    id: iroh::EndpointId,
    addrs: Vec<iroh::TransportAddr>,
}

impl WireEndpointAddr {
    fn from_iroh(addr: &iroh::EndpointAddr) -> Self {
        Self {
            id: addr.id,
            addrs: addr.addrs.iter().cloned().collect(),
        }
    }

    fn into_iroh_checked(
        self,
        max_addrs: usize,
    ) -> std::result::Result<iroh::EndpointAddr, &'static str> {
        if self.addrs.len() > max_addrs {
            return Err("pairing ticket endpoint address count exceeds bound");
        }
        for pair in self.addrs.windows(2) {
            if let [left, right] = pair
                && left >= right
            {
                return Err("pairing ticket endpoint addresses must be strictly sorted and unique");
            }
        }
        Ok(iroh::EndpointAddr::from_parts(self.id, self.addrs))
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
enum WireRelayPreference {
    Disabled,
    Default,
    Custom(iroh::RelayUrl),
    PrivateOnly(Vec<iroh::RelayUrl>),
}

impl WireRelayPreference {
    fn from_relay(relay: &crate::protocol::RelayPreference) -> Self {
        match relay {
            crate::protocol::RelayPreference::Disabled => Self::Disabled,
            crate::protocol::RelayPreference::Default => Self::Default,
            crate::protocol::RelayPreference::Custom(url) => Self::Custom(url.clone()),
            crate::protocol::RelayPreference::PrivateOnly(allowlist) => {
                Self::PrivateOnly(allowlist.relay_urls().cloned().collect())
            }
        }
    }

    fn into_relay(self) -> std::result::Result<crate::protocol::RelayPreference, &'static str> {
        match self {
            Self::Disabled => Ok(crate::protocol::RelayPreference::Disabled),
            Self::Default => Ok(crate::protocol::RelayPreference::Default),
            Self::Custom(url) => {
                validate_safe_relay_url(&url)?;
                Ok(crate::protocol::RelayPreference::Custom(url))
            }
            Self::PrivateOnly(urls) => {
                let raw_len = urls.len();
                let allowlist = crate::protocol::PrivateRelayAllowlist::new(urls.clone())
                    .map_err(|_| "invalid private relay allowlist in pairing ticket")?;
                let canonical: Vec<iroh::RelayUrl> = allowlist.relay_urls().cloned().collect();
                if canonical.len() != raw_len || canonical != urls {
                    return Err("non-canonical private relay allowlist in pairing ticket");
                }
                Ok(crate::protocol::RelayPreference::PrivateOnly(allowlist))
            }
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
enum WireDiscoveryMode {
    OfflineLoopback,
    MdnsOnly,
    MdnsAndDht,
    BlindedDht {
        epoch_secs: u64,
        announcement_ttl_secs: u64,
        max_clock_skew_secs: u64,
        max_peers_per_query: u64,
    },
    PrivateRendezvous {
        topic_tag: [u8; TOPIC_TAG_BYTES],
        servers: Vec<WireEndpointAddr>,
        announcement_ttl_secs: u64,
        max_clock_skew_secs: u64,
        max_peers_per_query: u64,
        request_timeout_secs: u64,
    },
}

impl WireDiscoveryMode {
    fn from_pairing(mode: &PairingDiscoveryMode) -> Self {
        match mode {
            PairingDiscoveryMode::OfflineLoopback => Self::OfflineLoopback,
            PairingDiscoveryMode::MdnsOnly => Self::MdnsOnly,
            PairingDiscoveryMode::MdnsAndDht => Self::MdnsAndDht,
            PairingDiscoveryMode::BlindedDht {
                epoch_secs,
                announcement_ttl_secs,
                max_clock_skew_secs,
                max_peers_per_query,
            } => Self::BlindedDht {
                epoch_secs: *epoch_secs,
                announcement_ttl_secs: *announcement_ttl_secs,
                max_clock_skew_secs: *max_clock_skew_secs,
                max_peers_per_query: *max_peers_per_query,
            },
            PairingDiscoveryMode::PrivateRendezvous {
                topic_tag,
                servers,
                announcement_ttl_secs,
                max_clock_skew_secs,
                max_peers_per_query,
                request_timeout_secs,
            } => Self::PrivateRendezvous {
                topic_tag: *topic_tag,
                servers: servers.iter().map(WireEndpointAddr::from_iroh).collect(),
                announcement_ttl_secs: *announcement_ttl_secs,
                max_clock_skew_secs: *max_clock_skew_secs,
                max_peers_per_query: *max_peers_per_query,
                request_timeout_secs: *request_timeout_secs,
            },
        }
    }

    fn into_pairing_checked(self) -> std::result::Result<PairingDiscoveryMode, &'static str> {
        match self {
            Self::OfflineLoopback => Ok(PairingDiscoveryMode::OfflineLoopback),
            Self::MdnsOnly => Ok(PairingDiscoveryMode::MdnsOnly),
            Self::MdnsAndDht => Ok(PairingDiscoveryMode::MdnsAndDht),
            Self::BlindedDht {
                epoch_secs,
                announcement_ttl_secs,
                max_clock_skew_secs,
                max_peers_per_query,
            } => Ok(PairingDiscoveryMode::BlindedDht {
                epoch_secs,
                announcement_ttl_secs,
                max_clock_skew_secs,
                max_peers_per_query,
            }),
            Self::PrivateRendezvous {
                topic_tag,
                servers,
                announcement_ttl_secs,
                max_clock_skew_secs,
                max_peers_per_query,
                request_timeout_secs,
            } => {
                let mut decoded_servers = Vec::with_capacity(servers.len());
                for server in servers {
                    decoded_servers
                        .push(server.into_iroh_checked(MAX_RENDEZVOUS_ADDRS_PER_PEER_USIZE)?);
                }
                Ok(PairingDiscoveryMode::PrivateRendezvous {
                    topic_tag,
                    servers: decoded_servers,
                    announcement_ttl_secs,
                    max_clock_skew_secs,
                    max_peers_per_query,
                    request_timeout_secs,
                })
            }
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct WirePairingTicket {
    version: u8,
    endpoint: WireEndpointAddr,
    vault_id: String,
    scopes: Vec<String>,
    discovery: WireDiscoveryMode,
    relay: WireRelayPreference,
    issued_at_unix_secs: u64,
}

impl iroh_tickets::Ticket for VaultPairingTicket {
    const KIND: &'static str = PAIRING_TICKET_KIND;

    fn encode_bytes(&self) -> Vec<u8> {
        let mut canonical_scopes = self.scopes.clone();
        canonical_scopes.sort();
        canonical_scopes.dedup();
        let wire = WirePairingTicket {
            version: self.version,
            endpoint: WireEndpointAddr::from_iroh(&self.endpoint),
            vault_id: self.vault_id.trim().to_owned(),
            scopes: canonical_scopes.iter().map(ToString::to_string).collect(),
            discovery: WireDiscoveryMode::from_pairing(&self.discovery),
            relay: WireRelayPreference::from_relay(&self.relay),
            issued_at_unix_secs: self.issued_at_unix_secs,
        };
        postcard::to_stdvec(&wire).unwrap_or_default()
    }

    fn decode_bytes(bytes: &[u8]) -> std::result::Result<Self, iroh_tickets::ParseError> {
        let Some(&first_byte) = bytes.first() else {
            return Err(iroh_tickets::ParseError::verification_failed(
                "pairing ticket payload is empty",
            ));
        };
        if bytes.len() > MAX_PAIRING_TICKET_BYTES_USIZE {
            return Err(iroh_tickets::ParseError::verification_failed(
                "pairing ticket payload exceeds maximum size",
            ));
        }
        if first_byte != PAIRING_TICKET_VERSION {
            return Err(iroh_tickets::ParseError::verification_failed(
                "unsupported pairing ticket version",
            ));
        }
        let (wire, remaining) = postcard::take_from_bytes::<WirePairingTicket>(bytes)?;
        if !remaining.is_empty() {
            return Err(iroh_tickets::ParseError::verification_failed(
                "pairing ticket contains trailing bytes",
            ));
        }
        if wire.version != PAIRING_TICKET_VERSION {
            return Err(iroh_tickets::ParseError::verification_failed(
                "unsupported pairing ticket version",
            ));
        }
        if wire.scopes.is_empty() || wire.scopes.len() > MAX_PAIRING_SCOPES_USIZE {
            return Err(iroh_tickets::ParseError::verification_failed(
                "pairing ticket scopes must be non-empty and bounded",
            ));
        }
        let mut scopes = Vec::with_capacity(wire.scopes.len());
        for scope_text in &wire.scopes {
            let parsed = crate::protocol::parse_scope_id(scope_text).map_err(|_| {
                iroh_tickets::ParseError::verification_failed("invalid scope in pairing ticket")
            })?;
            if let Some(prev) = scopes.last()
                && parsed <= *prev
            {
                return Err(iroh_tickets::ParseError::verification_failed(
                    "pairing ticket scopes must be strictly sorted and unique",
                ));
            }
            scopes.push(parsed);
        }
        let endpoint = wire
            .endpoint
            .into_iroh_checked(MAX_PAIRING_ENDPOINT_ADDRS_USIZE)
            .map_err(iroh_tickets::ParseError::verification_failed)?;
        let discovery = wire
            .discovery
            .into_pairing_checked()
            .map_err(iroh_tickets::ParseError::verification_failed)?;
        let relay = wire
            .relay
            .into_relay()
            .map_err(iroh_tickets::ParseError::verification_failed)?;
        let ticket = Self {
            version: wire.version,
            endpoint,
            vault_id: wire.vault_id,
            scopes,
            discovery,
            relay,
            issued_at_unix_secs: wire.issued_at_unix_secs,
        };
        ticket.validate().map_err(|_| {
            iroh_tickets::ParseError::verification_failed(
                "pairing ticket failed fail-closed validation",
            )
        })?;
        if Self::encode_bytes(&ticket) != bytes {
            return Err(iroh_tickets::ParseError::verification_failed(
                "pairing ticket wire encoding is not canonical",
            ));
        }
        Ok(ticket)
    }

    fn decode_string(s: &str) -> std::result::Result<Self, iroh_tickets::ParseError> {
        if s.len() > MAX_PAIRING_TICKET_STRING_BYTES_USIZE {
            return Err(iroh_tickets::ParseError::verification_failed(
                "pairing ticket string exceeds maximum size",
            ));
        }
        let Some(rest) = s.strip_prefix(Self::KIND) else {
            return Err(iroh_tickets::ParseError::wrong_prefix(Self::KIND));
        };
        let bytes = decode_lowercase_base32_nopad(rest)
            .map_err(iroh_tickets::ParseError::verification_failed)?;
        let ticket = Self::decode_bytes(&bytes)?;
        if Self::encode_string(&ticket) != s {
            return Err(iroh_tickets::ParseError::verification_failed(
                "pairing ticket string encoding is not canonical",
            ));
        }
        Ok(ticket)
    }
}

fn decode_lowercase_base32_nopad(input: &str) -> std::result::Result<Vec<u8>, &'static str> {
    if input.is_empty() {
        return Err("pairing ticket payload is empty");
    }
    if matches!(input.len() % BASE32_QUANTUM_CHARS, 1 | 3 | 6) {
        return Err("invalid base32 pairing ticket length");
    }
    let capacity =
        (input.len() * usize::from(BASE32_BITS_PER_CHAR)) / usize::from(BASE32_BYTE_BITS);
    if capacity > MAX_PAIRING_TICKET_BYTES_USIZE {
        return Err("pairing ticket payload exceeds maximum size");
    }
    let mut out = Vec::with_capacity(capacity);
    let mut buffer: u32 = 0;
    let mut bits: u8 = 0;
    for byte in input.bytes() {
        let digit = match byte {
            b'a'..=b'z' => byte - b'a',
            b'2'..=b'7' => (byte - b'2') + BASE32_DIGIT_OFFSET,
            _ => return Err("pairing ticket string must use strict lowercase base32"),
        };
        buffer = (buffer << BASE32_BITS_PER_CHAR) | u32::from(digit);
        bits += BASE32_BITS_PER_CHAR;
        if bits >= BASE32_BYTE_BITS {
            bits -= BASE32_BYTE_BITS;
            let value = ((buffer >> bits) & BASE32_BYTE_MASK) as u8;
            out.push(value);
            buffer &= (1_u32 << bits) - 1;
        }
    }
    if bits > 0 && buffer != 0 {
        return Err("non-canonical base32 padding bits in pairing ticket");
    }
    Ok(out)
}

fn validate_vault_id(vault_id: &str) -> crate::error::Result<()> {
    if vault_id.is_empty() {
        return Err(crate::error::Failure::InvalidConfig(
            "pairing ticket vault_id must not be empty".to_owned(),
        ));
    }
    if vault_id != vault_id.trim() {
        return Err(crate::error::Failure::InvalidConfig(
            "pairing ticket vault_id must not have leading or trailing whitespace".to_owned(),
        ));
    }
    if vault_id.len() > MAX_PAIRING_VAULT_ID_BYTES_USIZE {
        return Err(crate::error::Failure::SizeLimitExceeded {
            actual_bytes: vault_id.len() as u64,
            limit_bytes: MAX_PAIRING_VAULT_ID_BYTES,
        });
    }
    if vault_id.chars().any(char::is_control) {
        return Err(crate::error::Failure::InvalidConfig(
            "pairing ticket vault_id must not contain control characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_scopes(scopes: &[mneme_core::ScopeId]) -> crate::error::Result<()> {
    if scopes.is_empty() {
        return Err(crate::error::Failure::InvalidConfig(
            "pairing ticket must authorize at least one scope".to_owned(),
        ));
    }
    if scopes.len() > MAX_PAIRING_SCOPES_USIZE {
        return Err(crate::error::Failure::InvalidConfig(format!(
            "pairing ticket scope count {} exceeds maximum {MAX_PAIRING_SCOPES}",
            scopes.len()
        )));
    }
    for pair in scopes.windows(2) {
        if let [left, right] = pair
            && left >= right
        {
            return Err(crate::error::Failure::InvalidConfig(
                "pairing ticket scopes must be canonically sorted and deduplicated".to_owned(),
            ));
        }
    }
    Ok(())
}

fn validate_safe_relay_url(url: &iroh::RelayUrl) -> std::result::Result<(), &'static str> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err("relay URL must not carry credentials");
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("relay URL must not carry a query or fragment");
    }
    if !matches!(url.scheme(), "http" | "https") {
        return Err("relay URL must use http or https");
    }
    let host = url.host_str().ok_or("relay URL must name a host")?;
    let trimmed_host = host.strip_suffix('.').unwrap_or(host);
    if trimmed_host.is_empty() {
        return Err("relay URL must name a host");
    }
    if url.port_or_known_default().is_none() {
        return Err("relay URL must have a known port");
    }
    Ok(())
}

fn validate_endpoint_addr(
    addr: &iroh::EndpointAddr,
    max_addrs: usize,
    label: &str,
) -> crate::error::Result<()> {
    if addr.addrs.len() > max_addrs {
        return Err(crate::error::Failure::InvalidConfig(format!(
            "pairing ticket {label} address count {} exceeds maximum {max_addrs}",
            addr.addrs.len()
        )));
    }
    for transport in &addr.addrs {
        if let iroh::TransportAddr::Relay(url) = transport
            && let Err(reason) = validate_safe_relay_url(url)
        {
            return Err(crate::error::Failure::InvalidConfig(format!(
                "pairing ticket {label} {reason}"
            )));
        }
    }
    Ok(())
}

fn validate_relay_preference(relay: &crate::protocol::RelayPreference) -> crate::error::Result<()> {
    match relay {
        crate::protocol::RelayPreference::Disabled
        | crate::protocol::RelayPreference::Default
        | crate::protocol::RelayPreference::PrivateOnly(_) => Ok(()),
        crate::protocol::RelayPreference::Custom(url) => {
            validate_safe_relay_url(url).map_err(|reason| {
                crate::error::Failure::InvalidConfig(format!("pairing ticket custom {reason}"))
            })
        }
    }
}

fn validate_blinded_params(
    epoch_secs: u64,
    announcement_ttl_secs: u64,
    max_clock_skew_secs: u64,
    max_peers_per_query: u64,
) -> crate::error::Result<()> {
    if !(crate::discovery::MIN_BLINDED_EPOCH_SECS..=crate::discovery::MAX_BLINDED_EPOCH_SECS)
        .contains(&epoch_secs)
    {
        return Err(crate::error::Failure::InvalidConfig(
            "pairing ticket blinded epoch_secs out of bounds".to_owned(),
        ));
    }
    if !(crate::discovery::MIN_BLINDED_TTL_SECS..=crate::discovery::MAX_BLINDED_TTL_SECS)
        .contains(&announcement_ttl_secs)
    {
        return Err(crate::error::Failure::InvalidConfig(
            "pairing ticket blinded announcement_ttl_secs out of bounds".to_owned(),
        ));
    }
    let max_ttl = epoch_secs.saturating_mul(crate::discovery::MAX_BLINDED_TTL_TO_EPOCH_RATIO);
    if announcement_ttl_secs > max_ttl {
        return Err(crate::error::Failure::InvalidConfig(
            "pairing ticket blinded announcement_ttl_secs exceeds epoch ratio".to_owned(),
        ));
    }
    if max_clock_skew_secs > crate::discovery::MAX_BLINDED_CLOCK_SKEW_SECS {
        return Err(crate::error::Failure::InvalidConfig(
            "pairing ticket blinded max_clock_skew_secs out of bounds".to_owned(),
        ));
    }
    if max_peers_per_query == 0
        || max_peers_per_query > crate::discovery::MAX_BLINDED_PEERS_PER_QUERY
    {
        return Err(crate::error::Failure::InvalidConfig(
            "pairing ticket blinded max_peers_per_query out of bounds".to_owned(),
        ));
    }
    Ok(())
}

fn validate_rendezvous_params(
    topic_tag: &[u8; TOPIC_TAG_BYTES],
    servers: &[iroh::EndpointAddr],
    announcement_ttl_secs: u64,
    max_clock_skew_secs: u64,
    max_peers_per_query: u64,
    request_timeout_secs: u64,
) -> crate::error::Result<()> {
    if topic_tag.iter().all(|byte| *byte == 0) {
        return Err(crate::error::Failure::InvalidConfig(
            "pairing ticket rendezvous topic_tag must not be all zeros".to_owned(),
        ));
    }
    if servers.is_empty() || (servers.len() as u64) > crate::discovery::MAX_RENDEZVOUS_SERVERS {
        return Err(crate::error::Failure::InvalidConfig(
            "pairing ticket rendezvous server count out of bounds".to_owned(),
        ));
    }
    let max_server_addrs = usize::try_from(crate::discovery::MAX_RENDEZVOUS_ADDRS_PER_PEER)
        .map_err(|_| {
            crate::error::Failure::InvalidConfig(
                "rendezvous max server addresses overflow".to_owned(),
            )
        })?;
    for (index, server) in servers.iter().enumerate() {
        if server.addrs.is_empty() {
            return Err(crate::error::Failure::InvalidConfig(format!(
                "pairing ticket rendezvous server #{index} must specify at least one address"
            )));
        }
        validate_endpoint_addr(server, max_server_addrs, "rendezvous server")?;
    }
    if !(crate::discovery::MIN_RENDEZVOUS_TTL_SECS..=crate::discovery::MAX_RENDEZVOUS_TTL_SECS)
        .contains(&announcement_ttl_secs)
    {
        return Err(crate::error::Failure::InvalidConfig(
            "pairing ticket rendezvous announcement_ttl_secs out of bounds".to_owned(),
        ));
    }
    if max_clock_skew_secs > crate::discovery::MAX_RENDEZVOUS_CLOCK_SKEW_SECS {
        return Err(crate::error::Failure::InvalidConfig(
            "pairing ticket rendezvous max_clock_skew_secs out of bounds".to_owned(),
        ));
    }
    if max_peers_per_query == 0
        || max_peers_per_query > crate::discovery::MAX_RENDEZVOUS_PEERS_PER_RESPONSE
    {
        return Err(crate::error::Failure::InvalidConfig(
            "pairing ticket rendezvous max_peers_per_query out of bounds".to_owned(),
        ));
    }
    if request_timeout_secs == 0
        || request_timeout_secs > crate::discovery::MAX_RENDEZVOUS_TIMEOUT_SECS
    {
        return Err(crate::error::Failure::InvalidConfig(
            "pairing ticket rendezvous request_timeout_secs out of bounds".to_owned(),
        ));
    }
    Ok(())
}

fn validate_ticket_relay_compatibility(
    endpoint: &iroh::EndpointAddr,
    discovery: &PairingDiscoveryMode,
    relay: &crate::protocol::RelayPreference,
) -> crate::error::Result<()> {
    match relay {
        crate::protocol::RelayPreference::Disabled => {
            if endpoint.relay_urls().next().is_some() {
                return Err(crate::error::Failure::InvalidConfig(
                    "pairing ticket endpoint carries a relay URL while relays are disabled"
                        .to_owned(),
                ));
            }
            if let PairingDiscoveryMode::PrivateRendezvous { servers, .. } = discovery {
                for (index, server) in servers.iter().enumerate() {
                    if server.relay_urls().next().is_some() {
                        return Err(crate::error::Failure::InvalidConfig(format!(
                            "pairing ticket rendezvous server #{index} carries a relay URL while relays are disabled"
                        )));
                    }
                }
            }
        }
        crate::protocol::RelayPreference::PrivateOnly(allowlist) => {
            if discovery.is_ambient() {
                return Err(crate::error::Failure::InvalidConfig(
                    "pairing ticket private-only relays refuse ambient discovery".to_owned(),
                ));
            }
            if !allowlist.permits_endpoint_addr(endpoint) {
                return Err(crate::error::Failure::InvalidConfig(
                    "pairing ticket endpoint carries a relay URL outside PrivateOnly allowlist"
                        .to_owned(),
                ));
            }
            if let PairingDiscoveryMode::PrivateRendezvous { servers, .. } = discovery {
                for (index, server) in servers.iter().enumerate() {
                    if !allowlist.permits_endpoint_addr(server) {
                        return Err(crate::error::Failure::InvalidConfig(format!(
                            "pairing ticket rendezvous server #{index} carries a relay URL outside PrivateOnly allowlist"
                        )));
                    }
                }
            }
        }
        crate::protocol::RelayPreference::Default | crate::protocol::RelayPreference::Custom(_) => {
        }
    }
    Ok(())
}
