//! Hardened, allowlist-enforced `iroh-ping` protocol handler and RTT probe.
//!
//! Wire-compatible with upstream `iroh-ping 1.0` (`iroh_ping::ALPN` = `b"iroh/ping/0"` and
//! `iroh_ping::Metrics`), without upstream `iroh_ping::Ping`'s `println!` stdout pollution
//! or `assert_eq!` panics on untrusted wire bytes.

/// ALPN identifier shared with upstream `iroh-ping 1.0` (`b"iroh/ping/0"`).
pub const PING_ALPN: &[u8] = iroh_ping::ALPN;
/// Default timeout in seconds for an inbound or outbound ping round-trip.
pub const DEFAULT_PING_TIMEOUT_SECS: u64 = 5;
/// Maximum concurrent inbound ping connections accepted by one [`crate::SyncNode`].
pub const MAX_CONCURRENT_PING_CONNECTIONS: u64 = 64;

const PING_REQUEST_BYTES: &[u8] = b"PING";
const PING_RESPONSE_BYTES: &[u8] = b"PONG";
const MAX_PING_FRAME_READ_BYTES: usize = 5;
const PING_STREAM_TIMEOUT_SECS: u64 = 5;
const PING_CLOSE_WAIT_MS: u64 = 1_000;
const MAX_CONCURRENT_PING_SEMAPHORE: usize = 64;
const PING_OK_CLOSE_CODE: u32 = 0;
const PING_PROTOCOL_ERROR_CLOSE_CODE: u32 = 400;
const PING_UNAUTHORIZED_CLOSE_CODE: u32 = 403;
const PING_RATE_LIMITED_CLOSE_CODE: u32 = 429;

/// Measured round-trip latency from one verified `iroh/ping/0` probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerPingReport {
    pub peer: iroh::EndpointId,
    pub rtt: std::time::Duration,
}

/// Hardened `iroh/ping/0` protocol handler enforcing [`crate::protocol::CapabilityAuthorizer`]
/// before reading any bytes from the peer.
#[derive(Clone)]
pub struct AllowlistedPingProtocol {
    auth: crate::protocol::CapabilityAuthorizer,
    metrics: std::sync::Arc<iroh_ping::Metrics>,
    status: crate::watch::SharedNodeStatus,
    connection_limit: std::sync::Arc<tokio::sync::Semaphore>,
}

impl std::fmt::Debug for AllowlistedPingProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AllowlistedPingProtocol")
            .field("pings_sent", &self.metrics.pings_sent.get())
            .field("pings_recv", &self.metrics.pings_recv.get())
            .finish()
    }
}

impl AllowlistedPingProtocol {
    pub(crate) fn new(
        auth: crate::protocol::CapabilityAuthorizer,
        metrics: std::sync::Arc<iroh_ping::Metrics>,
        status: crate::watch::SharedNodeStatus,
    ) -> Self {
        Self {
            auth,
            metrics,
            status,
            connection_limit: std::sync::Arc::new(tokio::sync::Semaphore::new(
                MAX_CONCURRENT_PING_SEMAPHORE,
            )),
        }
    }

    /// Return the shared `iroh-ping` metrics group tracking valid pings sent and received.
    pub const fn metrics(&self) -> &std::sync::Arc<iroh_ping::Metrics> {
        &self.metrics
    }
}

impl iroh::protocol::ProtocolHandler for AllowlistedPingProtocol {
    async fn accept(
        &self,
        connection: iroh::endpoint::Connection,
    ) -> std::result::Result<(), iroh::protocol::AcceptError> {
        let remote = connection.remote_id();
        if !self
            .auth
            .permits_connection(remote, crate::capability::CapabilityAuthority::ReadOnly)
        {
            self.status.remove_peer(remote);
            connection.close(
                iroh::endpoint::VarInt::from_u32(PING_UNAUTHORIZED_CLOSE_CODE),
                b"peer not authorized",
            );
            return Err(iroh::protocol::AcceptError::from_err(
                crate::error::Failure::UnauthorizedPeer(remote.to_string()),
            ));
        }

        let Ok(_permit) = std::sync::Arc::clone(&self.connection_limit).try_acquire_owned() else {
            connection.close(
                iroh::endpoint::VarInt::from_u32(PING_RATE_LIMITED_CLOSE_CODE),
                b"ping connection capacity exceeded",
            );
            return Err(iroh::protocol::AcceptError::from_err(
                crate::error::Failure::Transport("ping connection capacity exceeded".to_owned()),
            ));
        };

        tracing::debug!(remote = %remote, "accepted ping connection");
        let exchange_budget = std::time::Duration::from_secs(PING_STREAM_TIMEOUT_SECS);
        let exchange = tokio::time::timeout(
            exchange_budget,
            handle_ping_exchange(&connection, &self.metrics, &self.status, remote),
        )
        .await;
        match exchange {
            Ok(Ok(())) => {
                if tokio::time::timeout(
                    std::time::Duration::from_millis(PING_CLOSE_WAIT_MS),
                    connection.closed(),
                )
                .await
                .is_err()
                {
                    connection.close(
                        iroh::endpoint::VarInt::from_u32(PING_OK_CLOSE_CODE),
                        b"ping complete",
                    );
                }
                Ok(())
            }
            Ok(Err(error)) => {
                connection.close(
                    iroh::endpoint::VarInt::from_u32(PING_PROTOCOL_ERROR_CLOSE_CODE),
                    b"invalid ping request",
                );
                Err(iroh::protocol::AcceptError::from_err(error))
            }
            Err(_) => {
                connection.close(
                    iroh::endpoint::VarInt::from_u32(PING_PROTOCOL_ERROR_CLOSE_CODE),
                    b"ping stream timed out",
                );
                Err(iroh::protocol::AcceptError::from_err(
                    crate::error::Failure::Transport("inbound ping stream timed out".to_owned()),
                ))
            }
        }
    }
}

async fn handle_ping_exchange(
    connection: &iroh::endpoint::Connection,
    metrics: &std::sync::Arc<iroh_ping::Metrics>,
    status: &crate::watch::SharedNodeStatus,
    remote: iroh::EndpointId,
) -> crate::error::Result<()> {
    let (mut send, mut recv) = connection.accept_bi().await.map_err(|error| {
        crate::error::Failure::Transport(format!("accept ping bi-stream: {error}"))
    })?;
    let req = recv
        .read_to_end(MAX_PING_FRAME_READ_BYTES)
        .await
        .map_err(|error| {
            crate::error::Failure::Protocol(format!("read ping request frame: {error}"))
        })?;
    if req.as_slice() != PING_REQUEST_BYTES {
        return Err(crate::error::Failure::Protocol(format!(
            "malformed ping frame of {} bytes from {remote}",
            req.len()
        )));
    }
    metrics.pings_recv.inc();
    status.record_peer_connected(remote);
    send.write_all(PING_RESPONSE_BYTES).await.map_err(|error| {
        crate::error::Failure::Transport(format!("write pong response: {error}"))
    })?;
    send.finish().map_err(|error| {
        crate::error::Failure::Transport(format!("finish pong stream: {error}"))
    })?;
    Ok(())
}

#[allow(unknown_lints, ambient_clock)] // monotonic RTT measurement on live QUIC ping probe
fn monotonic_now() -> std::time::Instant {
    std::time::Instant::now()
}

fn is_unauthorized_close(reason: &iroh::endpoint::ConnectionError) -> bool {
    matches!(
        reason,
        iroh::endpoint::ConnectionError::ApplicationClosed(frame)
            if frame.error_code == iroh::endpoint::VarInt::from_u32(PING_UNAUTHORIZED_CLOSE_CODE)
    )
}

fn map_ping_stream_failure(
    peer: iroh::EndpointId,
    conn: &iroh::endpoint::Connection,
    close_reason: Option<&iroh::endpoint::ConnectionError>,
    fallback: crate::error::Failure,
) -> crate::error::Failure {
    if close_reason.is_some_and(is_unauthorized_close)
        || conn
            .close_reason()
            .as_ref()
            .is_some_and(is_unauthorized_close)
    {
        return crate::error::Failure::UnauthorizedPeer(peer.to_string());
    }
    fallback
}

pub(crate) async fn execute_ping(
    endpoint: &iroh::Endpoint,
    target: iroh::EndpointAddr,
    timeout: std::time::Duration,
    metrics: &std::sync::Arc<iroh_ping::Metrics>,
    status: &crate::watch::SharedNodeStatus,
) -> crate::error::Result<PeerPingReport> {
    if timeout.is_zero() {
        return Err(crate::error::Failure::InvalidConfig(
            "ping timeout must be greater than zero".to_owned(),
        ));
    }
    let peer = target.id;
    let rtt = tokio::time::timeout(timeout, async move {
        let conn = endpoint
            .connect(target, PING_ALPN)
            .await
            .map_err(|error| crate::error::Failure::Transport(format!("ping connect: {error}")))?;
        let (mut send, mut recv) = conn.open_bi().await.map_err(|error| {
            map_ping_stream_failure(
                peer,
                &conn,
                Some(&error),
                crate::error::Failure::Transport(format!("ping open_bi: {error}")),
            )
        })?;
        let started = monotonic_now();
        send.write_all(PING_REQUEST_BYTES).await.map_err(|error| {
            let conn_err = match &error {
                iroh::endpoint::WriteError::ConnectionLost(reason) => Some(reason),
                _ => None,
            };
            map_ping_stream_failure(
                peer,
                &conn,
                conn_err,
                crate::error::Failure::Transport(format!("ping write: {error}")),
            )
        })?;
        send.finish().map_err(|error| {
            map_ping_stream_failure(
                peer,
                &conn,
                None,
                crate::error::Failure::Transport(format!("ping finish: {error}")),
            )
        })?;
        let response = recv
            .read_to_end(MAX_PING_FRAME_READ_BYTES)
            .await
            .map_err(|error| {
                let conn_err = match &error {
                    iroh::endpoint::ReadToEndError::Read(
                        iroh::endpoint::ReadError::ConnectionLost(reason),
                    ) => Some(reason),
                    _ => None,
                };
                map_ping_stream_failure(
                    peer,
                    &conn,
                    conn_err,
                    crate::error::Failure::Protocol(format!("pong read: {error}")),
                )
            })?;
        if response.as_slice() != PING_RESPONSE_BYTES {
            conn.close(
                iroh::endpoint::VarInt::from_u32(PING_PROTOCOL_ERROR_CLOSE_CODE),
                b"malformed pong",
            );
            return Err(crate::error::Failure::Protocol(format!(
                "malformed pong frame of {} bytes from {peer}",
                response.len()
            )));
        }
        let elapsed = monotonic_now().saturating_duration_since(started);
        conn.close(
            iroh::endpoint::VarInt::from_u32(PING_OK_CLOSE_CODE),
            b"bye!",
        );
        Ok(elapsed)
    })
    .await
    .map_err(|_| crate::error::Failure::Transport(format!("ping to {peer} timed out")))??;

    let rtt_ms = u64::try_from(rtt.as_millis()).map_err(|_| {
        crate::error::Failure::Protocol("measured ping RTT exceeded u64 milliseconds".to_owned())
    })?;
    metrics.pings_sent.inc();
    status.record_peer_ping(peer, rtt_ms);
    Ok(PeerPingReport { peer, rtt })
}
