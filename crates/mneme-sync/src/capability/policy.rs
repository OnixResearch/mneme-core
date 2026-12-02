//! Disk-backed live authorization policy for a running sync node.

#[derive(Default)]
struct AuthorizationCache {
    peer_bytes: Vec<u8>,
    peer_read: Vec<u8>,
    revocation_bytes: Vec<u8>,
    revocation_read: Vec<u8>,
    peers: crate::trust::SharedAllowlist,
}

pub(crate) struct LiveAuthorization {
    peers_path: std::path::PathBuf,
    revocations_path: std::path::PathBuf,
    cache: std::sync::Mutex<AuthorizationCache>,
}

impl LiveAuthorization {
    pub(crate) fn open(
        paths: &crate::state::SyncPaths,
        revocations: &crate::capability::SharedRevocationSet,
    ) -> crate::error::Result<Self> {
        let _lock = paths.lock_policy()?;
        let peers_path = paths.allowlist_path();
        let revocations_path = paths.revocations_path();
        // An unconfigured node starts with explicit empty policy. Once live,
        // disappearance of either file is a load failure, not empty policy.
        if !exists(&peers_path)? {
            crate::trust::PeerAllowlist::new().save(&peers_path)?;
        }
        if !exists(&revocations_path)? {
            crate::capability::RevocationSet::new().save(&revocations_path)?;
        }
        let authorization = Self {
            peers_path,
            revocations_path,
            cache: std::sync::Mutex::new(AuthorizationCache::default()),
        };
        let _peers = authorization.refresh(revocations)?;
        let initialized_path = paths.policy_initialized_path();
        if !exists(&initialized_path)? {
            crate::trust::write_atomic(&initialized_path, b"1\n")?;
        }
        Ok(authorization)
    }

    pub(crate) fn refresh(
        &self,
        revocations: &crate::capability::SharedRevocationSet,
    ) -> crate::error::Result<crate::trust::SharedAllowlist> {
        // Serialize reads and cache publication so a slower decision cannot
        // publish an older peer list after a newer one. Check file contents,
        // not timestamps; verify signatures only when the file changes.
        let mut cache = self.cache.lock().map_err(|_| {
            crate::error::Failure::InvalidConfig("durable sync policy lock poisoned".to_owned())
        })?;
        let AuthorizationCache {
            peer_bytes,
            peer_read,
            revocation_bytes,
            revocation_read,
            peers,
        } = &mut *cache;
        read_required(
            &self.peers_path,
            crate::trust::MAX_ALLOWLIST_BYTES,
            peer_read,
        )?;
        read_required(
            &self.revocations_path,
            crate::capability::MAX_REVOCATION_SET_BYTES,
            revocation_read,
        )?;
        // Empty bytes are invalid, including on the first refresh.
        if peer_read.is_empty() || peer_read != peer_bytes {
            *peers =
                crate::trust::SharedAllowlist::new(crate::trust::PeerAllowlist::decode(peer_read)?);
            std::mem::swap(peer_bytes, peer_read);
        }
        if revocation_read.is_empty() || revocation_read != revocation_bytes {
            // Join, never replace: concurrent transport merges and all
            // already-observed tombstones remain in the shared CRDT. Token
            // and lease verification still check the signer for each link.
            let incoming = crate::capability::decode_revocations(revocation_read)?;
            let _ = revocations.merge_tombstones(&incoming)?;
            std::mem::swap(revocation_bytes, revocation_read);
        }
        Ok(peers.clone())
    }
}

pub(crate) fn exists(path: &std::path::Path) -> crate::error::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(crate::error::Failure::Io(format!(
            "inspect sync policy {}: {error}",
            path.display()
        ))),
    }
}

pub(crate) fn absent_authorization_file(path: &std::path::Path) -> crate::error::Failure {
    crate::error::Failure::InvalidConfig(format!(
        "missing live sync policy file {}",
        path.display()
    ))
}

fn read_required(
    path: &std::path::Path,
    limit: u64,
    bytes: &mut Vec<u8>,
) -> crate::error::Result<()> {
    if !crate::trust::read_policy_file_into(path, limit, bytes)? {
        return Err(absent_authorization_file(path));
    }
    Ok(())
}

#[cfg(test)]
#[allow(unknown_lints, no_unwrap, assertion_density, clippy::unwrap_used)] // local fixtures, not production paths
mod tests {
    const VAULT: &str = "fixture-vault";

    fn authorizer(
        paths: &crate::state::SyncPaths,
        issuer: iroh::EndpointId,
    ) -> crate::protocol::CapabilityAuthorizer {
        let revocations = crate::capability::SharedRevocationSet::default();
        let authorization = super::LiveAuthorization::open(paths, &revocations).unwrap();
        let mut scopes = crate::protocol::SyncScopeTable::new();
        scopes.configured_vaults.insert(VAULT.to_owned());
        crate::protocol::CapabilityAuthorizer {
            durable_policy: Some(std::sync::Arc::new(authorization)),
            allowlist: crate::trust::SharedAllowlist::default(),
            leases: crate::capability::SharedCapabilityLeases::new(),
            trusted_roots: [issuer].into(),
            revocations,
            authorized_issuers: crate::capability::SharedAuthorizedIssuers::new(),
            scopes: std::sync::Arc::new(std::sync::RwLock::new(scopes)),
            clock: std::sync::Arc::new(mneme_store::FixedClock::new(
                mneme_core::Timestamp::from_nanos(0),
            )),
        }
    }

    #[test]
    fn live_control_authorization_refuses_removed_peers_and_invalid_files() {
        let temp = tempfile::tempdir().unwrap();
        let paths = crate::state::SyncPaths::new(temp.path());
        let issuer = iroh::SecretKey::from_bytes(&[1; 32]).public();
        let peer = iroh::SecretKey::from_bytes(&[2; 32]).public();
        let mut allowlist = crate::trust::PeerAllowlist::new();
        allowlist.allow(crate::trust::AllowedPeer {
            node_id: peer,
            label: None,
            allowance: crate::trust::ScopeAllowance::Any,
        });
        allowlist.save(&paths.allowlist_path()).unwrap();
        let auth = authorizer(&paths, issuer);
        let handler = crate::protocol::SyncControlHandler::new(
            auth.clone(),
            std::sync::Arc::clone(&auth.scopes),
            crate::protocol::SharedSyncHlc::new(std::sync::Arc::clone(&auth.clock)),
        );
        let request = crate::protocol::SyncControlRequest::SyncRevocations {
            revocations: Vec::new(),
            after_id: None,
            limit: None,
            hlc: None,
            capability: None,
        };
        let permits = || {
            matches!(
                handler.resolve_request(peer, &request),
                crate::protocol::SyncControlResponse::Revocations { .. }
            )
        };
        assert!(permits());
        assert!(allowlist.revoke(peer));
        allowlist.save(&paths.allowlist_path()).unwrap();
        assert!(!permits());

        allowlist.allow(crate::trust::AllowedPeer {
            node_id: peer,
            label: None,
            allowance: crate::trust::ScopeAllowance::Any,
        });
        allowlist.save(&paths.allowlist_path()).unwrap();
        assert!(permits());
        std::fs::write(paths.revocations_path(), b"not json").unwrap();
        assert!(!permits());
        std::fs::remove_file(paths.revocations_path()).unwrap();
        assert!(!permits());
        assert!(super::LiveAuthorization::open(&paths, &auth.revocations).is_err());
    }

    #[test]
    fn live_revocation_rechecks_cached_lease_and_keeps_transport_merges() {
        let temp = tempfile::tempdir().unwrap();
        let paths = crate::state::SyncPaths::new(temp.path());
        let issuer = iroh::SecretKey::from_bytes(&[3; 32]);
        let peer = iroh::SecretKey::from_bytes(&[4; 32]).public();
        let auth = authorizer(&paths, issuer.public());
        let token_id = crate::capability::TokenId::from_bytes([5; 16]);
        let authority = crate::capability::CapabilityAuthority::SyncPull;
        auth.leases
            .record_lease(
                peer,
                VAULT,
                &crate::capability::VerifiedCapability {
                    root_id: token_id,
                    leaf_id: token_id,
                    link_ids: vec![token_id],
                    issuer_chain: vec![issuer.public()],
                    subject: peer,
                    scope: crate::capability::CapabilityScope::Wildcard,
                    authority,
                    expires_at_secs: u64::MAX,
                    chain_depth: 1,
                },
            )
            .unwrap();
        let received = crate::capability::RevocationTombstone::issue(
            &issuer,
            VAULT,
            crate::capability::TokenId::from_bytes([6; 16]),
            1,
            None,
        )
        .unwrap();
        let _ = auth
            .revocations
            .insert_authorized(received.clone(), &auth.trusted_roots)
            .unwrap();
        assert!(auth.permits_connection(peer, authority));

        let mut local = crate::capability::RevocationSet::new();
        let _ = local
            .insert(
                crate::capability::RevocationTombstone::issue(&issuer, VAULT, token_id, 1, None)
                    .unwrap(),
            )
            .unwrap();
        local.save(&paths.revocations_path()).unwrap();
        assert!(!auth.permits_connection(peer, authority));
        let merged = auth.revocations.snapshot().unwrap();
        assert_eq!(merged.len_u64(), 2);
        assert!(merged.tombstones().any(|item| item == &received));
    }
}
