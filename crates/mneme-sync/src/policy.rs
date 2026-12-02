//! Disk-backed policy for a running sync node.

use crate::capability::{MAX_REVOCATION_SET_BYTES, RevocationSet, SharedRevocationSet};
use crate::error::{Failure, Result};
use crate::state::SyncPaths;
use crate::trust::{MAX_ALLOWLIST_BYTES, PeerAllowlist, SharedAllowlist};

#[derive(Default)]
struct PolicyCache {
    peer_bytes: Vec<u8>,
    peer_read: Vec<u8>,
    revocation_bytes: Vec<u8>,
    revocation_read: Vec<u8>,
    peers: SharedAllowlist,
}

pub(crate) struct DurablePolicy {
    peers_path: std::path::PathBuf,
    revocations_path: std::path::PathBuf,
    cache: std::sync::Mutex<PolicyCache>,
}

impl DurablePolicy {
    pub(crate) fn open(paths: &SyncPaths, revocations: &SharedRevocationSet) -> Result<Self> {
        let _lock = paths.lock_policy()?;
        let peers_path = paths.allowlist_path();
        let revocations_path = paths.revocations_path();
        // An unconfigured node starts with explicit empty policy. Once live,
        // disappearance of either file is a load failure, not empty policy.
        if !exists(&peers_path)? {
            PeerAllowlist::new().save(&peers_path)?;
        }
        if !exists(&revocations_path)? {
            RevocationSet::new().save(&revocations_path)?;
        }
        let policy = Self {
            peers_path,
            revocations_path,
            cache: std::sync::Mutex::new(PolicyCache::default()),
        };
        let _peers = policy.refresh(revocations)?;
        let initialized_path = paths.policy_initialized_path();
        if !exists(&initialized_path)? {
            crate::trust::write_atomic(&initialized_path, b"1\n")?;
        }
        Ok(policy)
    }

    pub(crate) fn refresh(&self, revocations: &SharedRevocationSet) -> Result<SharedAllowlist> {
        // Serialize reads and cache publication so a slower decision cannot
        // publish an older peer list after a newer one. Check file contents,
        // not timestamps; verify signatures only when the file changes.
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| Failure::InvalidConfig("durable sync policy lock poisoned".to_owned()))?;
        let PolicyCache {
            peer_bytes,
            peer_read,
            revocation_bytes,
            revocation_read,
            peers,
        } = &mut *cache;
        read_required(&self.peers_path, MAX_ALLOWLIST_BYTES, peer_read)?;
        read_required(
            &self.revocations_path,
            MAX_REVOCATION_SET_BYTES,
            revocation_read,
        )?;
        // Empty bytes are invalid, including on the first refresh.
        if peer_read.is_empty() || peer_read != peer_bytes {
            *peers = SharedAllowlist::new(PeerAllowlist::decode(peer_read)?);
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

pub(crate) fn exists(path: &std::path::Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(Failure::Io(format!(
            "inspect sync policy {}: {error}",
            path.display()
        ))),
    }
}

pub(crate) fn missing_policy(path: &std::path::Path) -> Failure {
    Failure::InvalidConfig(format!("missing live sync policy file {}", path.display()))
}

fn read_required(path: &std::path::Path, limit: u64, bytes: &mut Vec<u8>) -> Result<()> {
    if !crate::trust::read_policy_file_into(path, limit, bytes)? {
        return Err(missing_policy(path));
    }
    Ok(())
}

#[cfg(test)]
#[allow(unknown_lints, no_unwrap, assertion_density, clippy::unwrap_used)] // local fixtures, not production paths
mod tests {
    use std::sync::{Arc, RwLock};

    use crate::capability::{
        CapabilityAuthority, CapabilityScope, RevocationTombstone, SharedAuthorizedIssuers,
        SharedCapabilityLeases, TokenId, VerifiedCapability,
    };
    use crate::protocol::{
        CapabilityAuthorizer, SharedSyncHlc, SyncControlHandler, SyncControlRequest,
        SyncControlResponse, SyncScopeTable,
    };

    use super::{
        DurablePolicy, PeerAllowlist, RevocationSet, SharedAllowlist, SharedRevocationSet,
        SyncPaths,
    };

    const VAULT: &str = "fixture-vault";

    fn authorizer(paths: &SyncPaths, issuer: iroh::EndpointId) -> CapabilityAuthorizer {
        let revocations = SharedRevocationSet::default();
        let policy = DurablePolicy::open(paths, &revocations).unwrap();
        let mut scopes = SyncScopeTable::new();
        scopes.configured_vaults.insert(VAULT.to_owned());
        CapabilityAuthorizer {
            durable_policy: Some(Arc::new(policy)),
            allowlist: SharedAllowlist::default(),
            leases: SharedCapabilityLeases::new(),
            trusted_roots: [issuer].into(),
            revocations,
            authorized_issuers: SharedAuthorizedIssuers::new(),
            scopes: Arc::new(RwLock::new(scopes)),
            clock: Arc::new(mneme_store::FixedClock::new(
                mneme_core::Timestamp::from_nanos(0),
            )),
        }
    }

    #[test]
    fn live_control_policy_refuses_removed_peers_and_invalid_files() {
        let temp = tempfile::tempdir().unwrap();
        let paths = SyncPaths::new(temp.path());
        let issuer = iroh::SecretKey::from_bytes(&[1; 32]).public();
        let peer = iroh::SecretKey::from_bytes(&[2; 32]).public();
        let mut allowlist = PeerAllowlist::new();
        allowlist.allow(crate::trust::AllowedPeer {
            node_id: peer,
            label: None,
            allowance: crate::trust::ScopeAllowance::Any,
        });
        allowlist.save(&paths.allowlist_path()).unwrap();
        let auth = authorizer(&paths, issuer);
        let handler = SyncControlHandler::new(
            auth.clone(),
            Arc::clone(&auth.scopes),
            SharedSyncHlc::new(Arc::clone(&auth.clock)),
        );
        let request = SyncControlRequest::SyncRevocations {
            revocations: Vec::new(),
            after_id: None,
            limit: None,
            hlc: None,
            capability: None,
        };
        let permits = || {
            matches!(
                handler.resolve_request(peer, &request),
                SyncControlResponse::Revocations { .. }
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
        assert!(DurablePolicy::open(&paths, &auth.revocations).is_err());
    }

    #[test]
    fn live_revocation_rechecks_cached_lease_and_keeps_transport_merges() {
        let temp = tempfile::tempdir().unwrap();
        let paths = SyncPaths::new(temp.path());
        let issuer = iroh::SecretKey::from_bytes(&[3; 32]);
        let peer = iroh::SecretKey::from_bytes(&[4; 32]).public();
        let auth = authorizer(&paths, issuer.public());
        let token_id = TokenId::from_bytes([5; 16]);
        let authority = CapabilityAuthority::SyncPull;
        auth.leases
            .record_lease(
                peer,
                VAULT,
                &VerifiedCapability {
                    root_id: token_id,
                    leaf_id: token_id,
                    link_ids: vec![token_id],
                    issuer_chain: vec![issuer.public()],
                    subject: peer,
                    scope: CapabilityScope::Wildcard,
                    authority,
                    expires_at_secs: u64::MAX,
                    chain_depth: 1,
                },
            )
            .unwrap();
        let received =
            RevocationTombstone::issue(&issuer, VAULT, TokenId::from_bytes([6; 16]), 1, None)
                .unwrap();
        let _ = auth
            .revocations
            .insert_authorized(received.clone(), &auth.trusted_roots)
            .unwrap();
        assert!(auth.permits_connection(peer, authority));

        let mut local = RevocationSet::new();
        let _ = local
            .insert(RevocationTombstone::issue(&issuer, VAULT, token_id, 1, None).unwrap())
            .unwrap();
        local.save(&paths.revocations_path()).unwrap();
        assert!(!auth.permits_connection(peer, authority));
        let merged = auth.revocations.snapshot().unwrap();
        assert_eq!(merged.len_u64(), 2);
        assert!(merged.tombstones().any(|item| item == &received));
    }
}
