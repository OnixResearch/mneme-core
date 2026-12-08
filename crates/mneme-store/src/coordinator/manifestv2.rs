//! The v2 manifest: its record and blob maps, their verification, and the
//! one-time build that migrates a workspace committed under v1.
//!
//! A v2 revision row stores the roots of two maps and a manifest digest over
//! `<workspace-manifest-v2 revision parent record-root blob-root>`:
//!
//! * the record map has one entry per current record id, keyed by
//!   `BLAKE3(RECORD_KEY_DOMAIN || record-id)`, naming the record's kind and its
//!   current frontier revisions; each revision carries the blobs it requires
//!   (its full-record digest and, for a retained source, the source digest), so
//!   dropping a revision never needs its payload, which erasure may have
//!   removed;
//! * the blob map has one entry per required content digest, keyed by
//!   `BLAKE3(BLOB_KEY_DOMAIN || digest)`, naming the digest, how many current
//!   record revisions require it. A digest is required exactly when its count
//!   is positive or this revision's own publications require it, which is
//!   exactly the v1 manifest's blob set; an entry with a zero count is one only
//!   a publication requires, and the next commit that does not publish it again
//!   drops it. Whether a digest that records already require is also published
//!   is not recorded, so the map is a function of the required set alone.
//!
//! The record map is a function of the revision's record set alone and the
//! blob map of its required blob set alone, never of the order records were
//! committed in.
//!
//! **Migration rule.** Revisions committed under v1 keep their v1 manifest and
//! still verify as v1. The first commit after this format reaches a workspace,
//! whose base revision has no map roots, loads the base snapshot once, exactly
//! as a v1 commit did, builds both maps for the new revision from its complete
//! record set and writes every node; it also rebuilds the source facts the
//! later commits validate against. From then on the ledger's
//! `manifest_map_head` marker names the head sequence whose maps and source
//! facts are current, and every commit on that head copies only the map paths
//! it changes. A head without a current marker (for example after a ledger
//! repair) takes the full build again, so the incremental path never runs on
//! state it cannot trust.
//!
//! The source facts decide which paths and digests a commit may claim, so
//! they are held to the head like the maps: a forget drops the forgotten
//! revisions' facts in its own transaction, [`super::verify::verify_workspace`]
//! requires current facts to be exactly those of the active, non-forgotten
//! head source revisions, and `scrub_workspace` drops mismatched facts with
//! the marker so the next commit rebuilds them.

/// Domain separation for record map keys.
const RECORD_KEY_DOMAIN: &[u8] = b"mneme.manifest-map.record-key.v2\0";

/// Domain separation for record map values.
const RECORD_VALUE_DOMAIN: &[u8] = b"mneme.manifest-map.record-value.v2\0";

/// Domain separation for blob map keys.
const BLOB_KEY_DOMAIN: &[u8] = b"mneme.manifest-map.blob-key.v2\0";

/// Domain separation for blob map values.
const BLOB_VALUE_DOMAIN: &[u8] = b"mneme.manifest-map.blob-value.v2\0";

/// The meta key naming the head sequence whose maps and source facts are current.
pub(super) const META_MAP_HEAD: &str = "manifest_map_head";

/// Byte length of a stored reference count.
const COUNT_LEN: usize = 8;

/// The blobs one record revision requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RevisionBlobs {
    /// The full-record digest the manifest names for the revision.
    pub(super) full: mneme_core::ContentDigest,
    /// The retained source digest, for a source revision that retains bytes.
    pub(super) source: Option<mneme_core::ContentDigest>,
}

impl RevisionBlobs {
    /// Every digest the revision requires.
    pub(super) fn digests(self) -> impl Iterator<Item = mneme_core::ContentDigest> {
        std::iter::once(self.full).chain(self.source)
    }
}

/// One record map entry: a record's kind and its current revisions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RecordMapEntry {
    pub(super) record_id: mneme_core::RecordId,
    pub(super) kind: mneme_core::RecordKind,
    pub(super) revisions: std::collections::BTreeMap<mneme_core::RevisionId, RevisionBlobs>,
}

impl RecordMapEntry {
    /// The entry's map key.
    pub(super) fn key(&self) -> super::searchtree::NodeDigest {
        record_key(self.record_id)
    }

    fn to_value(&self) -> mneme_core::Value {
        let revisions = self
            .revisions
            .iter()
            .map(|(revision_id, blobs)| {
                mneme_core::Value::record_named(
                    "revision",
                    vec![
                        mneme_core::Value::bytes(revision_id.as_bytes().to_vec()),
                        blobs.full.to_value(),
                        blobs
                            .source
                            .map_or(mneme_core::Value::Boolean(false), |digest| {
                                digest.to_value()
                            }),
                    ],
                )
            })
            .collect();
        mneme_core::Value::record_named(
            "record-map-entry",
            vec![
                mneme_core::Value::bytes(self.record_id.as_bytes().to_vec()),
                self.kind.to_value(),
                mneme_core::Value::sequence(revisions),
            ],
        )
    }

    /// The entry as stored in the map.
    pub(super) fn to_map_entry(&self) -> super::searchtree::MapEntry {
        let payload = mneme_core::binary::encode(&self.to_value());
        super::searchtree::MapEntry {
            key: self.key(),
            value: super::searchtree::domain_digest(RECORD_VALUE_DOMAIN, &payload),
            payload,
        }
    }

    /// Decode a stored payload, refusing anything but one canonical entry.
    pub(super) fn from_payload(payload: &[u8]) -> Result<Self, String> {
        let value = mneme_core::binary::decode(payload)
            .map_err(|diagnostic| format!("record map entry: {diagnostic}"))?;
        let fields = labelled_fields(&value, "record-map-entry", 3)?;
        let (Some(id), Some(kind), Some(revisions)) =
            (fields.first(), fields.get(1), fields.get(2))
        else {
            return Err("record map entry has the wrong arity".to_owned());
        };
        let record_id = mneme_core::RecordId::from_bytes(id_bytes(id)?);
        let kind = mneme_core::RecordKind::from_value(kind, &mneme_core::Path::root())
            .map_err(|diagnostic| diagnostic.to_string())?;
        let items = revisions
            .as_sequence()
            .ok_or_else(|| "record map revisions must be a sequence".to_owned())?;
        let parsed = items
            .iter()
            .map(parse_revision)
            .collect::<Result<std::collections::BTreeMap<_, _>, String>>()?;
        if parsed.is_empty() {
            return Err("record map entry names no revision".to_owned());
        }
        let entry = RecordMapEntry {
            record_id,
            kind,
            revisions: parsed,
        };
        // Exactly one payload encodes each entry: canonical Preserves with the
        // revisions in ascending order and none repeated.
        if mneme_core::binary::encode(&entry.to_value()) == payload {
            Ok(entry)
        } else {
            Err("record map entry is not canonically encoded".to_owned())
        }
    }

    /// The manifest records this entry names.
    pub(super) fn manifest_records(&self) -> impl Iterator<Item = crate::catalog::ManifestRecord> {
        let (record_id, kind) = (self.record_id, self.kind);
        self.revisions
            .keys()
            .map(move |revision_id| crate::catalog::ManifestRecord {
                record_id,
                revision_id: *revision_id,
                kind,
            })
    }
}

fn parse_revision(
    value: &mneme_core::Value,
) -> Result<(mneme_core::RevisionId, RevisionBlobs), String> {
    let fields = labelled_fields(value, "revision", 3)?;
    let (Some(id), Some(full), Some(source)) = (fields.first(), fields.get(1), fields.get(2))
    else {
        return Err("record map revision has the wrong arity".to_owned());
    };
    let full = mneme_core::ContentDigest::from_value(full, &mneme_core::Path::root())
        .map_err(|diagnostic| diagnostic.to_string())?;
    let source = match source.as_boolean() {
        Some(false) => None,
        Some(true) => return Err("record map source flag is not canonical".to_owned()),
        None => Some(
            mneme_core::ContentDigest::from_value(source, &mneme_core::Path::root())
                .map_err(|diagnostic| diagnostic.to_string())?,
        ),
    };
    Ok((
        mneme_core::RevisionId::from_bytes(id_bytes(id)?),
        RevisionBlobs { full, source },
    ))
}

fn labelled_fields<'v>(
    value: &'v mneme_core::Value,
    label: &str,
    arity: usize,
) -> Result<&'v [mneme_core::Value], String> {
    let record = value
        .as_record()
        .ok_or_else(|| format!("expected a <{label} …> record"))?;
    if record.label() != &mneme_core::Value::symbol(label) || record.fields().len() != arity {
        return Err(format!("expected a <{label} …> record of {arity} fields"));
    }
    Ok(record.fields())
}

fn id_bytes(value: &mneme_core::Value) -> Result<[u8; mneme_core::RecordId::LENGTH], String> {
    value
        .as_bytes()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| "identifier must be exactly sixteen bytes".to_owned())
}

/// One blob map entry: a required digest and how many current record
/// revisions require it; zero when only a publication of this revision does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BlobMapEntry {
    pub(super) digest: mneme_core::ContentDigest,
    /// Current record revisions that require the digest.
    pub(super) refs: u64,
}

impl BlobMapEntry {
    fn to_value(self) -> mneme_core::Value {
        mneme_core::Value::record_named(
            "blob-map-entry",
            vec![
                self.digest.to_value(),
                mneme_core::Value::bytes(self.refs.to_be_bytes().to_vec()),
            ],
        )
    }

    /// The entry as stored in the map.
    pub(super) fn to_map_entry(self) -> super::searchtree::MapEntry {
        let payload = mneme_core::binary::encode(&self.to_value());
        super::searchtree::MapEntry {
            key: blob_key(&self.digest),
            value: super::searchtree::domain_digest(BLOB_VALUE_DOMAIN, &payload),
            payload,
        }
    }

    /// Decode a stored payload, refusing anything but one canonical entry.
    pub(super) fn from_payload(payload: &[u8]) -> Result<Self, String> {
        let value = mneme_core::binary::decode(payload)
            .map_err(|diagnostic| format!("blob map entry: {diagnostic}"))?;
        let fields = labelled_fields(&value, "blob-map-entry", 2)?;
        let (Some(digest), Some(refs)) = (fields.first(), fields.get(1)) else {
            return Err("blob map entry has the wrong arity".to_owned());
        };
        let digest = mneme_core::ContentDigest::from_value(digest, &mneme_core::Path::root())
            .map_err(|diagnostic| diagnostic.to_string())?;
        let refs: [u8; COUNT_LEN] = refs
            .as_bytes()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| "blob map reference count must be eight bytes".to_owned())?;
        let entry = BlobMapEntry {
            digest,
            refs: u64::from_be_bytes(refs),
        };
        if mneme_core::binary::encode(&entry.to_value()) == payload {
            Ok(entry)
        } else {
            Err("blob map entry is not canonically encoded".to_owned())
        }
    }
}

/// The record map key of one record id.
pub(super) fn record_key(record_id: mneme_core::RecordId) -> super::searchtree::NodeDigest {
    super::searchtree::domain_digest(RECORD_KEY_DOMAIN, record_id.as_bytes())
}

/// The blob map key of one content digest.
pub(super) fn blob_key(digest: &mneme_core::ContentDigest) -> super::searchtree::NodeDigest {
    blob_key_bytes(digest.as_bytes())
}

/// The blob map key of one content digest's bytes.
pub(super) fn blob_key_bytes(bytes: &[u8; 32]) -> super::searchtree::NodeDigest {
    super::searchtree::domain_digest(BLOB_KEY_DOMAIN, bytes)
}

fn derive_record(
    payload: &[u8],
) -> Result<(super::searchtree::NodeDigest, super::searchtree::NodeDigest), String> {
    let entry = RecordMapEntry::from_payload(payload)?;
    Ok((
        entry.key(),
        super::searchtree::domain_digest(RECORD_VALUE_DOMAIN, payload),
    ))
}

fn derive_blob(
    payload: &[u8],
) -> Result<(super::searchtree::NodeDigest, super::searchtree::NodeDigest), String> {
    let entry = BlobMapEntry::from_payload(payload)?;
    Ok((
        blob_key(&entry.digest),
        super::searchtree::domain_digest(BLOB_VALUE_DOMAIN, payload),
    ))
}

/// A tree over the record map; failures name `revision`.
pub(super) fn record_tree(
    connection: &rusqlite::Connection,
    revision: mneme_core::WorkspaceRevisionId,
) -> super::searchtree::MapTree<'_> {
    super::searchtree::MapTree::new(
        connection,
        super::searchtree::MapKind::RECORDS,
        derive_record,
        revision,
    )
}

/// A tree over the blob map; failures name `revision`.
pub(super) fn blob_tree(
    connection: &rusqlite::Connection,
    revision: mneme_core::WorkspaceRevisionId,
) -> super::searchtree::MapTree<'_> {
    super::searchtree::MapTree::new(
        connection,
        super::searchtree::MapKind::BLOBS,
        derive_blob,
        revision,
    )
}

fn integrity(revision: mneme_core::WorkspaceRevisionId, reason: &str) -> crate::error::Failure {
    crate::error::Failure::Integrity {
        revision,
        reason: reason.to_owned(),
    }
}

/// Add the v2 manifest columns to a ledger written before them.
///
/// The columns are additive and nullable, so `LAYOUT_VERSION` stays unchanged:
/// a row without a profile is a v1 revision.
pub(super) fn add_revision_map_columns(
    connection: &rusqlite::Connection,
) -> crate::error::Result<()> {
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version != super::LAYOUT_VERSION || !super::table_exists(connection, "revisions")? {
        return Ok(());
    }
    for (column, ty) in [
        ("manifest_profile", "TEXT"),
        ("record_map_root", "BLOB"),
        ("blob_map_root", "BLOB"),
    ] {
        if !super::has_column(connection, "revisions", column)? {
            connection.execute(
                &format!("ALTER TABLE revisions ADD COLUMN {column} {ty}"),
                [],
            )?;
        }
    }
    Ok(())
}

/// The manifest profile and map roots one revision row records.
///
/// A ledger opened read-only before its first writable open has no v2
/// columns; every row it holds is v1.
#[allow(clippy::type_complexity)] // the profile and the optional roots of one row
pub(super) fn row_maps(
    connection: &rusqlite::Connection,
    revision: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<(
    crate::catalog::ManifestProfile,
    Option<crate::catalog::ManifestMapRoots>,
)> {
    if !super::has_column(connection, "revisions", "manifest_profile")? {
        return Ok((crate::catalog::ManifestProfile::FlatV1, None));
    }
    let (profile, record_root, blob_root): (Option<String>, Option<Vec<u8>>, Option<Vec<u8>>) =
        connection.query_row(
            "SELECT manifest_profile, record_map_root, blob_map_root
             FROM revisions WHERE revision_id = ?1",
            rusqlite::params![revision.as_bytes().as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
    let profile = match profile.as_deref() {
        None => crate::catalog::ManifestProfile::FlatV1,
        Some(symbol) => crate::catalog::ManifestProfile::parse(symbol).ok_or_else(|| {
            crate::error::Failure::UnsupportedLayout(format!(
                "manifest profile {symbol} is not supported"
            ))
        })?,
    };
    let roots = match (record_root, blob_root) {
        (Some(record), Some(blob)) => Some(crate::catalog::ManifestMapRoots {
            record_map_root: super::digest_32(&record)?,
            blob_map_root: super::digest_32(&blob)?,
        }),
        (None, None) => None,
        (Some(_), None) | (None, Some(_)) => {
            return Err(integrity(
                revision,
                "the revision row records only one map root",
            ));
        }
    };
    Ok((profile, roots))
}

/// The map roots a v2 row commits to, after checking that the row's manifest
/// digest is the v2 manifest over them; `None` for a v1 row.
pub(super) fn verified_roots(
    row: &super::RevisionRow,
) -> crate::error::Result<Option<crate::catalog::ManifestMapRoots>> {
    match (row.profile, row.roots) {
        (crate::catalog::ManifestProfile::FlatV1, None) => Ok(None),
        (crate::catalog::ManifestProfile::MerkleMapV2, Some(roots)) => {
            let manifest = crate::catalog::ManifestV2 {
                revision: row.revision,
                parents: row.parent.into_iter().collect(),
                roots,
            };
            if manifest.digest_with(row.manifest_digest.algorithm()) == row.manifest_digest {
                Ok(Some(roots))
            } else {
                Err(integrity(
                    row.revision,
                    "the v2 manifest over the recorded map roots does not match the committed manifest digest",
                ))
            }
        }
        (crate::catalog::ManifestProfile::FlatV1, Some(_))
        | (crate::catalog::ManifestProfile::MerkleMapV2, None) => Err(integrity(
            row.revision,
            "the revision's manifest profile and map roots disagree",
        )),
    }
}

/// Every entry of a record map, verifying every node.
pub(super) fn record_entries(
    connection: &rusqlite::Connection,
    revision: mneme_core::WorkspaceRevisionId,
    root: super::searchtree::NodeDigest,
) -> crate::error::Result<Vec<RecordMapEntry>> {
    record_tree(connection, revision)
        .entries(root)?
        .iter()
        .map(|entry| {
            RecordMapEntry::from_payload(&entry.payload)
                .map_err(|reason| integrity(revision, &reason))
        })
        .collect()
}

/// Every entry of a blob map, verifying every node.
pub(super) fn blob_entries(
    connection: &rusqlite::Connection,
    revision: mneme_core::WorkspaceRevisionId,
    root: super::searchtree::NodeDigest,
) -> crate::error::Result<Vec<BlobMapEntry>> {
    blob_tree(connection, revision)
        .entries(root)?
        .iter()
        .map(|entry| {
            BlobMapEntry::from_payload(&entry.payload)
                .map_err(|reason| integrity(revision, &reason))
        })
        .collect()
}

/// How many current record revisions require each digest.
pub(super) fn contribution_counts<'a>(
    entries: impl IntoIterator<Item = &'a RecordMapEntry>,
) -> std::collections::BTreeMap<mneme_core::ContentDigest, u64> {
    let mut counts = std::collections::BTreeMap::new();
    for entry in entries {
        for blobs in entry.revisions.values() {
            for digest in blobs.digests() {
                let count: &mut u64 = counts.entry(digest).or_default();
                *count = count.saturating_add(1);
            }
        }
    }
    counts
}

/// Require a v2 revision's maps to be exactly the record membership and the
/// required blob set the ledger reconstructs, with every reference count equal
/// to the record revisions that require the digest. Every node of both maps is
/// verified on the way.
pub(super) fn verify_revision_maps(
    connection: &rusqlite::Connection,
    revision: mneme_core::WorkspaceRevisionId,
    roots: crate::catalog::ManifestMapRoots,
    records: &std::collections::BTreeSet<crate::catalog::ManifestRecord>,
    blobs: &std::collections::BTreeSet<mneme_core::ContentDigest>,
) -> crate::error::Result<()> {
    let record_map = record_entries(connection, revision, roots.record_map_root)?;
    let mapped: std::collections::BTreeSet<crate::catalog::ManifestRecord> = record_map
        .iter()
        .flat_map(RecordMapEntry::manifest_records)
        .collect();
    if &mapped != records {
        return Err(integrity(
            revision,
            "the record map does not match the revision's snapshot membership",
        ));
    }
    let blob_map = blob_entries(connection, revision, roots.blob_map_root)?;
    let required: std::collections::BTreeSet<mneme_core::ContentDigest> =
        blob_map.iter().map(|entry| entry.digest).collect();
    if &required != blobs {
        return Err(integrity(
            revision,
            "the blob map does not match the revision's required blob journal",
        ));
    }
    let counts = contribution_counts(&record_map);
    let is_counted = blob_map
        .iter()
        .all(|entry| counts.get(&entry.digest).copied().unwrap_or_default() == entry.refs);
    let is_covered = counts.keys().all(|digest| required.contains(digest));
    if is_counted && is_covered {
        Ok(())
    } else {
        Err(integrity(
            revision,
            "the blob map's reference counts do not match the record map",
        ))
    }
}

/// Both maps of a new revision built from its complete record set, and the
/// node bodies to write.
pub(super) struct BuiltMaps {
    pub(super) roots: crate::catalog::ManifestMapRoots,
    pub(super) nodes: Vec<(super::searchtree::NodeDigest, Vec<u8>)>,
    /// The required blob set the blob map names.
    pub(super) blobs: std::collections::BTreeSet<mneme_core::ContentDigest>,
}

/// Build both maps from scratch: the one-time migration of a v1 head and the
/// fallback whenever the incremental state is not current.
pub(super) fn build_maps(
    connection: &rusqlite::Connection,
    revision: mneme_core::WorkspaceRevisionId,
    records: &[RecordMapEntry],
    published: &std::collections::BTreeSet<mneme_core::ContentDigest>,
) -> crate::error::Result<BuiltMaps> {
    let mut record_map: Vec<super::searchtree::MapEntry> =
        records.iter().map(RecordMapEntry::to_map_entry).collect();
    record_map.sort_by_key(|entry| entry.key);
    let mut counts = contribution_counts(records);
    for digest in published {
        counts.entry(*digest).or_default();
    }
    let mut blob_map: Vec<super::searchtree::MapEntry> = counts
        .iter()
        .map(|(digest, refs)| {
            BlobMapEntry {
                digest: *digest,
                refs: *refs,
            }
            .to_map_entry()
        })
        .collect();
    blob_map.sort_by_key(|entry| entry.key);
    let mut records_tree = record_tree(connection, revision);
    let record_root = records_tree.build(&record_map)?;
    let mut nodes = records_tree.finish(record_root)?;
    let mut blobs_tree = blob_tree(connection, revision);
    let blob_root = blobs_tree.build(&blob_map)?;
    nodes.extend(blobs_tree.finish(blob_root)?);
    Ok(BuiltMaps {
        roots: crate::catalog::ManifestMapRoots {
            record_map_root: record_root,
            blob_map_root: blob_root,
        },
        nodes,
        blobs: counts.into_keys().collect(),
    })
}

/// The record revisions two v2 revisions differ by, and the map nodes the
/// subtree-skipping diff read.
pub(super) struct RecordDiff {
    pub(super) removed: Vec<crate::catalog::ManifestRecord>,
    pub(super) added: Vec<crate::catalog::ManifestRecord>,
    pub(super) nodes_loaded: u64,
}

/// Diff two record maps, skipping every equal subtree.
pub(super) fn diff_records(
    connection: &rusqlite::Connection,
    revision: mneme_core::WorkspaceRevisionId,
    older: super::searchtree::NodeDigest,
    newer: super::searchtree::NodeDigest,
) -> crate::error::Result<RecordDiff> {
    let mut tree = record_tree(connection, revision);
    let diff = tree.diff(older, newer)?;
    let parse = |entries: &[super::searchtree::MapEntry]| {
        entries
            .iter()
            .map(|entry| {
                RecordMapEntry::from_payload(&entry.payload)
                    .map(|parsed| (parsed.record_id, parsed))
                    .map_err(|reason| integrity(revision, &reason))
            })
            .collect::<crate::error::Result<std::collections::BTreeMap<_, _>>>()
    };
    let before = parse(&diff.removed)?;
    let after = parse(&diff.added)?;
    let only_in =
        |left: &std::collections::BTreeMap<mneme_core::RecordId, RecordMapEntry>,
         right: &std::collections::BTreeMap<mneme_core::RecordId, RecordMapEntry>| {
            left.values()
                .flat_map(RecordMapEntry::manifest_records)
                .filter(|record| {
                    right
                        .get(&record.record_id)
                        .is_none_or(|entry| !entry.revisions.contains_key(&record.revision_id))
                })
                .collect::<Vec<_>>()
        };
    Ok(RecordDiff {
        removed: only_in(&before, &after),
        added: only_in(&after, &before),
        nodes_loaded: tree.nodes_loaded(),
    })
}

impl super::Workspace {
    /// The manifest map roots a committed revision commits to, after checking
    /// that its manifest digest is the v2 manifest over them; `None` for a
    /// revision committed under the flat v1 manifest.
    pub fn manifest_map_roots(
        &self,
        revision: mneme_core::WorkspaceRevisionId,
    ) -> crate::error::Result<Option<crate::catalog::ManifestMapRoots>> {
        let row = super::require_revision_row(&*self.ledger()?, revision)?;
        verified_roots(&row)
    }
}
