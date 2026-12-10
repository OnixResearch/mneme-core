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

/// Byte length of a 256-bit content digest.
const DIGEST_BYTE_LEN: usize = 32;

/// Preserves binary tag for `#f`.
const PRESERVES_FALSE: u8 = 0x80;

/// Preserves binary tag closing a compound value.
const PRESERVES_END: u8 = 0x84;

/// Preserves binary tag for a byte string.
const PRESERVES_BYTES: u8 = 0xB2;

/// Preserves binary tag for a symbol.
const PRESERVES_SYMBOL: u8 = 0xB3;

/// Preserves binary tag for a record.
const PRESERVES_RECORD: u8 = 0xB4;

/// Preserves binary tag for a sequence.
const PRESERVES_SEQUENCE: u8 = 0xB5;

/// Upper bound on single-byte canonical Preserves varints.
const SINGLE_BYTE_VARINT_MAX: usize = 0x7F;

/// Initial capacity for encoding one `BlobMapEntry`.
const BLOB_ENTRY_INITIAL_CAPACITY: usize = 128;

/// Initial capacity per revision for encoding one `RecordMapEntry`.
const RECORD_ENTRY_REV_CAPACITY: usize = 256;

/// Canonical Preserves binary prefix of `<record-map-entry `.
const RECORD_ENTRY_PREFIX: &[u8] = b"\xb4\xb3\x10record-map-entry";

/// Canonical Preserves binary prefix of `<revision `.
const REVISION_PREFIX: &[u8] = b"\xb4\xb3\x08revision";

/// Canonical Preserves binary prefix of `<blob-map-entry `.
const BLOB_ENTRY_PREFIX: &[u8] = b"\xb4\xb3\x0eblob-map-entry";

/// Canonical Preserves binary prefix of `<digest `.
const DIGEST_PREFIX: &[u8] = b"\xb4\xb3\x06digest";

/// Zero-allocation cursor for validating canonical Preserves map-entry bytes.
struct EntryCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> EntryCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        EntryCursor { bytes, offset: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.offset).copied()
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| "map entry length overflows".to_owned())?;
        let slice = self
            .bytes
            .get(self.offset..end)
            .ok_or_else(|| "map entry is truncated".to_owned())?;
        self.offset = end;
        Ok(slice)
    }

    fn expect_literal(&mut self, expected: &[u8], reason: &str) -> Result<(), String> {
        if self.take(expected.len())? == expected {
            Ok(())
        } else {
            Err(reason.to_owned())
        }
    }

    fn expect_byte(&mut self, expected: u8, reason: &str) -> Result<(), String> {
        if self.take(1)? == [expected] {
            Ok(())
        } else {
            Err(reason.to_owned())
        }
    }

    fn short_symbol(&mut self) -> Result<&'a str, String> {
        self.expect_byte(PRESERVES_SYMBOL, "expected a Preserves symbol")?;
        let len_byte = *self
            .take(1)?
            .first()
            .ok_or_else(|| "symbol length is truncated".to_owned())?;
        if usize::from(len_byte) > SINGLE_BYTE_VARINT_MAX {
            return Err("map entry symbol length is not canonical".to_owned());
        }
        let raw = self.take(usize::from(len_byte))?;
        std::str::from_utf8(raw).map_err(|_| "map entry symbol is not UTF-8".to_owned())
    }

    fn fixed_bytes<const N: usize>(&mut self, reason: &str) -> Result<[u8; N], String> {
        let len_byte = u8::try_from(N).map_err(|_| "fixed length overflow".to_owned())?;
        self.expect_literal(&[PRESERVES_BYTES, len_byte], reason)?;
        self.take(N)?.try_into().map_err(|_| reason.to_owned())
    }

    fn digest(&mut self) -> Result<mneme_core::ContentDigest, String> {
        self.expect_literal(DIGEST_PREFIX, "expected <digest ...>")?;
        let alg_text = self.short_symbol()?;
        let algorithm = mneme_core::HashAlgorithm::parse(alg_text)
            .ok_or_else(|| format!("unsupported digest algorithm {alg_text}"))?;
        let prof_text = self.short_symbol()?;
        let profile = mneme_core::EncodingProfile::parse(prof_text)
            .ok_or_else(|| format!("unsupported digest encoding profile {prof_text}"))?;
        let bound_text = self.short_symbol()?;
        let boundary = mneme_core::ValueBoundary::parse(bound_text)
            .ok_or_else(|| format!("unsupported digest value boundary {bound_text}"))?;
        let bytes = self.fixed_bytes::<DIGEST_BYTE_LEN>("digest bytes must be 32 bytes")?;
        self.expect_byte(PRESERVES_END, "digest record is unclosed")?;
        mneme_core::ContentDigest::from_parts(algorithm, profile, boundary, bytes)
            .map_err(|diagnostic| diagnostic.to_string())
    }

    fn finish(self) -> Result<(), String> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err("map entry has trailing bytes".to_owned())
        }
    }
}

/// High continuation bit for canonical Preserves base-128 varints.
const VARINT_CONTINUATION: u8 = 0x80;

/// Value mask for one 7-bit Preserves base-128 varint limb.
const VARINT_VALUE_MASK: u8 = 0x7F;

/// Bit width of one Preserves base-128 varint limb.
const VARINT_SHIFT: u32 = 7;

fn push_varint(output: &mut Vec<u8>, mut value: usize) {
    loop {
        let [first, ..] = value.to_le_bytes();
        let limb = first & VARINT_VALUE_MASK;
        value >>= VARINT_SHIFT;
        if value == 0 {
            output.push(limb);
            break;
        }
        output.push(limb | VARINT_CONTINUATION);
    }
}

fn push_short_symbol(output: &mut Vec<u8>, text: &str) {
    output.push(PRESERVES_SYMBOL);
    push_varint(output, text.len());
    output.extend_from_slice(text.as_bytes());
}

fn push_short_bytes(output: &mut Vec<u8>, bytes: &[u8]) {
    output.push(PRESERVES_BYTES);
    push_varint(output, bytes.len());
    output.extend_from_slice(bytes);
}

fn push_canonical_digest(output: &mut Vec<u8>, digest: mneme_core::ContentDigest) {
    output.extend_from_slice(DIGEST_PREFIX);
    push_short_symbol(output, digest.algorithm().symbol());
    push_short_symbol(output, digest.profile().symbol());
    push_short_symbol(output, digest.boundary().symbol());
    push_short_bytes(output, digest.as_bytes());
    output.push(PRESERVES_END);
}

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

    #[cfg(test)]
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

    /// Encode this entry directly into canonical Preserves binary bytes.
    fn encode_canonical(&self) -> Vec<u8> {
        let capacity = 64_usize.saturating_add(
            self.revisions
                .len()
                .saturating_mul(RECORD_ENTRY_REV_CAPACITY),
        );
        let mut output = Vec::with_capacity(capacity);
        output.extend_from_slice(RECORD_ENTRY_PREFIX);
        push_short_bytes(&mut output, self.record_id.as_bytes());
        push_short_symbol(&mut output, self.kind.symbol());
        output.push(PRESERVES_SEQUENCE);
        for (revision_id, blobs) in &self.revisions {
            output.extend_from_slice(REVISION_PREFIX);
            push_short_bytes(&mut output, revision_id.as_bytes());
            push_canonical_digest(&mut output, blobs.full);
            match blobs.source {
                Some(source) => push_canonical_digest(&mut output, source),
                None => output.push(PRESERVES_FALSE),
            }
            output.push(PRESERVES_END);
        }
        output.push(PRESERVES_END);
        output.push(PRESERVES_END);
        output
    }

    /// The entry as stored in the map.
    pub(super) fn to_map_entry(&self) -> super::searchtree::MapEntry {
        let payload = self.encode_canonical();
        super::searchtree::MapEntry {
            key: self.key(),
            value: super::searchtree::domain_digest(RECORD_VALUE_DOMAIN, &payload),
            payload,
        }
    }

    /// Decode a stored payload, refusing anything but one canonical entry.
    pub(super) fn from_payload(payload: &[u8]) -> Result<Self, String> {
        let mut cursor = EntryCursor::new(payload);
        cursor.expect_literal(RECORD_ENTRY_PREFIX, "expected <record-map-entry ...>")?;
        let record_id = mneme_core::RecordId::from_bytes(
            cursor.fixed_bytes::<{ mneme_core::RecordId::LENGTH }>(
                "identifier must be exactly sixteen bytes",
            )?,
        );
        let kind_text = cursor.short_symbol()?;
        let kind = mneme_core::RecordKind::parse(kind_text)
            .ok_or_else(|| format!("unknown record kind {kind_text}"))?;
        cursor.expect_byte(
            PRESERVES_SEQUENCE,
            "record map revisions must be a sequence",
        )?;
        let mut revisions = std::collections::BTreeMap::new();
        let mut previous: Option<mneme_core::RevisionId> = None;
        while cursor.peek() != Some(PRESERVES_END) {
            let (revision_id, blobs) = parse_canonical_revision(&mut cursor)?;
            if previous.is_some_and(|prior| revision_id <= prior) {
                return Err("record map entry is not canonically encoded".to_owned());
            }
            previous = Some(revision_id);
            revisions.insert(revision_id, blobs);
        }
        cursor.expect_byte(PRESERVES_END, "record map revisions sequence is unclosed")?;
        cursor.expect_byte(PRESERVES_END, "record map entry is unclosed")?;
        cursor.finish()?;
        if revisions.is_empty() {
            return Err("record map entry names no revision".to_owned());
        }
        Ok(RecordMapEntry {
            record_id,
            kind,
            revisions,
        })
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

fn parse_canonical_revision(
    cursor: &mut EntryCursor<'_>,
) -> Result<(mneme_core::RevisionId, RevisionBlobs), String> {
    cursor.expect_literal(REVISION_PREFIX, "expected <revision ...>")?;
    let revision_id = mneme_core::RevisionId::from_bytes(
        cursor.fixed_bytes::<{ mneme_core::RecordId::LENGTH }>(
            "identifier must be exactly sixteen bytes",
        )?,
    );
    let full = cursor.digest()?;
    let source = match cursor.peek() {
        Some(PRESERVES_FALSE) => {
            cursor.expect_byte(PRESERVES_FALSE, "expected false")?;
            None
        }
        Some(PRESERVES_RECORD) => Some(cursor.digest()?),
        _ => return Err("record map source flag is not canonical".to_owned()),
    };
    cursor.expect_byte(PRESERVES_END, "record map revision is unclosed")?;
    Ok((revision_id, RevisionBlobs { full, source }))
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
    #[cfg(test)]
    fn to_value(self) -> mneme_core::Value {
        mneme_core::Value::record_named(
            "blob-map-entry",
            vec![
                self.digest.to_value(),
                mneme_core::Value::bytes(self.refs.to_be_bytes().to_vec()),
            ],
        )
    }

    fn encode_canonical(self) -> Vec<u8> {
        let mut output = Vec::with_capacity(BLOB_ENTRY_INITIAL_CAPACITY);
        output.extend_from_slice(BLOB_ENTRY_PREFIX);
        push_canonical_digest(&mut output, self.digest);
        push_short_bytes(&mut output, &self.refs.to_be_bytes());
        output.push(PRESERVES_END);
        output
    }

    /// The entry as stored in the map.
    pub(super) fn to_map_entry(self) -> super::searchtree::MapEntry {
        let payload = self.encode_canonical();
        super::searchtree::MapEntry {
            key: blob_key(&self.digest),
            value: super::searchtree::domain_digest(BLOB_VALUE_DOMAIN, &payload),
            payload,
        }
    }

    /// Decode a stored payload, refusing anything but one canonical entry.
    pub(super) fn from_payload(payload: &[u8]) -> Result<Self, String> {
        let mut cursor = EntryCursor::new(payload);
        cursor.expect_literal(BLOB_ENTRY_PREFIX, "expected <blob-map-entry ...>")?;
        let digest = cursor.digest()?;
        let refs =
            cursor.fixed_bytes::<COUNT_LEN>("blob map reference count must be eight bytes")?;
        cursor.expect_byte(PRESERVES_END, "blob map entry is unclosed")?;
        cursor.finish()?;
        Ok(BlobMapEntry {
            digest,
            refs: u64::from_be_bytes(refs),
        })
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
    let mut cursor = EntryCursor::new(payload);
    cursor.expect_literal(RECORD_ENTRY_PREFIX, "expected <record-map-entry ...>")?;
    let record_id =
        mneme_core::RecordId::from_bytes(cursor.fixed_bytes::<{ mneme_core::RecordId::LENGTH }>(
            "identifier must be exactly sixteen bytes",
        )?);
    let kind_text = cursor.short_symbol()?;
    if mneme_core::RecordKind::parse(kind_text).is_none() {
        return Err(format!("unknown record kind {kind_text}"));
    }
    cursor.expect_byte(
        PRESERVES_SEQUENCE,
        "record map revisions must be a sequence",
    )?;
    let mut previous: Option<mneme_core::RevisionId> = None;
    while cursor.peek() != Some(PRESERVES_END) {
        let (revision_id, _) = parse_canonical_revision(&mut cursor)?;
        if previous.is_some_and(|prior| revision_id <= prior) {
            return Err("record map entry is not canonically encoded".to_owned());
        }
        previous = Some(revision_id);
    }
    if previous.is_none() {
        return Err("record map entry names no revision".to_owned());
    }
    cursor.expect_byte(PRESERVES_END, "record map revisions sequence is unclosed")?;
    cursor.expect_byte(PRESERVES_END, "record map entry is unclosed")?;
    cursor.finish()?;
    Ok((
        record_key(record_id),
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

/// Decode the manifest profile and map roots read from one `revisions` row.
#[allow(clippy::type_complexity)] // the profile and the optional roots of one row
pub(super) fn decode_row_maps(
    revision: mneme_core::WorkspaceRevisionId,
    profile: Option<&str>,
    record_root: Option<&[u8]>,
    blob_root: Option<&[u8]>,
) -> crate::error::Result<(
    crate::catalog::ManifestProfile,
    Option<crate::catalog::ManifestMapRoots>,
)> {
    let profile = match profile {
        None => crate::catalog::ManifestProfile::FlatV1,
        Some(symbol) => crate::catalog::ManifestProfile::parse(symbol).ok_or_else(|| {
            crate::error::Failure::UnsupportedLayout(format!(
                "manifest profile {symbol} is not supported"
            ))
        })?,
    };
    let roots = match (record_root, blob_root) {
        (Some(record), Some(blob)) => Some(crate::catalog::ManifestMapRoots {
            record_map_root: super::digest_32(record)?,
            blob_map_root: super::digest_32(blob)?,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest(
        algorithm: mneme_core::HashAlgorithm,
        boundary: mneme_core::ValueBoundary,
        fill: u8,
    ) -> mneme_core::ContentDigest {
        let profile = match boundary {
            mneme_core::ValueBoundary::SourceBytes => mneme_core::EncodingProfile::RawBytesV1,
            mneme_core::ValueBoundary::FullRecord | mneme_core::ValueBoundary::Payload => {
                mneme_core::EncodingProfile::CanonicalBinaryV1
            }
        };
        mneme_core::ContentDigest::from_parts(algorithm, profile, boundary, [fill; 32])
            .expect("valid digest")
    }

    #[test]
    fn record_map_entry_fast_codec_matches_preserves_reference() {
        for &kind in &mneme_core::RecordKind::ALL {
            for algorithm in [
                mneme_core::HashAlgorithm::Blake3,
                mneme_core::HashAlgorithm::Sha256,
            ] {
                let mut revisions = std::collections::BTreeMap::new();
                revisions.insert(
                    mneme_core::RevisionId::from_bytes([1; 16]),
                    RevisionBlobs {
                        full: sample_digest(algorithm, mneme_core::ValueBoundary::FullRecord, 0x11),
                        source: None,
                    },
                );
                revisions.insert(
                    mneme_core::RevisionId::from_bytes([2; 16]),
                    RevisionBlobs {
                        full: sample_digest(algorithm, mneme_core::ValueBoundary::FullRecord, 0x22),
                        source: Some(sample_digest(
                            algorithm,
                            mneme_core::ValueBoundary::SourceBytes,
                            0x33,
                        )),
                    },
                );
                let entry = RecordMapEntry {
                    record_id: mneme_core::RecordId::from_bytes([0xaa; 16]),
                    kind,
                    revisions,
                };
                let reference = mneme_core::binary::encode(&entry.to_value());
                let fast = entry.encode_canonical();
                assert_eq!(fast, reference, "kind={kind:?} algorithm={algorithm:?}");
                let decoded = RecordMapEntry::from_payload(&fast).expect("decode");
                assert_eq!(decoded, entry);
                let (key, value) = derive_record(&fast).expect("derive");
                assert_eq!(key, entry.key());
                assert_eq!(
                    value,
                    super::super::searchtree::domain_digest(RECORD_VALUE_DOMAIN, &fast)
                );
            }
        }
    }

    #[test]
    fn blob_map_entry_fast_codec_matches_preserves_reference() {
        for algorithm in [
            mneme_core::HashAlgorithm::Blake3,
            mneme_core::HashAlgorithm::Sha256,
        ] {
            for refs in [0_u64, 1, 42, u64::MAX] {
                let entry = BlobMapEntry {
                    digest: sample_digest(algorithm, mneme_core::ValueBoundary::SourceBytes, 0x5a),
                    refs,
                };
                let reference = mneme_core::binary::encode(&entry.to_value());
                let fast = entry.encode_canonical();
                assert_eq!(fast, reference);
                let decoded = BlobMapEntry::from_payload(&fast).expect("decode");
                assert_eq!(decoded, entry);
                let (key, value) = derive_blob(&fast).expect("derive");
                assert_eq!(key, blob_key(&entry.digest));
                assert_eq!(
                    value,
                    super::super::searchtree::domain_digest(BLOB_VALUE_DOMAIN, &fast)
                );
            }
        }
    }

    #[test]
    fn fast_codec_rejects_noncanonical_and_malformed_entries() {
        let mut revisions = std::collections::BTreeMap::new();
        revisions.insert(
            mneme_core::RevisionId::from_bytes([1; 16]),
            RevisionBlobs {
                full: sample_digest(
                    mneme_core::HashAlgorithm::Blake3,
                    mneme_core::ValueBoundary::FullRecord,
                    0x11,
                ),
                source: None,
            },
        );
        let valid_record = RecordMapEntry {
            record_id: mneme_core::RecordId::from_bytes([0x01; 16]),
            kind: mneme_core::RecordKind::Document,
            revisions,
        }
        .encode_canonical();

        let mut with_trailing = valid_record.clone();
        with_trailing.push(0x00);
        assert!(RecordMapEntry::from_payload(&with_trailing).is_err());
        assert!(derive_record(&with_trailing).is_err());

        // Non-canonical descending revision order must be refused.
        let descending = mneme_core::binary::encode(&mneme_core::Value::record_named(
            "record-map-entry",
            vec![
                mneme_core::Value::bytes(vec![0x01; 16]),
                mneme_core::RecordKind::Document.to_value(),
                mneme_core::Value::sequence(vec![
                    mneme_core::Value::record_named(
                        "revision",
                        vec![
                            mneme_core::Value::bytes(vec![0x02; 16]),
                            sample_digest(
                                mneme_core::HashAlgorithm::Blake3,
                                mneme_core::ValueBoundary::FullRecord,
                                0x22,
                            )
                            .to_value(),
                            mneme_core::Value::Boolean(false),
                        ],
                    ),
                    mneme_core::Value::record_named(
                        "revision",
                        vec![
                            mneme_core::Value::bytes(vec![0x01; 16]),
                            sample_digest(
                                mneme_core::HashAlgorithm::Blake3,
                                mneme_core::ValueBoundary::FullRecord,
                                0x11,
                            )
                            .to_value(),
                            mneme_core::Value::Boolean(false),
                        ],
                    ),
                ]),
            ],
        ));
        assert!(RecordMapEntry::from_payload(&descending).is_err());
        assert!(derive_record(&descending).is_err());

        // Empty revision list must be refused.
        let empty = mneme_core::binary::encode(&mneme_core::Value::record_named(
            "record-map-entry",
            vec![
                mneme_core::Value::bytes(vec![0x01; 16]),
                mneme_core::RecordKind::Document.to_value(),
                mneme_core::Value::sequence(Vec::new()),
            ],
        ));
        assert!(RecordMapEntry::from_payload(&empty).is_err());
        assert!(derive_record(&empty).is_err());

        // Boolean `true` source flag must be refused.
        let true_flag = mneme_core::binary::encode(&mneme_core::Value::record_named(
            "record-map-entry",
            vec![
                mneme_core::Value::bytes(vec![0x01; 16]),
                mneme_core::RecordKind::Document.to_value(),
                mneme_core::Value::sequence(vec![mneme_core::Value::record_named(
                    "revision",
                    vec![
                        mneme_core::Value::bytes(vec![0x01; 16]),
                        sample_digest(
                            mneme_core::HashAlgorithm::Blake3,
                            mneme_core::ValueBoundary::FullRecord,
                            0x11,
                        )
                        .to_value(),
                        mneme_core::Value::Boolean(true),
                    ],
                )]),
            ],
        ));
        assert!(RecordMapEntry::from_payload(&true_flag).is_err());
        assert!(derive_record(&true_flag).is_err());

        let mut bad_blob = BlobMapEntry {
            digest: sample_digest(
                mneme_core::HashAlgorithm::Blake3,
                mneme_core::ValueBoundary::SourceBytes,
                0x33,
            ),
            refs: 1,
        }
        .encode_canonical();
        bad_blob.push(0x84);
        assert!(BlobMapEntry::from_payload(&bad_blob).is_err());
        assert!(derive_blob(&bad_blob).is_err());
    }
}
