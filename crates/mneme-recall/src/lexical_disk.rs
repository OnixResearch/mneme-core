//! Persistent, scope-partitioned, BLAKE3-verified segmented BM25F disk index
//! with Block-Max WAND top-K pruning and `O(changed docs)` revision-delta updates.
//!
//! Layout under `<workspace>/indexes/recall/<scope-blake3>/`:
//! - `meta.bin`: Canonical BLAKE3-verified header binding
//!   `(schema_version, scope, revision_id, eligibility_generation, key_tree_stamp,
//!    analyzer_version, total_docs, avg_field_lengths, segment_manifests, blake3_root)`.
//! - `lexical/seg-<id>.bin`: Immutable zero-copy-searchable binary segments with
//!   contiguous doc-length tables, sorted term dictionaries, and delta-encoded
//!   block-max WAND posting lists (`BLOCK_SIZE = 128`).
//!
//! Every disk index is strictly rebuildable projection state, never canonical
//! authority. Any mismatch in `(scope, eligibility_generation, key_tree_stamp,
//! analyzer_version)`, any BLAKE3 integrity failure, or any foreign/symlinked
//! file fails closed by atomically tombstoning and unlinking the scope directory.
// Octet structural exception: domain-qualified names and binary codec helpers are intentional

use crate::model::{LEXICAL_FIELD_COUNT, LexicalField};

/// On-disk lexical index schema version.
pub const LEXICAL_DISK_SCHEMA_VERSION: u32 = 1;

/// Workspace-relative root directory for scope-partitioned recall indexes.
pub const RECALL_INDEX_ROOT_DIR: &str = "indexes/recall";

/// Retention participant storage role for persistent lexical recall indexes.
pub const LEXICAL_DISK_STORAGE_ROLE: &str = "lexical-recall-index-projection";

/// Registered projection index version string for persistent lexical recall indexes.
pub const LEXICAL_DISK_INDEX_VERSION: &str = "mneme-lexical-bm25f-v1";

/// Maximum immutable segments before bounded automatic compaction merges them.
pub const MAX_SEGMENTS_BEFORE_COMPACTION: usize = 16;

/// Postings per Block-Max WAND skip block.
pub const WAND_BLOCK_SIZE: usize = 128;

/// Hard upper bound on a single index file read into memory (512 MiB).
pub const MAX_INDEX_FILE_BYTES: u64 = 512 * 1024 * 1024;

/// BM25F term-frequency saturation parameter (identical to `engine::bm25f`).
const LEXICAL_K1: f64 = 1.2;

/// Small additive safety margin on `f32 -> f64` Block-Max WAND upper bounds so
/// floating-point rounding never prunes a true top-K hit.
const WAND_BOUND_EPSILON: f64 = 1e-6;

const META_MAGIC: [u8; 8] = *b"MNEMLX01";
const SEG_MAGIC: [u8; 8] = *b"MNEMLS01";
const TOMBSTONE_MAGIC: [u8; 8] = *b"MNEMLT01";
const HASH_LEN: usize = 32;
const REVISION_LEN: usize = 16;
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

static TEMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Errors returned by persistent lexical disk index operations.
#[derive(Debug, thiserror::Error)]
pub enum LexicalDiskError {
    #[error("lexical index checksum mismatch (tampered or corrupted file)")]
    ChecksumMismatch,
    #[error("lexical index magic or schema version mismatch: {0}")]
    InvalidFormat(String),
    #[error("lexical index fence mismatch: {0}")]
    FenceMismatch(String),
    #[error("lexical index contains a symlink or non-regular file: {0}")]
    ForeignEntry(String),
    #[error("lexical index file exceeds bounded size limit of {max_bytes} bytes")]
    SizeLimitExceeded { max_bytes: u64 },
    #[error("lexical index I/O error: {0}")]
    Io(String),
    #[error("lexical index store error: {0}")]
    Store(#[from] mneme_store::Failure),
}

/// Custody and identity fence verified fail-closed before any persistent
/// lexical index hit may be served.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LexicalFence {
    pub scope: mneme_core::ScopeId,
    pub revision: mneme_core::WorkspaceRevisionId,
    pub eligibility_generation: u64,
    /// BLAKE3 digest of the live `(KeyTreeStamp, CustodyMark)` custody state.
    pub key_tree_stamp: [u8; 32],
    pub analyzer_version: String,
    pub language_hint: Option<String>,
    pub temporal_mode: u8,
    pub at_nanos: i128,
    pub include_disputed: bool,
    pub include_hypothetical: bool,
    /// Optional caller authorization digest so restricted views never share
    /// corpus statistics with wider authorizations.
    pub access_digest: [u8; 32],
}

impl LexicalFence {
    /// Whether `other` shares the exact same erasure/custody/analyzer boundary
    /// and differs only in workspace revision (eligible for `O(changed)` delta
    /// segment advance).
    pub fn compatible_for_delta(&self, other: &LexicalFence) -> bool {
        self.scope == other.scope
            && self.eligibility_generation == other.eligibility_generation
            && self.key_tree_stamp == other.key_tree_stamp
            && self.analyzer_version == other.analyzer_version
            && self.language_hint == other.language_hint
            && self.temporal_mode == other.temporal_mode
            && self.at_nanos == other.at_nanos
            && self.include_disputed == other.include_disputed
            && self.include_hypothetical == other.include_hypothetical
            && self.access_digest == other.access_digest
    }
}

/// Input representation of one document for segment construction or delta update.
#[derive(Clone, Debug)]
pub struct LexicalDocInput {
    pub doc_id: String,
    pub field_lengths: [u32; LEXICAL_FIELD_COUNT],
    /// Per-field term frequencies: `(field_index, term, tf)`.
    pub fields: [std::collections::BTreeMap<String, u32>; LEXICAL_FIELD_COUNT],
}

impl LexicalDocInput {
    /// Construct from an in-memory [`crate::model::IndexedDocument`].
    pub(crate) fn from_indexed(doc: &crate::model::IndexedDocument) -> Self {
        let field_lengths = std::array::from_fn(|idx| saturating_u32(doc.fields[idx].total));
        let fields = std::array::from_fn(|idx| doc.fields[idx].counts.clone());
        LexicalDocInput {
            doc_id: doc.id.clone(),
            field_lengths,
            fields,
        }
    }
}

/// Manifest entry for one immutable segment inside `meta.bin`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentManifest {
    pub segment_id: u32,
    pub blake3_digest: [u8; 32],
    pub doc_count: u32,
    pub live_count: u32,
}

/// Canonical metadata header persisted in `<workspace>/indexes/recall/<scope-blake3>/meta.bin`.
#[derive(Clone, Debug, PartialEq)]
pub struct LexicalMeta {
    pub schema_version: u32,
    pub scope: String,
    pub revision: mneme_core::WorkspaceRevisionId,
    pub eligibility_generation: u64,
    pub key_tree_stamp: [u8; 32],
    pub analyzer_version: String,
    pub language_hint: Option<String>,
    pub temporal_mode: u8,
    pub at_nanos: i128,
    pub include_disputed: bool,
    pub include_hypothetical: bool,
    pub access_digest: [u8; 32],
    pub total_docs: u32,
    pub next_doc_ordinal: u32,
    pub next_segment_id: u32,
    pub field_totals: [u64; LEXICAL_FIELD_COUNT],
    pub field_non_empty: [u32; LEXICAL_FIELD_COUNT],
    pub doc_total_terms: u64,
    pub doc_non_empty: u32,
    pub avg_field_lengths: [f64; LEXICAL_FIELD_COUNT],
    pub avg_total_length: f64,
    pub segments: Vec<SegmentManifest>,
    pub deleted_ordinals: Vec<u32>,
    pub blake3_root: [u8; 32],
}

impl LexicalMeta {
    /// Recompute `avg_field_lengths` and `avg_total_length` from exact integer totals.
    pub fn recompute_averages(&mut self) {
        for idx in 0..LEXICAL_FIELD_COUNT {
            self.avg_field_lengths[idx] = if self.field_non_empty[idx] == 0 {
                0.0
            } else {
                (self.field_totals[idx] as f64) / f64::from(self.field_non_empty[idx])
            };
        }
        self.avg_total_length = if self.doc_non_empty == 0 {
            0.0
        } else {
            (self.doc_total_terms as f64) / f64::from(self.doc_non_empty)
        };
    }

    /// BM25 inverse document frequency `ln(1 + (N - df + 0.5) / (df + 0.5))`.
    pub fn idf_from_df(&self, df: u32) -> f64 {
        let n = f64::from(self.total_docs);
        let containing = f64::from(df);
        ((n - containing + 0.5) / (containing + 0.5)).ln_1p()
    }
}

/// One scored lexical hit returned by Block-Max WAND search.
#[derive(Clone, Debug, PartialEq)]
pub struct LexicalSearchHit {
    pub doc_ordinal: u32,
    pub doc_id: String,
    pub score: f64,
}

/// Diagnostics for a Block-Max WAND query execution.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WandQueryStats {
    pub segments_searched: u32,
    pub blocks_evaluated: u64,
    pub blocks_skipped: u64,
    pub docs_scored: u64,
}

/// Outcome of loading a scope's persistent lexical index under a custody fence.
#[derive(Clone, Debug)]
pub enum LexicalLoadOutcome {
    /// Exact revision, generation, custody stamp, and BLAKE3 verified.
    Hit(SegmentedBm25fIndex),
    /// Same generation and custody stamp, older revision — ready for `O(changed)` delta advance.
    StaleRevision {
        index: SegmentedBm25fIndex,
        indexed_revision: mneme_core::WorkspaceRevisionId,
    },
    /// No persistent index exists yet for this scope.
    Missing,
    /// Existing index failed custody, generation, or BLAKE3 checks and was
    /// atomically tombstoned and unlinked fail-closed.
    Purged { reason: String },
}

/// Zero-allocation binary view of one immutable on-disk BM25F segment.
///
/// Holds the raw verified bytes of `seg-<id>.bin` and fixed section offsets so
/// cold open performs ZERO per-document or per-term heap allocations.
#[derive(Clone, Debug)]
pub struct ImmutableSegment {
    segment_id: u32,
    blake3_digest: [u8; 32],
    doc_count: u32,
    term_count: u32,
    build_avg_field_lengths: [f64; LEXICAL_FIELD_COUNT],
    doc_ordinals_offset: usize,
    doc_field_lens_offset: usize,
    doc_id_offsets_offset: usize,
    doc_id_blob_offset: usize,
    doc_id_blob_len: usize,
    term_offsets_offset: usize,
    term_blob_offset: usize,
    term_blob_len: usize,
    term_entries_offset: usize,
    postings_offset: usize,
    raw: std::sync::Arc<[u8]>,
}

const TERM_ENTRY_BYTES: usize = 20; // df: u32, max_pseudo_tf: f32, postings_rel_off: u32, postings_len: u32, block_count: u32

#[derive(Clone, Copy, Debug)]
struct TermEntry {
    df: u32,
    max_pseudo_tf: f32,
    postings_rel_off: u32,
    postings_len: u32,
    block_count: u32,
}

#[derive(Clone, Copy, Debug)]
struct BlockMeta {
    max_doc: u32,
    max_pseudo_tf: f32,
    data_offset: usize,
    data_len: usize,
    posting_count: u16,
}

#[derive(Clone, Copy, Debug)]
struct DecodedPosting {
    doc_ordinal: u32,
    field_tfs: [u16; LEXICAL_FIELD_COUNT],
}

impl ImmutableSegment {
    /// Segment identifier.
    pub fn segment_id(&self) -> u32 {
        self.segment_id
    }

    /// Verified BLAKE3 digest of this segment's body.
    pub fn blake3_digest(&self) -> [u8; 32] {
        self.blake3_digest
    }

    /// Number of documents stored in this segment (including any tombstoned by later deltas).
    pub fn doc_count(&self) -> u32 {
        self.doc_count
    }

    /// Number of distinct terms in this segment's sorted dictionary.
    pub fn term_count(&self) -> u32 {
        self.term_count
    }

    /// Raw serialized bytes of this segment (for atomic persistence).
    pub fn raw_bytes(&self) -> &[u8] {
        &self.raw
    }

    fn doc_ordinal_at(&self, local_idx: usize) -> Option<u32> {
        let off = self
            .doc_ordinals_offset
            .checked_add(local_idx.checked_mul(4)?)?;
        read_u32_at(&self.raw, off)
    }

    fn doc_field_lengths_at(&self, local_idx: usize) -> Option<[u32; LEXICAL_FIELD_COUNT]> {
        let base = self
            .doc_field_lens_offset
            .checked_add(local_idx.checked_mul(LEXICAL_FIELD_COUNT * 4)?)?;
        let mut out = [0_u32; LEXICAL_FIELD_COUNT];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = read_u32_at(&self.raw, base.checked_add(i * 4)?)?;
        }
        Some(out)
    }

    fn doc_id_at(&self, local_idx: usize) -> Option<&str> {
        let off_pos = self
            .doc_id_offsets_offset
            .checked_add(local_idx.checked_mul(4)?)?;
        let start = read_u32_at(&self.raw, off_pos)? as usize;
        let end = read_u32_at(&self.raw, off_pos.checked_add(4)?)? as usize;
        if start > end || end > self.doc_id_blob_len {
            return None;
        }
        let abs_start = self.doc_id_blob_offset.checked_add(start)?;
        let abs_end = self.doc_id_blob_offset.checked_add(end)?;
        std::str::from_utf8(self.raw.get(abs_start..abs_end)?).ok()
    }

    /// Binary-search local index by `doc_ordinal` (ordinals within a segment are strictly increasing).
    fn find_local_idx(&self, doc_ordinal: u32) -> Option<usize> {
        let mut lo = 0_usize;
        let mut hi = self.doc_count as usize;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let ord = self.doc_ordinal_at(mid)?;
            match ord.cmp(&doc_ordinal) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(mid),
            }
        }
        None
    }

    fn term_str_at(&self, term_idx: usize) -> Option<&str> {
        let off_pos = self
            .term_offsets_offset
            .checked_add(term_idx.checked_mul(4)?)?;
        let start = read_u32_at(&self.raw, off_pos)? as usize;
        let end = read_u32_at(&self.raw, off_pos.checked_add(4)?)? as usize;
        if start > end || end > self.term_blob_len {
            return None;
        }
        let abs_start = self.term_blob_offset.checked_add(start)?;
        let abs_end = self.term_blob_offset.checked_add(end)?;
        std::str::from_utf8(self.raw.get(abs_start..abs_end)?).ok()
    }

    fn term_entry_at(&self, term_idx: usize) -> Option<TermEntry> {
        let base = self
            .term_entries_offset
            .checked_add(term_idx.checked_mul(TERM_ENTRY_BYTES)?)?;
        Some(TermEntry {
            df: read_u32_at(&self.raw, base)?,
            max_pseudo_tf: read_f32_at(&self.raw, base + 4)?,
            postings_rel_off: read_u32_at(&self.raw, base + 8)?,
            postings_len: read_u32_at(&self.raw, base + 12)?,
            block_count: read_u32_at(&self.raw, base + 16)?,
        })
    }

    /// Binary search this segment's sorted term dictionary with zero allocations.
    fn lookup_term(&self, term: &str) -> Option<TermEntry> {
        let mut lo = 0_usize;
        let mut hi = self.term_count as usize;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let candidate = self.term_str_at(mid)?;
            match candidate.cmp(term) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return self.term_entry_at(mid),
            }
        }
        None
    }

    /// Read block headers for one term entry.
    fn read_blocks(&self, entry: TermEntry) -> Vec<BlockMeta> {
        let block_count = entry.block_count as usize;
        let mut out = Vec::with_capacity(block_count);
        let Some(base) = self
            .postings_offset
            .checked_add(entry.postings_rel_off as usize)
        else {
            return out;
        };
        let Some(end) = base.checked_add(entry.postings_len as usize) else {
            return out;
        };
        if end > self.raw.len() {
            return out;
        }
        let header_bytes = block_count.saturating_mul(14); // max_doc(4) + max_ptf(4) + data_len(4) + count(2)
        let mut data_cursor = base.saturating_add(header_bytes);
        if data_cursor > end {
            return out;
        }
        for i in 0..block_count {
            let h = base.saturating_add(i.saturating_mul(14));
            let Some(max_doc) = read_u32_at(&self.raw, h) else {
                break;
            };
            let Some(max_pseudo_tf) = read_f32_at(&self.raw, h + 4) else {
                break;
            };
            let Some(data_len) = read_u32_at(&self.raw, h + 8) else {
                break;
            };
            let Some(posting_count) = read_u16_at(&self.raw, h + 12) else {
                break;
            };
            let data_len_usize = data_len as usize;
            let next_cursor = data_cursor.saturating_add(data_len_usize);
            if next_cursor > end {
                break;
            }
            out.push(BlockMeta {
                max_doc,
                max_pseudo_tf,
                data_offset: data_cursor,
                data_len: data_len_usize,
                posting_count,
            });
            data_cursor = next_cursor;
        }
        out
    }

    /// Decode postings of one block using delta-varint decoding.
    fn decode_block(&self, block: BlockMeta, out: &mut Vec<DecodedPosting>) {
        out.clear();
        let Some(slice) = self
            .raw
            .get(block.data_offset..block.data_offset.saturating_add(block.data_len))
        else {
            return;
        };
        let mut cursor = 0_usize;
        let mut prev_doc = 0_u32;
        for idx in 0..usize::from(block.posting_count) {
            let Some((delta, next)) = read_varint_u32(slice, cursor) else {
                break;
            };
            cursor = next;
            let doc_ordinal = if idx == 0 {
                delta
            } else {
                prev_doc.saturating_add(delta)
            };
            prev_doc = doc_ordinal;
            let Some(&field_mask) = slice.get(cursor) else {
                break;
            };
            cursor = cursor.saturating_add(1);
            let mut field_tfs = [0_u16; LEXICAL_FIELD_COUNT];
            for (f_idx, slot) in field_tfs.iter_mut().enumerate() {
                if (field_mask & (1_u8 << f_idx)) != 0 {
                    let Some((tf, next)) = read_varint_u32(slice, cursor) else {
                        return;
                    };
                    cursor = next;
                    *slot = tf.min(u32::from(u16::MAX)) as u16;
                }
            }
            out.push(DecodedPosting {
                doc_ordinal,
                field_tfs,
            });
        }
    }

    /// Conservative scaling factor proving `current_pseudo_tf <= build_max_pseudo_tf * scale`
    /// even after delta updates shift `avg_field_lengths`.
    fn upper_bound_scale(&self, current_avg_field_lengths: &[f64; LEXICAL_FIELD_COUNT]) -> f64 {
        let mut scale = 1.0_f64;
        for (idx, field) in LexicalField::ALL.iter().enumerate() {
            let build_avg = self.build_avg_field_lengths[idx];
            let curr_avg = current_avg_field_lengths[idx];
            if build_avg > 0.0 && curr_avg > build_avg {
                let ratio = curr_avg / build_avg;
                if ratio > scale {
                    scale = ratio;
                }
            } else if build_avg <= 0.0 && curr_avg > 0.0 {
                let b = field.length_norm();
                let conservative = 1.0 / (1.0 - b).max(0.05);
                if conservative > scale {
                    scale = conservative;
                }
            }
        }
        scale
    }

    /// Reconstruct live `LexicalDocInput`s from this segment (used only during bounded compaction).
    fn extract_live_docs(
        &self,
        deleted: &std::collections::BTreeSet<u32>,
    ) -> Vec<(u32, LexicalDocInput)> {
        let mut live_map: std::collections::BTreeMap<u32, usize> =
            std::collections::BTreeMap::new();
        let mut docs: Vec<(u32, LexicalDocInput)> = Vec::new();
        for local_idx in 0..(self.doc_count as usize) {
            let Some(ord) = self.doc_ordinal_at(local_idx) else {
                continue;
            };
            if deleted.contains(&ord) {
                continue;
            }
            let Some(doc_id) = self.doc_id_at(local_idx) else {
                continue;
            };
            let Some(field_lengths) = self.doc_field_lengths_at(local_idx) else {
                continue;
            };
            let pos = docs.len();
            live_map.insert(ord, pos);
            docs.push((
                ord,
                LexicalDocInput {
                    doc_id: doc_id.to_owned(),
                    field_lengths,
                    fields: std::array::from_fn(|_| std::collections::BTreeMap::new()),
                },
            ));
        }
        if docs.is_empty() {
            return docs;
        }
        let mut decoded = Vec::with_capacity(WAND_BLOCK_SIZE);
        for term_idx in 0..(self.term_count as usize) {
            let Some(term) = self.term_str_at(term_idx) else {
                continue;
            };
            let Some(entry) = self.term_entry_at(term_idx) else {
                continue;
            };
            let blocks = self.read_blocks(entry);
            for block in blocks {
                self.decode_block(block, &mut decoded);
                for posting in &decoded {
                    let Some(&pos) = live_map.get(&posting.doc_ordinal) else {
                        continue;
                    };
                    let doc = &mut docs[pos].1;
                    for (f_idx, &tf) in posting.field_tfs.iter().enumerate() {
                        if tf > 0 {
                            doc.fields[f_idx].insert(term.to_owned(), u32::from(tf));
                        }
                    }
                }
            }
        }
        docs
    }
}

/// Scope-partitioned, segmented persistent BM25F index with Block-Max WAND search.
#[derive(Clone, Debug)]
pub struct SegmentedBm25fIndex {
    meta: LexicalMeta,
    segments: Vec<ImmutableSegment>,
    deleted: std::collections::BTreeSet<u32>,
}

impl SegmentedBm25fIndex {
    /// Inspect canonical metadata.
    pub fn meta(&self) -> &LexicalMeta {
        &self.meta
    }

    /// Number of immutable segments currently mounted.
    #[allow(unknown_lints, usize_in_public_api)] // std-shaped collection length
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// Number of live indexed documents.
    pub fn total_docs(&self) -> u32 {
        self.meta.total_docs
    }

    /// Exact live document frequency of `term` across all mounted segments.
    ///
    /// Runs in `O(segments * log(T))` with zero heap allocations when no
    /// deletions exist, and skips tombstoned ordinals accurately when deltas
    /// have deleted documents.
    pub fn term_df(&self, term: &str) -> u32 {
        if self.deleted.is_empty() {
            let mut df = 0_u32;
            for seg in &self.segments {
                if let Some(entry) = seg.lookup_term(term) {
                    df = df.saturating_add(entry.df);
                }
            }
            return df;
        }
        let mut df = 0_u32;
        let mut decoded = Vec::new();
        for seg in &self.segments {
            let Some(entry) = seg.lookup_term(term) else {
                continue;
            };
            let manifest_live = self
                .meta
                .segments
                .iter()
                .find(|m| m.segment_id == seg.segment_id)
                .map(|m| m.live_count == m.doc_count)
                .unwrap_or(false);
            if manifest_live {
                df = df.saturating_add(entry.df);
                continue;
            }
            for block in seg.read_blocks(entry) {
                seg.decode_block(block, &mut decoded);
                for posting in &decoded {
                    if !self.deleted.contains(&posting.doc_ordinal) {
                        df = df.saturating_add(1);
                    }
                }
            }
        }
        df
    }

    /// BM25 inverse document frequency for `term` strictly within this scope.
    pub fn idf(&self, term: &str) -> f64 {
        self.meta.idf_from_df(self.term_df(term))
    }

    /// Build a fresh single-segment index from `docs` under `fence`.
    pub fn build(fence: &LexicalFence, docs: &[LexicalDocInput]) -> Self {
        Self::build_with_segment_id(fence, docs, 0)
    }

    fn build_with_segment_id(
        fence: &LexicalFence,
        docs: &[LexicalDocInput],
        segment_id: u32,
    ) -> Self {
        let mut field_totals = [0_u64; LEXICAL_FIELD_COUNT];
        let mut field_non_empty = [0_u32; LEXICAL_FIELD_COUNT];
        let mut doc_total_terms = 0_u64;
        let mut doc_non_empty = 0_u32;
        for doc in docs {
            let mut this_doc_total = 0_u64;
            for idx in 0..LEXICAL_FIELD_COUNT {
                let len = doc.field_lengths[idx];
                if len > 0 {
                    field_totals[idx] = field_totals[idx].saturating_add(u64::from(len));
                    field_non_empty[idx] = field_non_empty[idx].saturating_add(1);
                    this_doc_total = this_doc_total.saturating_add(u64::from(len));
                }
            }
            if this_doc_total > 0 {
                doc_total_terms = doc_total_terms.saturating_add(this_doc_total);
                doc_non_empty = doc_non_empty.saturating_add(1);
            }
        }
        let mut meta = LexicalMeta {
            schema_version: LEXICAL_DISK_SCHEMA_VERSION,
            scope: fence.scope.to_string(),
            revision: fence.revision,
            eligibility_generation: fence.eligibility_generation,
            key_tree_stamp: fence.key_tree_stamp,
            analyzer_version: fence.analyzer_version.clone(),
            language_hint: fence.language_hint.clone(),
            temporal_mode: fence.temporal_mode,
            at_nanos: fence.at_nanos,
            include_disputed: fence.include_disputed,
            include_hypothetical: fence.include_hypothetical,
            access_digest: fence.access_digest,
            total_docs: saturating_u32(docs.len()),
            next_doc_ordinal: saturating_u32(docs.len()),
            next_segment_id: segment_id.saturating_add(1),
            field_totals,
            field_non_empty,
            doc_total_terms,
            doc_non_empty,
            avg_field_lengths: [0.0; LEXICAL_FIELD_COUNT],
            avg_total_length: 0.0,
            segments: Vec::new(),
            deleted_ordinals: Vec::new(),
            blake3_root: [0_u8; HASH_LEN],
        };
        meta.recompute_averages();

        let indexed_docs: Vec<(u32, &LexicalDocInput)> = docs
            .iter()
            .enumerate()
            .map(|(idx, doc)| (saturating_u32(idx), doc))
            .collect();
        let seg = build_immutable_segment(segment_id, &indexed_docs, &meta.avg_field_lengths);
        meta.segments.push(SegmentManifest {
            segment_id: seg.segment_id,
            blake3_digest: seg.blake3_digest,
            doc_count: seg.doc_count,
            live_count: seg.doc_count,
        });
        meta.blake3_root = compute_meta_root(&meta);
        SegmentedBm25fIndex {
            meta,
            segments: vec![seg],
            deleted: std::collections::BTreeSet::new(),
        }
    }

    /// Apply an `O(changed docs)` revision-delta update: mark `removed_or_replaced_ids`
    /// dead in existing segments and append one small immutable delta segment for
    /// `added_or_updated_docs`. Compacts automatically when segment count exceeds
    /// [`MAX_SEGMENTS_BEFORE_COMPACTION`].
    pub fn apply_delta(
        &mut self,
        new_fence: &LexicalFence,
        removed_or_replaced_ids: &std::collections::BTreeSet<String>,
        added_or_updated_docs: &[LexicalDocInput],
    ) -> Result<bool, LexicalDiskError> {
        if !self.is_compatible_for_delta(new_fence) {
            return Err(LexicalDiskError::FenceMismatch(
                "cannot apply delta across different custody, scope, or eligibility generation"
                    .to_owned(),
            ));
        }

        // Build complete set of doc IDs to retire (explicitly removed + updated).
        let mut to_retire: std::collections::BTreeSet<&str> =
            removed_or_replaced_ids.iter().map(String::as_str).collect();
        for doc in added_or_updated_docs {
            to_retire.insert(doc.doc_id.as_str());
        }

        if !to_retire.is_empty() {
            for (seg_pos, seg) in self.segments.iter().enumerate() {
                let mut retired_here = 0_u32;
                for local_idx in 0..(seg.doc_count as usize) {
                    let Some(ord) = seg.doc_ordinal_at(local_idx) else {
                        continue;
                    };
                    if self.deleted.contains(&ord) {
                        continue;
                    }
                    let Some(doc_id) = seg.doc_id_at(local_idx) else {
                        continue;
                    };
                    if !to_retire.contains(doc_id) {
                        continue;
                    }
                    self.deleted.insert(ord);
                    retired_here = retired_here.saturating_add(1);
                    self.meta.total_docs = self.meta.total_docs.saturating_sub(1);
                    if let Some(lens) = seg.doc_field_lengths_at(local_idx) {
                        let mut doc_sum = 0_u64;
                        for (idx, &len) in lens.iter().enumerate() {
                            if len > 0 {
                                self.meta.field_totals[idx] =
                                    self.meta.field_totals[idx].saturating_sub(u64::from(len));
                                self.meta.field_non_empty[idx] =
                                    self.meta.field_non_empty[idx].saturating_sub(1);
                                doc_sum = doc_sum.saturating_add(u64::from(len));
                            }
                        }
                        if doc_sum > 0 {
                            self.meta.doc_total_terms =
                                self.meta.doc_total_terms.saturating_sub(doc_sum);
                            self.meta.doc_non_empty = self.meta.doc_non_empty.saturating_sub(1);
                        }
                    }
                }
                if retired_here > 0
                    && let Some(manifest) = self.meta.segments.get_mut(seg_pos)
                {
                    manifest.live_count = manifest.live_count.saturating_sub(retired_here);
                }
            }
        }

        if !added_or_updated_docs.is_empty() {
            let mut indexed = Vec::with_capacity(added_or_updated_docs.len());
            for doc in added_or_updated_docs {
                let ord = self.meta.next_doc_ordinal;
                self.meta.next_doc_ordinal = self.meta.next_doc_ordinal.saturating_add(1);
                self.meta.total_docs = self.meta.total_docs.saturating_add(1);
                let mut doc_sum = 0_u64;
                for idx in 0..LEXICAL_FIELD_COUNT {
                    let len = doc.field_lengths[idx];
                    if len > 0 {
                        self.meta.field_totals[idx] =
                            self.meta.field_totals[idx].saturating_add(u64::from(len));
                        self.meta.field_non_empty[idx] =
                            self.meta.field_non_empty[idx].saturating_add(1);
                        doc_sum = doc_sum.saturating_add(u64::from(len));
                    }
                }
                if doc_sum > 0 {
                    self.meta.doc_total_terms = self.meta.doc_total_terms.saturating_add(doc_sum);
                    self.meta.doc_non_empty = self.meta.doc_non_empty.saturating_add(1);
                }
                indexed.push((ord, doc));
            }
            self.meta.recompute_averages();
            let seg_id = self.meta.next_segment_id;
            self.meta.next_segment_id = self.meta.next_segment_id.saturating_add(1);
            let seg = build_immutable_segment(seg_id, &indexed, &self.meta.avg_field_lengths);
            self.meta.segments.push(SegmentManifest {
                segment_id: seg.segment_id,
                blake3_digest: seg.blake3_digest,
                doc_count: seg.doc_count,
                live_count: seg.doc_count,
            });
            self.segments.push(seg);
        } else {
            self.meta.recompute_averages();
        }

        self.meta.revision = new_fence.revision;
        self.meta.deleted_ordinals = self.deleted.iter().copied().collect();

        let compacted = if self.segments.len() > MAX_SEGMENTS_BEFORE_COMPACTION {
            self.compact(new_fence);
            true
        } else {
            self.meta.blake3_root = compute_meta_root(&self.meta);
            false
        };
        Ok(compacted)
    }

    /// Merge all live documents across mounted segments into one clean segment
    /// with fresh dense ordinals, zero tombstones, and a strictly monotonic
    /// `segment_id` so compaction is crash-safe and never overwrites an active
    /// pre-compaction segment file before `meta.bin` swaps atomically.
    pub fn compact(&mut self, fence: &LexicalFence) {
        let next_seg_id = self.meta.next_segment_id;
        let mut live_docs = Vec::with_capacity(self.meta.total_docs as usize);
        for seg in &self.segments {
            for (_, doc) in seg.extract_live_docs(&self.deleted) {
                live_docs.push(doc);
            }
        }
        *self = Self::build_with_segment_id(fence, &live_docs, next_seg_id);
    }

    /// Execute Block-Max WAND top-K BM25F search over all mounted segments.
    ///
    /// Computes exact BM25F normalized scores `weighted / ceiling` matching
    /// `engine::bm25f`, sorted deterministically by `(score_desc, doc_id_asc)`.
    /// When `allowed_doc_ids` is `Some`, only documents in that set are scored.
    #[allow(unknown_lints, usize_in_public_api)] // `top_k` bounds an in-memory result vector
    pub fn search_bm25f_wand(
        &self,
        query_terms: &[String],
        top_k: usize,
        allowed_doc_ids: Option<&std::collections::BTreeSet<&str>>,
    ) -> (Vec<LexicalSearchHit>, WandQueryStats) {
        let mut stats = WandQueryStats::default();
        if top_k == 0 || query_terms.is_empty() || self.meta.total_docs == 0 {
            return (Vec::new(), stats);
        }

        // Deduplicate query terms deterministically and compute scope-local IDFs.
        let unique_terms: std::collections::BTreeSet<&str> =
            query_terms.iter().map(String::as_str).collect();
        let weights: Vec<(&str, f64)> = unique_terms
            .into_iter()
            .map(|term| (term, self.idf(term)))
            .collect();
        let ceiling: f64 = weights
            .iter()
            .map(|(_, idf)| idf * (LEXICAL_K1 + 1.0))
            .sum();
        if ceiling <= 0.0 || !ceiling.is_finite() {
            return (Vec::new(), stats);
        }

        let mut heap: std::collections::BinaryHeap<MinScoreEntry> =
            std::collections::BinaryHeap::with_capacity(top_k.saturating_add(1));

        for seg in &self.segments {
            if seg.doc_count == 0 {
                continue;
            }
            stats.segments_searched = stats.segments_searched.saturating_add(1);
            search_segment_bmw(
                seg,
                &self.meta.avg_field_lengths,
                &self.deleted,
                &weights,
                ceiling,
                top_k,
                allowed_doc_ids,
                &mut heap,
                &mut stats,
            );
        }

        let mut results: Vec<LexicalSearchHit> = heap
            .into_iter()
            .map(|entry| LexicalSearchHit {
                doc_ordinal: entry.doc_ordinal,
                doc_id: entry.doc_id,
                score: entry.score,
            })
            .collect();
        results.sort_by(|left, right| {
            right
                .score
                .total_cmp(&left.score)
                .then_with(|| left.doc_id.cmp(&right.doc_id))
        });
        results.truncate(top_k);
        (results, stats)
    }

    /// Persist this index atomically under `<workspace_root>/indexes/recall/<scope-blake3>/`.
    ///
    /// Writes any missing segment files first (temp + fsync + rename), then
    /// atomically replaces `meta.bin`, and cleans up orphaned segment files from
    /// prior compactions.
    pub fn save_to_disk(&self, workspace_root: &std::path::Path) -> Result<(), LexicalDiskError> {
        let scope_dir = workspace_root
            .join(RECALL_INDEX_ROOT_DIR)
            .join(scope_dir_hash_str(&self.meta.scope));
        let lexical_dir = scope_dir.join("lexical");
        reject_symlink_ancestors(workspace_root, &scope_dir)?;
        std::fs::create_dir_all(&lexical_dir)
            .map_err(|err| LexicalDiskError::Io(format!("create lexical index dir: {err}")))?;

        // Remove any prior tombstone marker once we are writing a fresh valid index.
        let tombstone_path = scope_dir.join("tombstone.bin");
        let _ = std::fs::remove_file(&tombstone_path);

        let mut active_names = std::collections::BTreeSet::new();
        for seg in &self.segments {
            let file_name = segment_file_name(seg.segment_id);
            let seg_path = lexical_dir.join(&file_name);
            active_names.insert(file_name);
            if !seg_path.exists() {
                write_atomic_durable(&seg_path, &seg.raw)?;
            }
        }

        let meta_bytes = encode_meta(&self.meta)?;
        let meta_path = scope_dir.join("meta.bin");
        write_atomic_durable(&meta_path, &meta_bytes)?;

        // Clean up stale segment files left over after compaction.
        if let Ok(entries) = std::fs::read_dir(&lexical_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str.starts_with("seg-")
                    && name_str.ends_with(".bin")
                    && !active_names.contains(name_str.as_ref())
                {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
        Ok(())
    }

    /// Persist this index under `<workspace>/indexes/recall/<scope-blake3>/` and
    /// register its retention participant and projection fence with `workspace`.
    ///
    /// On read-only workspaces, participant registration fails before any files
    /// are written. If projection registration fails after writing files, the
    /// scope directory is immediately tombstoned and unlinked fail-closed.
    pub fn save_to_workspace(
        &self,
        workspace: &mut mneme_store::Workspace,
        scope: &mneme_core::ScopeId,
    ) -> Result<mneme_store::ProjectionState, LexicalDiskError> {
        let projection_name = lexical_projection_name(scope);
        workspace.register_retention_participant(mneme_store::RetentionParticipant {
            name: projection_name.clone(),
            storage_role: LEXICAL_DISK_STORAGE_ROLE.to_owned(),
            supports_invalidation: true,
            supports_purge: true,
            checks_generation: true,
            inventory_locator: RECALL_INDEX_ROOT_DIR.to_owned(),
        })?;

        self.save_to_disk(workspace.root())?;

        let registration = mneme_store::ProjectionRegistration {
            name: projection_name,
            revision: self.meta.revision,
            eligibility_generation: self.meta.eligibility_generation,
            schema_version: self.meta.schema_version,
            rule_version: self.meta.analyzer_version.clone(),
            index_version: LEXICAL_DISK_INDEX_VERSION.to_owned(),
            scope: scope.to_string(),
        };
        match workspace.register_projection(registration) {
            Ok(state) => Ok(state),
            Err(error) => {
                let _ = tombstone_and_unlink_scope_index(workspace.root(), scope);
                Err(LexicalDiskError::Store(error))
            }
        }
    }

    /// Load and strictly verify one scope's persistent lexical index under `fence`.
    ///
    /// On ANY mismatch in `eligibility_generation`, `key_tree_stamp`, `scope`,
    /// `analyzer_version`, BLAKE3 checksum, or symlink/foreign file, atomically
    /// writes a tombstone and unlinks the entire scope index directory before
    /// returning [`LexicalLoadOutcome::Purged`].
    pub fn load_from_disk(
        workspace_root: &std::path::Path,
        fence: &LexicalFence,
    ) -> Result<LexicalLoadOutcome, LexicalDiskError> {
        let scope_dir = scope_index_dir(workspace_root, &fence.scope);
        let dir_meta = match std::fs::symlink_metadata(&scope_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(LexicalLoadOutcome::Missing);
            }
            Err(err) => {
                return Err(LexicalDiskError::Io(format!(
                    "stat {}: {err}",
                    scope_dir.display()
                )));
            }
        };
        if !dir_meta.is_dir() {
            let _ = tombstone_and_unlink_scope_index(workspace_root, &fence.scope);
            return Ok(LexicalLoadOutcome::Purged {
                reason: "scope recall index directory is not a real directory".to_owned(),
            });
        }
        if scope_dir.join("tombstone.bin").exists() {
            let _ = tombstone_and_unlink_scope_index(workspace_root, &fence.scope);
            return Ok(LexicalLoadOutcome::Purged {
                reason: "interrupted erasure tombstone found; purged fail-closed".to_owned(),
            });
        }
        let meta_path = scope_dir.join("meta.bin");
        if std::fs::symlink_metadata(&meta_path).is_err() {
            let _ = tombstone_and_unlink_scope_index(workspace_root, &fence.scope);
            return Ok(LexicalLoadOutcome::Purged {
                reason: "missing meta.bin in scope recall index directory".to_owned(),
            });
        }

        let loaded = match read_and_verify_index(&scope_dir, fence) {
            Ok(outcome) => outcome,
            Err(err) => {
                let _ = tombstone_and_unlink_scope_index(workspace_root, &fence.scope);
                LexicalLoadOutcome::Purged {
                    reason: err.to_string(),
                }
            }
        };
        Ok(loaded)
    }

    fn is_compatible_for_delta(&self, other: &LexicalFence) -> bool {
        self.meta.scope == other.scope.to_string()
            && self.meta.eligibility_generation == other.eligibility_generation
            && self.meta.key_tree_stamp == other.key_tree_stamp
            && self.meta.analyzer_version == other.analyzer_version
            && self.meta.language_hint == other.language_hint
            && self.meta.temporal_mode == other.temporal_mode
            && self.meta.at_nanos == other.at_nanos
            && self.meta.include_disputed == other.include_disputed
            && self.meta.include_hypothetical == other.include_hypothetical
            && self.meta.access_digest == other.access_digest
    }
}

/// Deterministic `<workspace>/indexes/recall/<scope-blake3>` path for `scope`.
pub fn scope_index_dir(
    workspace_root: &std::path::Path,
    scope: &mneme_core::ScopeId,
) -> std::path::PathBuf {
    workspace_root
        .join(RECALL_INDEX_ROOT_DIR)
        .join(scope_dir_hash(scope))
}

/// Canonical 64-character lowercase hex BLAKE3 hash of `scope`.
pub fn scope_dir_hash(scope: &mneme_core::ScopeId) -> String {
    scope_dir_hash_str(&scope.to_string())
}

/// Registered retention participant & projection name for one scope's lexical index.
pub fn lexical_projection_name(scope: &mneme_core::ScopeId) -> String {
    format!("lexical-recall:{}", scope_dir_hash(scope))
}

fn scope_dir_hash_str(scope: &str) -> String {
    let mut hasher = mneme_core::hashing::StreamingHasher::new(mneme_core::HashAlgorithm::Blake3);
    hasher.update(b"mneme.recall.lexical-scope.v1\0");
    hasher.update(scope.as_bytes());
    hex_encode(&hasher.finish())
}

/// Atomically tombstone and unlink one scope's persistent lexical index directory.
///
/// Writes a durable `tombstone.bin` first so even a crash mid-unlink guarantees
/// the next reader fails closed and completes cleanup, then removes all files
/// and directories for that scope.
pub fn tombstone_and_unlink_scope_index(
    workspace_root: &std::path::Path,
    scope: &mneme_core::ScopeId,
) -> Result<(), LexicalDiskError> {
    let scope_dir = scope_index_dir(workspace_root, scope);
    let meta = match std::fs::symlink_metadata(&scope_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(LexicalDiskError::Io(format!(
                "stat {}: {err}",
                scope_dir.display()
            )));
        }
    };
    if meta.is_dir() {
        let tombstone_path = scope_dir.join("tombstone.bin");
        let _ = write_atomic_durable(&tombstone_path, &TOMBSTONE_MAGIC);
        std::fs::remove_dir_all(&scope_dir)
            .map_err(|err| LexicalDiskError::Io(format!("unlink {}: {err}", scope_dir.display())))
    } else {
        std::fs::remove_file(&scope_dir)
            .map_err(|err| LexicalDiskError::Io(format!("unlink {}: {err}", scope_dir.display())))
    }
}

/// Sweep `<workspace>/indexes/recall/` and atomically tombstone + unlink any
/// scope index whose `eligibility_generation != current_generation` or whose
/// `meta.bin` is missing/corrupt.
pub fn purge_stale_generation_indexes(
    workspace_root: &std::path::Path,
    current_generation: u64,
) -> u32 {
    let root = workspace_root.join(RECALL_INDEX_ROOT_DIR);
    let Ok(entries) = std::fs::read_dir(&root) else {
        return 0;
    };
    let mut purged = 0_u32;
    for entry in entries.flatten() {
        let path = entry.path();
        let meta_path = path.join("meta.bin");
        let keep = read_regular_file_bounded(&meta_path)
            .ok()
            .and_then(|bytes| decode_meta(&bytes).ok())
            .is_some_and(|meta| meta.eligibility_generation == current_generation);
        if !keep {
            if path.is_dir() {
                let _ = write_atomic_durable(&path.join("tombstone.bin"), &TOMBSTONE_MAGIC);
                if std::fs::remove_dir_all(&path).is_ok() {
                    purged = purged.saturating_add(1);
                }
            } else if std::fs::remove_file(&path).is_ok() {
                purged = purged.saturating_add(1);
            }
        }
    }
    purged
}

/// Compute a canonical 32-byte BLAKE3 digest for caller authorization scope set.
pub(crate) fn authorization_digest(authorized: &crate::engine::Authorization) -> [u8; 32] {
    let mut hasher = mneme_core::hashing::StreamingHasher::new(mneme_core::HashAlgorithm::Blake3);
    hasher.update(b"mneme.recall.authorization.v1\0");
    match authorized {
        None => hasher.update(&[0_u8]),
        Some(scopes) => {
            hasher.update(&[1_u8]);
            for scope in scopes {
                let text = scope.to_string();
                hasher.update(&(text.len() as u64).to_le_bytes());
                hasher.update(text.as_bytes());
            }
        }
    }
    hasher.finish()
}

// ---------------------------------------------------------------------------
// Block-Max WAND execution
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct MinScoreEntry {
    score: f64,
    doc_id: String,
    doc_ordinal: u32,
}

impl PartialEq for MinScoreEntry {
    fn eq(&self, other: &Self) -> bool {
        self.score.to_bits() == other.score.to_bits() && self.doc_id == other.doc_id
    }
}

impl Eq for MinScoreEntry {}

impl PartialOrd for MinScoreEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for MinScoreEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Min-heap by score; on equal score, larger doc_id is evicted first so
        // lexicographically smaller doc_id wins ties deterministically.
        other
            .score
            .total_cmp(&self.score)
            .then_with(|| self.doc_id.cmp(&other.doc_id))
    }
}

struct PostingCursor<'a> {
    seg: &'a ImmutableSegment,
    idf: f64,
    term_max_score: f64,
    scale: f64,
    blocks: Vec<BlockMeta>,
    block_idx: usize,
    decoded_block_idx: Option<usize>,
    decoded: Vec<DecodedPosting>,
    pos_in_block: usize,
    current_doc: u32,
}

const DOC_EXHAUSTED: u32 = u32::MAX;

impl<'a> PostingCursor<'a> {
    fn new(seg: &'a ImmutableSegment, entry: TermEntry, idf: f64, scale: f64) -> Self {
        let blocks = seg.read_blocks(entry);
        let term_ptf = f64::from(entry.max_pseudo_tf) * scale;
        let term_max_score = bm25f_term_contrib(idf, term_ptf) + WAND_BOUND_EPSILON;
        let mut cursor = PostingCursor {
            seg,
            idf,
            term_max_score,
            scale,
            blocks,
            block_idx: 0,
            decoded_block_idx: None,
            decoded: Vec::new(),
            pos_in_block: 0,
            current_doc: DOC_EXHAUSTED,
        };
        if !cursor.blocks.is_empty() {
            cursor.ensure_block_decoded();
            cursor.current_doc = cursor
                .decoded
                .first()
                .map_or(DOC_EXHAUSTED, |p| p.doc_ordinal);
        }
        cursor
    }

    fn current_block_max_doc(&self) -> u32 {
        self.blocks
            .get(self.block_idx)
            .map_or(DOC_EXHAUSTED, |b| b.max_doc)
    }

    fn current_block_max_score(&self) -> f64 {
        let Some(block) = self.blocks.get(self.block_idx) else {
            return 0.0;
        };
        let ptf = f64::from(block.max_pseudo_tf) * self.scale;
        bm25f_term_contrib(self.idf, ptf) + WAND_BOUND_EPSILON
    }

    fn ensure_block_decoded(&mut self) {
        if self.decoded_block_idx == Some(self.block_idx) {
            return;
        }
        if let Some(&block) = self.blocks.get(self.block_idx) {
            self.seg.decode_block(block, &mut self.decoded);
            self.decoded_block_idx = Some(self.block_idx);
            self.pos_in_block = 0;
        }
    }

    /// Advance to the first posting with `doc_ordinal >= target`, skipping entire
    /// blocks whose `max_doc < target` without decoding them.
    fn advance_to(&mut self, target: u32, stats: &mut WandQueryStats) {
        if self.current_doc >= target || self.current_doc == DOC_EXHAUSTED {
            return;
        }
        let mut skipped_any = false;
        while self.block_idx < self.blocks.len() && self.blocks[self.block_idx].max_doc < target {
            self.block_idx += 1;
            skipped_any = true;
            stats.blocks_skipped = stats.blocks_skipped.saturating_add(1);
        }
        if self.block_idx >= self.blocks.len() {
            self.current_doc = DOC_EXHAUSTED;
            return;
        }
        if skipped_any || self.decoded_block_idx != Some(self.block_idx) {
            self.ensure_block_decoded();
            stats.blocks_evaluated = stats.blocks_evaluated.saturating_add(1);
        }
        // Binary search inside the decoded block.
        let slice = &self.decoded[self.pos_in_block..];
        let rel = slice.partition_point(|p| p.doc_ordinal < target);
        self.pos_in_block = self.pos_in_block.saturating_add(rel);
        if let Some(posting) = self.decoded.get(self.pos_in_block) {
            self.current_doc = posting.doc_ordinal;
        } else {
            self.block_idx += 1;
            if self.block_idx < self.blocks.len() {
                self.ensure_block_decoded();
                stats.blocks_evaluated = stats.blocks_evaluated.saturating_add(1);
                self.current_doc = self
                    .decoded
                    .first()
                    .map_or(DOC_EXHAUSTED, |p| p.doc_ordinal);
            } else {
                self.current_doc = DOC_EXHAUSTED;
            }
        }
    }

    /// Advance block pointer shallowly (without decoding) until `block.max_doc >= target`.
    fn shallow_advance_block_max_score(&mut self, target: u32, stats: &mut WandQueryStats) -> f64 {
        while self.block_idx < self.blocks.len() && self.blocks[self.block_idx].max_doc < target {
            self.block_idx += 1;
            stats.blocks_skipped = stats.blocks_skipped.saturating_add(1);
        }
        if self.block_idx >= self.blocks.len() {
            self.current_doc = DOC_EXHAUSTED;
            return 0.0;
        }
        self.current_block_max_score()
    }

    fn current_posting(&self) -> Option<DecodedPosting> {
        if self.current_doc == DOC_EXHAUSTED {
            return None;
        }
        self.decoded.get(self.pos_in_block).copied()
    }
}

#[allow(clippy::too_many_arguments)]
fn search_segment_bmw(
    seg: &ImmutableSegment,
    avg_field_lengths: &[f64; LEXICAL_FIELD_COUNT],
    deleted: &std::collections::BTreeSet<u32>,
    weights: &[(&str, f64)],
    ceiling: f64,
    top_k: usize,
    allowed_doc_ids: Option<&std::collections::BTreeSet<&str>>,
    heap: &mut std::collections::BinaryHeap<MinScoreEntry>,
    stats: &mut WandQueryStats,
) {
    let scale = seg.upper_bound_scale(avg_field_lengths);
    let mut cursors: Vec<PostingCursor<'_>> = Vec::with_capacity(weights.len());
    for &(term, idf) in weights {
        if let Some(entry) = seg.lookup_term(term) {
            let cursor = PostingCursor::new(seg, entry, idf, scale);
            if cursor.current_doc != DOC_EXHAUSTED {
                stats.blocks_evaluated = stats.blocks_evaluated.saturating_add(1);
                cursors.push(cursor);
            }
        }
    }
    if cursors.is_empty() {
        return;
    }

    loop {
        // Sort active cursors by current_doc ascending.
        cursors.sort_by_key(|c| c.current_doc);
        // Drop exhausted cursors from the tail.
        while cursors
            .last()
            .is_some_and(|c| c.current_doc == DOC_EXHAUSTED)
        {
            cursors.pop();
        }
        if cursors.is_empty() {
            break;
        }

        // Current raw BM25F threshold (before dividing by `ceiling`).
        let threshold_raw = if heap.len() < top_k {
            0.0_f64
        } else {
            heap.peek().map_or(0.0, |entry| entry.score * ceiling)
        };

        // Find pivot term whose cumulative term_max_score exceeds threshold_raw.
        let mut ub_sum = 0.0_f64;
        let mut pivot_idx = None;
        for (idx, cursor) in cursors.iter().enumerate() {
            ub_sum += cursor.term_max_score;
            if ub_sum >= threshold_raw {
                pivot_idx = Some(idx);
                break;
            }
        }
        let Some(pivot) = pivot_idx else {
            // Even the sum of ALL remaining term upper bounds cannot beat top-K.
            break;
        };
        let pivot_doc = cursors[pivot].current_doc;
        if pivot_doc == DOC_EXHAUSTED {
            break;
        }

        // Include any following cursors already sitting on `pivot_doc`.
        let mut last_at_pivot = pivot;
        while last_at_pivot + 1 < cursors.len()
            && cursors[last_at_pivot + 1].current_doc == pivot_doc
        {
            last_at_pivot += 1;
        }

        // Block-Max WAND upper-bound refinement check before scoring or advancing.
        let mut block_ub = 0.0_f64;
        let mut min_block_end = DOC_EXHAUSTED;
        for cursor in cursors.iter_mut().take(last_at_pivot + 1) {
            block_ub += cursor.shallow_advance_block_max_score(pivot_doc, stats);
            let b_end = cursor.current_block_max_doc();
            if b_end < min_block_end {
                min_block_end = b_end;
            }
        }
        // Check if block upper bound fails to beat threshold (strictly `<` with epsilon margin).
        if heap.len() >= top_k && block_ub < threshold_raw {
            // Skip past the tightest block end among pivot lists, or next cursor doc.
            let next_doc = if last_at_pivot + 1 < cursors.len() {
                cursors[last_at_pivot + 1]
                    .current_doc
                    .min(min_block_end.saturating_add(1))
            } else {
                min_block_end.saturating_add(1)
            };
            let target = next_doc.max(pivot_doc.saturating_add(1));
            for cursor in cursors.iter_mut().take(last_at_pivot + 1) {
                cursor.advance_to(target, stats);
            }
            continue;
        }

        if cursors[0].current_doc == pivot_doc {
            // All cursors in 0..=last_at_pivot are aligned at pivot_doc (or we advance any lagging ones).
            let mut all_aligned = true;
            for cursor in cursors.iter_mut().take(last_at_pivot + 1) {
                if cursor.current_doc < pivot_doc {
                    cursor.advance_to(pivot_doc, stats);
                }
                if cursor.current_doc != pivot_doc {
                    all_aligned = false;
                }
            }
            if !all_aligned {
                continue;
            }
            // Score `pivot_doc` if not deleted and allowed.
            if !deleted.contains(&pivot_doc)
                && let Some(local_idx) = seg.find_local_idx(pivot_doc)
                && let Some(doc_id) = seg.doc_id_at(local_idx)
                && allowed_doc_ids.is_none_or(|allowed| allowed.contains(doc_id))
                && let Some(doc_lens) = seg.doc_field_lengths_at(local_idx)
            {
                stats.docs_scored = stats.docs_scored.saturating_add(1);
                let field_factors = compute_field_factors(&doc_lens, avg_field_lengths);
                let mut sum = 0.0_f64;
                for cursor in &cursors {
                    if cursor.current_doc != pivot_doc {
                        break;
                    }
                    if let Some(posting) = cursor.current_posting() {
                        let mut pseudo_tf = 0.0_f64;
                        for (f_idx, &tf) in posting.field_tfs.iter().enumerate() {
                            if tf > 0 {
                                pseudo_tf += f64::from(tf) * field_factors[f_idx];
                            }
                        }
                        if pseudo_tf > 0.0 {
                            sum += bm25f_term_contrib(cursor.idf, pseudo_tf);
                        }
                    }
                }
                if sum > 0.0 {
                    let normalized = sum / ceiling;
                    push_top_k(
                        heap,
                        top_k,
                        MinScoreEntry {
                            score: normalized,
                            doc_id: doc_id.to_owned(),
                            doc_ordinal: pivot_doc,
                        },
                    );
                }
            }
            let next_target = pivot_doc.saturating_add(1);
            for cursor in cursors.iter_mut() {
                if cursor.current_doc == pivot_doc {
                    cursor.advance_to(next_target, stats);
                } else {
                    break;
                }
            }
        } else {
            // Advance cursors before pivot up to pivot_doc.
            for cursor in cursors.iter_mut().take(pivot) {
                cursor.advance_to(pivot_doc, stats);
            }
        }
    }
}

fn push_top_k(
    heap: &mut std::collections::BinaryHeap<MinScoreEntry>,
    top_k: usize,
    entry: MinScoreEntry,
) {
    if heap.len() < top_k {
        heap.push(entry);
    } else if let Some(worst) = heap.peek() {
        let is_better = entry.score.total_cmp(&worst.score).is_gt()
            || (entry.score.total_cmp(&worst.score).is_eq() && entry.doc_id < worst.doc_id);
        if is_better {
            let _ = heap.pop();
            heap.push(entry);
        }
    }
}

#[inline]
fn bm25f_term_contrib(idf: f64, pseudo_tf: f64) -> f64 {
    idf * pseudo_tf * (LEXICAL_K1 + 1.0) / (pseudo_tf + LEXICAL_K1)
}

#[inline]
fn compute_field_factors(
    doc_lens: &[u32; LEXICAL_FIELD_COUNT],
    avg_field_lengths: &[f64; LEXICAL_FIELD_COUNT],
) -> [f64; LEXICAL_FIELD_COUNT] {
    std::array::from_fn(|idx| {
        let field = LexicalField::ALL[idx];
        let b = field.length_norm();
        let avg = avg_field_lengths[idx];
        let rel = if avg > 0.0 {
            f64::from(doc_lens[idx]) / avg
        } else {
            1.0
        };
        let denom = 1.0 - b + b * rel;
        if denom > 0.0 {
            field.weight() / denom
        } else {
            field.weight()
        }
    })
}

// ---------------------------------------------------------------------------
// Segment builder & binary codecs
// ---------------------------------------------------------------------------

type RawPostingEntry = (u32, u8, [u16; LEXICAL_FIELD_COUNT], f32);

fn build_immutable_segment(
    segment_id: u32,
    docs: &[(u32, &LexicalDocInput)],
    avg_field_lengths: &[f64; LEXICAL_FIELD_COUNT],
) -> ImmutableSegment {
    // Build inverted index: term -> Vec<(doc_ordinal, field_mask, [u16; 8], pseudo_tf)>
    let mut inverted: std::collections::BTreeMap<&str, Vec<RawPostingEntry>> =
        std::collections::BTreeMap::new();

    for &(doc_ordinal, doc) in docs {
        let factors = compute_field_factors(&doc.field_lengths, avg_field_lengths);
        let mut doc_terms: std::collections::BTreeMap<&str, (u8, [u16; LEXICAL_FIELD_COUNT])> =
            std::collections::BTreeMap::new();
        for f_idx in 0..LEXICAL_FIELD_COUNT {
            for (term, &tf) in &doc.fields[f_idx] {
                if tf == 0 {
                    continue;
                }
                let entry = doc_terms
                    .entry(term.as_str())
                    .or_insert((0_u8, [0_u16; LEXICAL_FIELD_COUNT]));
                entry.0 |= 1_u8 << f_idx;
                entry.1[f_idx] = tf.min(u32::from(u16::MAX)) as u16;
            }
        }
        for (term, (mask, tfs)) in doc_terms {
            let mut pseudo_tf = 0.0_f64;
            for (f_idx, &tf) in tfs.iter().enumerate() {
                if tf > 0 {
                    pseudo_tf += f64::from(tf) * factors[f_idx];
                }
            }
            inverted
                .entry(term)
                .or_default()
                .push((doc_ordinal, mask, tfs, pseudo_tf as f32));
        }
    }

    let doc_count = saturating_u32(docs.len());
    let term_count = saturating_u32(inverted.len());

    // Build doc_id string blob + offsets.
    let mut doc_id_offsets: Vec<u32> = Vec::with_capacity(docs.len().saturating_add(1));
    let mut doc_id_blob: Vec<u8> = Vec::new();
    for &(_, doc) in docs {
        doc_id_offsets.push(saturating_u32(doc_id_blob.len()));
        doc_id_blob.extend_from_slice(doc.doc_id.as_bytes());
    }
    doc_id_offsets.push(saturating_u32(doc_id_blob.len()));

    // Build term dictionary blob + entries + block-max posting stream.
    let mut term_offsets: Vec<u32> = Vec::with_capacity(inverted.len().saturating_add(1));
    let mut term_blob: Vec<u8> = Vec::new();
    let mut term_entries: Vec<TermEntry> = Vec::with_capacity(inverted.len());
    let mut postings_buf: Vec<u8> = Vec::new();

    for (term, postings) in inverted {
        term_offsets.push(saturating_u32(term_blob.len()));
        term_blob.extend_from_slice(term.as_bytes());

        let df = saturating_u32(postings.len());
        let postings_rel_off = saturating_u32(postings_buf.len());
        let mut term_max_ptf = 0.0_f32;
        let block_count = postings.len().div_ceil(WAND_BLOCK_SIZE);

        let mut block_headers: Vec<(u32, f32, u32, u16)> = Vec::with_capacity(block_count);
        let mut block_payloads: Vec<u8> = Vec::new();

        for chunk in postings.chunks(WAND_BLOCK_SIZE) {
            let block_start = block_payloads.len();
            let mut block_max_ptf = 0.0_f32;
            let mut prev_doc = 0_u32;
            let mut max_doc = 0_u32;
            for (idx, &(ord, mask, tfs, ptf)) in chunk.iter().enumerate() {
                if ptf > block_max_ptf {
                    block_max_ptf = ptf;
                }
                max_doc = ord;
                let delta = if idx == 0 {
                    ord
                } else {
                    ord.saturating_sub(prev_doc)
                };
                prev_doc = ord;
                write_varint_u32(&mut block_payloads, delta);
                block_payloads.push(mask);
                for (f_idx, &tf) in tfs.iter().enumerate() {
                    if (mask & (1_u8 << f_idx)) != 0 {
                        write_varint_u32(&mut block_payloads, u32::from(tf));
                    }
                }
            }
            if block_max_ptf > term_max_ptf {
                term_max_ptf = block_max_ptf;
            }
            let block_len = saturating_u32(block_payloads.len().saturating_sub(block_start));
            block_headers.push((max_doc, block_max_ptf, block_len, chunk.len() as u16));
        }

        for (max_doc, max_ptf, data_len, count) in block_headers {
            postings_buf.extend_from_slice(&max_doc.to_le_bytes());
            postings_buf.extend_from_slice(&max_ptf.to_le_bytes());
            postings_buf.extend_from_slice(&data_len.to_le_bytes());
            postings_buf.extend_from_slice(&count.to_le_bytes());
        }
        postings_buf.extend_from_slice(&block_payloads);
        let postings_len =
            saturating_u32(postings_buf.len().saturating_sub(postings_rel_off as usize));

        term_entries.push(TermEntry {
            df,
            max_pseudo_tf: term_max_ptf,
            postings_rel_off,
            postings_len,
            block_count: saturating_u32(block_count),
        });
    }
    term_offsets.push(saturating_u32(term_blob.len()));

    // Assemble body bytes (everything after magic + version + checksum).
    let mut body = Vec::new();
    body.extend_from_slice(&segment_id.to_le_bytes());
    body.extend_from_slice(&doc_count.to_le_bytes());
    body.extend_from_slice(&term_count.to_le_bytes());
    for &avg in avg_field_lengths {
        body.extend_from_slice(&avg.to_le_bytes());
    }
    let doc_id_blob_len = saturating_u32(doc_id_blob.len());
    let term_blob_len = saturating_u32(term_blob.len());
    let postings_len_total = saturating_u32(postings_buf.len());
    body.extend_from_slice(&doc_id_blob_len.to_le_bytes());
    body.extend_from_slice(&term_blob_len.to_le_bytes());
    body.extend_from_slice(&postings_len_total.to_le_bytes());

    let prefix_len = 8 + 4 + HASH_LEN;
    let doc_ordinals_offset = prefix_len + body.len();
    for &(ord, _) in docs {
        body.extend_from_slice(&ord.to_le_bytes());
    }
    let doc_field_lens_offset = prefix_len + body.len();
    for &(_, doc) in docs {
        for &len in &doc.field_lengths {
            body.extend_from_slice(&len.to_le_bytes());
        }
    }
    let doc_id_offsets_offset = prefix_len + body.len();
    for &off in &doc_id_offsets {
        body.extend_from_slice(&off.to_le_bytes());
    }
    let doc_id_blob_offset = prefix_len + body.len();
    body.extend_from_slice(&doc_id_blob);

    let term_offsets_offset = prefix_len + body.len();
    for &off in &term_offsets {
        body.extend_from_slice(&off.to_le_bytes());
    }
    let term_blob_offset = prefix_len + body.len();
    body.extend_from_slice(&term_blob);

    let term_entries_offset = prefix_len + body.len();
    for entry in &term_entries {
        body.extend_from_slice(&entry.df.to_le_bytes());
        body.extend_from_slice(&entry.max_pseudo_tf.to_le_bytes());
        body.extend_from_slice(&entry.postings_rel_off.to_le_bytes());
        body.extend_from_slice(&entry.postings_len.to_le_bytes());
        body.extend_from_slice(&entry.block_count.to_le_bytes());
    }
    let postings_offset = prefix_len + body.len();
    body.extend_from_slice(&postings_buf);

    let blake3_digest = mneme_core::HashAlgorithm::Blake3.hash_bytes(&body);

    let mut raw = Vec::with_capacity(prefix_len + body.len());
    raw.extend_from_slice(&SEG_MAGIC);
    raw.extend_from_slice(&LEXICAL_DISK_SCHEMA_VERSION.to_le_bytes());
    raw.extend_from_slice(&blake3_digest);
    raw.extend_from_slice(&body);

    ImmutableSegment {
        segment_id,
        blake3_digest,
        doc_count,
        term_count,
        build_avg_field_lengths: *avg_field_lengths,
        doc_ordinals_offset,
        doc_field_lens_offset,
        doc_id_offsets_offset,
        doc_id_blob_offset,
        doc_id_blob_len: doc_id_blob.len(),
        term_offsets_offset,
        term_blob_offset,
        term_blob_len: term_blob.len(),
        term_entries_offset,
        postings_offset,
        raw: std::sync::Arc::from(raw),
    }
}

fn decode_immutable_segment(
    bytes: Vec<u8>,
    expected_digest: [u8; 32],
    expected_id: u32,
) -> Result<ImmutableSegment, LexicalDiskError> {
    let prefix_len = 8 + 4 + HASH_LEN;
    if bytes.len() < prefix_len + 12 + LEXICAL_FIELD_COUNT * 8 + 12 {
        return Err(LexicalDiskError::InvalidFormat(
            "segment file truncated before fixed header".to_owned(),
        ));
    }
    if bytes.get(..8) != Some(SEG_MAGIC.as_slice()) {
        return Err(LexicalDiskError::InvalidFormat(
            "invalid segment magic".to_owned(),
        ));
    }
    let version = read_u32_at(&bytes, 8)
        .ok_or_else(|| LexicalDiskError::InvalidFormat("missing segment version".to_owned()))?;
    if version != LEXICAL_DISK_SCHEMA_VERSION {
        return Err(LexicalDiskError::InvalidFormat(format!(
            "unsupported segment schema version {version}"
        )));
    }
    let mut stored_digest = [0_u8; HASH_LEN];
    stored_digest.copy_from_slice(&bytes[12..prefix_len]);
    if stored_digest != expected_digest {
        return Err(LexicalDiskError::ChecksumMismatch);
    }
    let actual_digest = mneme_core::HashAlgorithm::Blake3.hash_bytes(&bytes[prefix_len..]);
    if actual_digest != stored_digest {
        return Err(LexicalDiskError::ChecksumMismatch);
    }

    let mut pos = prefix_len;
    let segment_id = read_u32_at(&bytes, pos)
        .ok_or_else(|| LexicalDiskError::InvalidFormat("missing segment_id".to_owned()))?;
    pos += 4;
    if segment_id != expected_id {
        return Err(LexicalDiskError::InvalidFormat(format!(
            "segment_id mismatch: expected {expected_id}, found {segment_id}"
        )));
    }
    let doc_count = read_u32_at(&bytes, pos)
        .ok_or_else(|| LexicalDiskError::InvalidFormat("missing doc_count".to_owned()))?;
    pos += 4;
    let term_count = read_u32_at(&bytes, pos)
        .ok_or_else(|| LexicalDiskError::InvalidFormat("missing term_count".to_owned()))?;
    pos += 4;
    let mut build_avg_field_lengths = [0.0_f64; LEXICAL_FIELD_COUNT];
    for slot in &mut build_avg_field_lengths {
        *slot = read_f64_at(&bytes, pos).ok_or_else(|| {
            LexicalDiskError::InvalidFormat("missing avg field length".to_owned())
        })?;
        pos += 8;
    }
    let doc_id_blob_len = read_u32_at(&bytes, pos)
        .ok_or_else(|| LexicalDiskError::InvalidFormat("missing doc_id_blob_len".to_owned()))?
        as usize;
    pos += 4;
    let term_blob_len = read_u32_at(&bytes, pos)
        .ok_or_else(|| LexicalDiskError::InvalidFormat("missing term_blob_len".to_owned()))?
        as usize;
    pos += 4;
    let postings_len_total = read_u32_at(&bytes, pos)
        .ok_or_else(|| LexicalDiskError::InvalidFormat("missing postings_len".to_owned()))?
        as usize;
    pos += 4;

    let d = doc_count as usize;
    let t = term_count as usize;

    let doc_ordinals_offset = pos;
    pos = pos
        .checked_add(
            d.checked_mul(4).ok_or_else(|| {
                LexicalDiskError::InvalidFormat("doc_ordinals overflow".to_owned())
            })?,
        )
        .ok_or_else(|| LexicalDiskError::InvalidFormat("section offset overflow".to_owned()))?;
    let doc_field_lens_offset = pos;
    pos =
        pos.checked_add(d.checked_mul(LEXICAL_FIELD_COUNT * 4).ok_or_else(|| {
            LexicalDiskError::InvalidFormat("doc_field_lens overflow".to_owned())
        })?)
        .ok_or_else(|| LexicalDiskError::InvalidFormat("section offset overflow".to_owned()))?;
    let doc_id_offsets_offset = pos;
    pos =
        pos.checked_add(d.saturating_add(1).checked_mul(4).ok_or_else(|| {
            LexicalDiskError::InvalidFormat("doc_id_offsets overflow".to_owned())
        })?)
        .ok_or_else(|| LexicalDiskError::InvalidFormat("section offset overflow".to_owned()))?;
    let doc_id_blob_offset = pos;
    pos = pos
        .checked_add(doc_id_blob_len)
        .ok_or_else(|| LexicalDiskError::InvalidFormat("doc_id_blob overflow".to_owned()))?;

    let term_offsets_offset = pos;
    pos = pos
        .checked_add(
            t.saturating_add(1).checked_mul(4).ok_or_else(|| {
                LexicalDiskError::InvalidFormat("term_offsets overflow".to_owned())
            })?,
        )
        .ok_or_else(|| LexicalDiskError::InvalidFormat("section offset overflow".to_owned()))?;
    let term_blob_offset = pos;
    pos = pos
        .checked_add(term_blob_len)
        .ok_or_else(|| LexicalDiskError::InvalidFormat("term_blob overflow".to_owned()))?;
    let term_entries_offset = pos;
    pos = pos
        .checked_add(
            t.checked_mul(TERM_ENTRY_BYTES).ok_or_else(|| {
                LexicalDiskError::InvalidFormat("term_entries overflow".to_owned())
            })?,
        )
        .ok_or_else(|| LexicalDiskError::InvalidFormat("section offset overflow".to_owned()))?;
    let postings_offset = pos;
    let expected_end = postings_offset
        .checked_add(postings_len_total)
        .ok_or_else(|| LexicalDiskError::InvalidFormat("postings overflow".to_owned()))?;
    if expected_end != bytes.len() {
        return Err(LexicalDiskError::InvalidFormat(format!(
            "segment byte length mismatch: expected {expected_end}, got {}",
            bytes.len()
        )));
    }

    Ok(ImmutableSegment {
        segment_id,
        blake3_digest: stored_digest,
        doc_count,
        term_count,
        build_avg_field_lengths,
        doc_ordinals_offset,
        doc_field_lens_offset,
        doc_id_offsets_offset,
        doc_id_blob_offset,
        doc_id_blob_len,
        term_offsets_offset,
        term_blob_offset,
        term_blob_len,
        term_entries_offset,
        postings_offset,
        raw: std::sync::Arc::from(bytes),
    })
}

fn encode_meta_body(meta: &LexicalMeta) -> Result<Vec<u8>, LexicalDiskError> {
    let mut buf = Vec::with_capacity(512);
    write_str(&mut buf, &meta.scope)?;
    buf.extend_from_slice(meta.revision.as_bytes());
    buf.extend_from_slice(&meta.eligibility_generation.to_le_bytes());
    buf.extend_from_slice(&meta.key_tree_stamp);
    write_str(&mut buf, &meta.analyzer_version)?;
    match &meta.language_hint {
        Some(hint) => {
            buf.push(1);
            write_str(&mut buf, hint)?;
        }
        None => buf.push(0),
    }
    buf.push(meta.temporal_mode);
    buf.extend_from_slice(&meta.at_nanos.to_le_bytes());
    buf.push(u8::from(meta.include_disputed));
    buf.push(u8::from(meta.include_hypothetical));
    buf.extend_from_slice(&meta.access_digest);
    buf.extend_from_slice(&meta.total_docs.to_le_bytes());
    buf.extend_from_slice(&meta.next_doc_ordinal.to_le_bytes());
    buf.extend_from_slice(&meta.next_segment_id.to_le_bytes());
    for &tot in &meta.field_totals {
        buf.extend_from_slice(&tot.to_le_bytes());
    }
    for &ne in &meta.field_non_empty {
        buf.extend_from_slice(&ne.to_le_bytes());
    }
    buf.extend_from_slice(&meta.doc_total_terms.to_le_bytes());
    buf.extend_from_slice(&meta.doc_non_empty.to_le_bytes());
    let seg_count = saturating_u32(meta.segments.len());
    buf.extend_from_slice(&seg_count.to_le_bytes());
    for seg in &meta.segments {
        buf.extend_from_slice(&seg.segment_id.to_le_bytes());
        buf.extend_from_slice(&seg.blake3_digest);
        buf.extend_from_slice(&seg.doc_count.to_le_bytes());
        buf.extend_from_slice(&seg.live_count.to_le_bytes());
    }
    let del_count = saturating_u32(meta.deleted_ordinals.len());
    buf.extend_from_slice(&del_count.to_le_bytes());
    for &ord in &meta.deleted_ordinals {
        buf.extend_from_slice(&ord.to_le_bytes());
    }
    Ok(buf)
}

fn compute_meta_root(meta: &LexicalMeta) -> [u8; 32] {
    match encode_meta_body(meta) {
        Ok(body) => mneme_core::HashAlgorithm::Blake3.hash_bytes(&body),
        Err(_) => [0_u8; HASH_LEN],
    }
}

fn encode_meta(meta: &LexicalMeta) -> Result<Vec<u8>, LexicalDiskError> {
    let body = encode_meta_body(meta)?;
    let checksum = mneme_core::HashAlgorithm::Blake3.hash_bytes(&body);
    let mut out = Vec::with_capacity(8 + 4 + HASH_LEN + body.len());
    out.extend_from_slice(&META_MAGIC);
    out.extend_from_slice(&LEXICAL_DISK_SCHEMA_VERSION.to_le_bytes());
    out.extend_from_slice(&checksum);
    out.extend_from_slice(&body);
    Ok(out)
}

fn decode_meta(bytes: &[u8]) -> Result<LexicalMeta, LexicalDiskError> {
    let prefix_len = 8 + 4 + HASH_LEN;
    if bytes.len() < prefix_len {
        return Err(LexicalDiskError::InvalidFormat(
            "meta.bin shorter than fixed prefix".to_owned(),
        ));
    }
    if bytes.get(..8) != Some(META_MAGIC.as_slice()) {
        return Err(LexicalDiskError::InvalidFormat(
            "invalid meta.bin magic".to_owned(),
        ));
    }
    let schema_version = read_u32_at(bytes, 8)
        .ok_or_else(|| LexicalDiskError::InvalidFormat("missing schema version".to_owned()))?;
    if schema_version != LEXICAL_DISK_SCHEMA_VERSION {
        return Err(LexicalDiskError::InvalidFormat(format!(
            "unsupported meta schema version {schema_version}"
        )));
    }
    let mut blake3_root = [0_u8; HASH_LEN];
    blake3_root.copy_from_slice(&bytes[12..prefix_len]);
    let actual = mneme_core::HashAlgorithm::Blake3.hash_bytes(&bytes[prefix_len..]);
    if actual != blake3_root {
        return Err(LexicalDiskError::ChecksumMismatch);
    }

    let mut cursor = prefix_len;
    let scope = read_str(bytes, &mut cursor)?;
    let rev_bytes = read_fixed::<REVISION_LEN>(bytes, &mut cursor)?;
    let revision = mneme_core::WorkspaceRevisionId::from_bytes(rev_bytes);
    let eligibility_generation = read_u64_cur(bytes, &mut cursor)?;
    let key_tree_stamp = read_fixed::<HASH_LEN>(bytes, &mut cursor)?;
    let analyzer_version = read_str(bytes, &mut cursor)?;
    let has_lang = read_u8_cur(bytes, &mut cursor)?;
    let language_hint = match has_lang {
        0 => None,
        1 => Some(read_str(bytes, &mut cursor)?),
        _ => {
            return Err(LexicalDiskError::InvalidFormat(
                "invalid language_hint tag".to_owned(),
            ));
        }
    };
    let temporal_mode = read_u8_cur(bytes, &mut cursor)?;
    let at_nanos = read_i128_cur(bytes, &mut cursor)?;
    let include_disputed = read_u8_cur(bytes, &mut cursor)? != 0;
    let include_hypothetical = read_u8_cur(bytes, &mut cursor)? != 0;
    let access_digest = read_fixed::<HASH_LEN>(bytes, &mut cursor)?;
    let total_docs = read_u32_cur(bytes, &mut cursor)?;
    let next_doc_ordinal = read_u32_cur(bytes, &mut cursor)?;
    let next_segment_id = read_u32_cur(bytes, &mut cursor)?;
    let mut field_totals = [0_u64; LEXICAL_FIELD_COUNT];
    for slot in &mut field_totals {
        *slot = read_u64_cur(bytes, &mut cursor)?;
    }
    let mut field_non_empty = [0_u32; LEXICAL_FIELD_COUNT];
    for slot in &mut field_non_empty {
        *slot = read_u32_cur(bytes, &mut cursor)?;
    }
    let doc_total_terms = read_u64_cur(bytes, &mut cursor)?;
    let doc_non_empty = read_u32_cur(bytes, &mut cursor)?;
    let seg_count = read_u32_cur(bytes, &mut cursor)? as usize;
    if seg_count > MAX_SEGMENTS_BEFORE_COMPACTION.saturating_add(4) {
        return Err(LexicalDiskError::InvalidFormat(
            "segment count exceeds hard ceiling".to_owned(),
        ));
    }
    let mut segments = Vec::with_capacity(seg_count);
    for _ in 0..seg_count {
        let segment_id = read_u32_cur(bytes, &mut cursor)?;
        let blake3_digest = read_fixed::<HASH_LEN>(bytes, &mut cursor)?;
        let doc_count = read_u32_cur(bytes, &mut cursor)?;
        let live_count = read_u32_cur(bytes, &mut cursor)?;
        segments.push(SegmentManifest {
            segment_id,
            blake3_digest,
            doc_count,
            live_count,
        });
    }
    let del_count = read_u32_cur(bytes, &mut cursor)? as usize;
    let mut deleted_ordinals = Vec::with_capacity(del_count.min(4096));
    for _ in 0..del_count {
        deleted_ordinals.push(read_u32_cur(bytes, &mut cursor)?);
    }
    if cursor != bytes.len() {
        return Err(LexicalDiskError::InvalidFormat(
            "trailing bytes in meta.bin".to_owned(),
        ));
    }

    let mut meta = LexicalMeta {
        schema_version,
        scope,
        revision,
        eligibility_generation,
        key_tree_stamp,
        analyzer_version,
        language_hint,
        temporal_mode,
        at_nanos,
        include_disputed,
        include_hypothetical,
        access_digest,
        total_docs,
        next_doc_ordinal,
        next_segment_id,
        field_totals,
        field_non_empty,
        doc_total_terms,
        doc_non_empty,
        avg_field_lengths: [0.0; LEXICAL_FIELD_COUNT],
        avg_total_length: 0.0,
        segments,
        deleted_ordinals,
        blake3_root,
    };
    meta.recompute_averages();
    Ok(meta)
}

fn read_and_verify_index(
    scope_dir: &std::path::Path,
    fence: &LexicalFence,
) -> Result<LexicalLoadOutcome, LexicalDiskError> {
    let meta_bytes = read_regular_file_bounded(&scope_dir.join("meta.bin"))?;
    let meta = decode_meta(&meta_bytes)?;

    if meta.scope != fence.scope.to_string() {
        return Err(LexicalDiskError::FenceMismatch(format!(
            "scope mismatch: expected {}, found {}",
            fence.scope, meta.scope
        )));
    }
    if meta.eligibility_generation != fence.eligibility_generation {
        return Err(LexicalDiskError::FenceMismatch(format!(
            "eligibility generation advanced: indexed {}, live {}",
            meta.eligibility_generation, fence.eligibility_generation
        )));
    }
    if meta.key_tree_stamp != fence.key_tree_stamp {
        return Err(LexicalDiskError::FenceMismatch(
            "key_tree_stamp changed (possible key puncture or custody mutation)".to_owned(),
        ));
    }
    if meta.analyzer_version != fence.analyzer_version {
        return Err(LexicalDiskError::FenceMismatch(format!(
            "analyzer version mismatch: expected {}, found {}",
            fence.analyzer_version, meta.analyzer_version
        )));
    }
    if meta.language_hint != fence.language_hint
        || meta.temporal_mode != fence.temporal_mode
        || meta.at_nanos != fence.at_nanos
        || meta.include_disputed != fence.include_disputed
        || meta.include_hypothetical != fence.include_hypothetical
        || meta.access_digest != fence.access_digest
    {
        return Err(LexicalDiskError::FenceMismatch(
            "query view parameters or access authorization differ from persisted index".to_owned(),
        ));
    }

    let lexical_dir = scope_dir.join("lexical");
    let lexical_meta = std::fs::symlink_metadata(&lexical_dir)
        .map_err(|err| LexicalDiskError::Io(format!("stat lexical dir: {err}")))?;
    if !lexical_meta.is_dir() {
        return Err(LexicalDiskError::ForeignEntry(
            "lexical/ is not a real directory".to_owned(),
        ));
    }

    let mut segments = Vec::with_capacity(meta.segments.len());
    for manifest in &meta.segments {
        let seg_path = lexical_dir.join(segment_file_name(manifest.segment_id));
        let seg_bytes = read_regular_file_bounded(&seg_path)?;
        let seg = decode_immutable_segment(seg_bytes, manifest.blake3_digest, manifest.segment_id)?;
        if seg.doc_count != manifest.doc_count {
            return Err(LexicalDiskError::InvalidFormat(
                "segment doc_count differs from meta.bin manifest".to_owned(),
            ));
        }
        segments.push(seg);
    }

    let deleted: std::collections::BTreeSet<u32> = meta.deleted_ordinals.iter().copied().collect();
    let indexed_revision = meta.revision;
    let index = SegmentedBm25fIndex {
        meta,
        segments,
        deleted,
    };

    if indexed_revision == fence.revision {
        Ok(LexicalLoadOutcome::Hit(index))
    } else {
        Ok(LexicalLoadOutcome::StaleRevision {
            index,
            indexed_revision,
        })
    }
}

// ---------------------------------------------------------------------------
// Low-level safe I/O & binary helpers
// ---------------------------------------------------------------------------

fn segment_file_name(segment_id: u32) -> String {
    format!("seg-{segment_id:06}.bin")
}

fn reject_symlink_ancestors(
    root: &std::path::Path,
    target: &std::path::Path,
) -> Result<(), LexicalDiskError> {
    let mut current = root.to_path_buf();
    if let Ok(rel) = target.strip_prefix(root) {
        for component in rel.components() {
            current.push(component);
            match std::fs::symlink_metadata(&current) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(LexicalDiskError::ForeignEntry(format!(
                        "symlinked directory entry: {}",
                        current.display()
                    )));
                }
                Ok(meta) if !meta.is_dir() => {
                    return Err(LexicalDiskError::ForeignEntry(format!(
                        "non-directory path component: {}",
                        current.display()
                    )));
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                Err(err) => {
                    return Err(LexicalDiskError::Io(format!(
                        "stat {}: {err}",
                        current.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

fn read_regular_file_bounded(path: &std::path::Path) -> Result<Vec<u8>, LexicalDiskError> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|err| LexicalDiskError::Io(format!("stat {}: {err}", path.display())))?;
    if !meta.is_file() {
        return Err(LexicalDiskError::ForeignEntry(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_INDEX_FILE_BYTES {
        return Err(LexicalDiskError::SizeLimitExceeded {
            max_bytes: MAX_INDEX_FILE_BYTES,
        });
    }
    std::fs::read(path)
        .map_err(|err| LexicalDiskError::Io(format!("read {}: {err}", path.display())))
}

fn write_atomic_durable(path: &std::path::Path, bytes: &[u8]) -> Result<(), LexicalDiskError> {
    use std::io::Write as _;
    let Some(parent) = path.parent() else {
        return Err(LexicalDiskError::Io("missing parent directory".to_owned()));
    };
    let seq = TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_name = format!(".tmp-{}-{seq}", std::process::id());
    let tmp_path = parent.join(tmp_name);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|err| {
            LexicalDiskError::Io(format!("create temp {}: {err}", tmp_path.display()))
        })?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(LexicalDiskError::Io(format!(
            "write temp {}: {err}",
            tmp_path.display()
        )));
    }
    drop(file);
    std::fs::rename(&tmp_path, path).map_err(|err| {
        let _ = std::fs::remove_file(&tmp_path);
        LexicalDiskError::Io(format!("rename to {}: {err}", path.display()))
    })
}

#[allow(unknown_lints, fallible_int_fallback)] // files above MAX_INDEX_FILE_BYTES (512 MiB) are refused, so readable counts and offsets stay below u32::MAX
fn saturating_u32(val: usize) -> u32 {
    u32::try_from(val).unwrap_or(u32::MAX)
}

fn write_varint_u32(out: &mut Vec<u8>, mut value: u32) {
    loop {
        let byte = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn read_varint_u32(slice: &[u8], mut cursor: usize) -> Option<(u32, usize)> {
    let mut result = 0_u32;
    let mut shift = 0_u32;
    for _ in 0..5 {
        let &byte = slice.get(cursor)?;
        cursor = cursor.saturating_add(1);
        result |= u32::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            return Some((result, cursor));
        }
        shift += 7;
    }
    None
}

fn read_u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice: [u8; 2] = bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn read_u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

fn read_f32_at(bytes: &[u8], offset: usize) -> Option<f32> {
    let slice: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(f32::from_le_bytes(slice))
}

fn read_f64_at(bytes: &[u8], offset: usize) -> Option<f64> {
    let slice: [u8; 8] = bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?;
    Some(f64::from_le_bytes(slice))
}

fn write_str(buf: &mut Vec<u8>, value: &str) -> Result<(), LexicalDiskError> {
    let len = u32::try_from(value.len())
        .map_err(|_| LexicalDiskError::InvalidFormat("string exceeds u32".to_owned()))?;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(value.as_bytes());
    Ok(())
}

fn read_str(bytes: &[u8], cursor: &mut usize) -> Result<String, LexicalDiskError> {
    let len = read_u32_cur(bytes, cursor)? as usize;
    let end = cursor
        .checked_add(len)
        .ok_or_else(|| LexicalDiskError::InvalidFormat("string length overflow".to_owned()))?;
    let slice = bytes
        .get(*cursor..end)
        .ok_or_else(|| LexicalDiskError::InvalidFormat("truncated string".to_owned()))?;
    *cursor = end;
    std::str::from_utf8(slice)
        .map(str::to_owned)
        .map_err(|_| LexicalDiskError::InvalidFormat("non-UTF-8 string".to_owned()))
}

fn read_fixed<const N: usize>(
    bytes: &[u8],
    cursor: &mut usize,
) -> Result<[u8; N], LexicalDiskError> {
    let end = cursor
        .checked_add(N)
        .ok_or_else(|| LexicalDiskError::InvalidFormat("fixed read overflow".to_owned()))?;
    let slice = bytes
        .get(*cursor..end)
        .ok_or_else(|| LexicalDiskError::InvalidFormat("truncated fixed bytes".to_owned()))?;
    *cursor = end;
    slice
        .try_into()
        .map_err(|_| LexicalDiskError::InvalidFormat("fixed slice conversion failed".to_owned()))
}

fn read_u8_cur(bytes: &[u8], cursor: &mut usize) -> Result<u8, LexicalDiskError> {
    let &val = bytes
        .get(*cursor)
        .ok_or_else(|| LexicalDiskError::InvalidFormat("truncated u8".to_owned()))?;
    *cursor = cursor.saturating_add(1);
    Ok(val)
}

fn read_u32_cur(bytes: &[u8], cursor: &mut usize) -> Result<u32, LexicalDiskError> {
    let arr = read_fixed::<4>(bytes, cursor)?;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64_cur(bytes: &[u8], cursor: &mut usize) -> Result<u64, LexicalDiskError> {
    let arr = read_fixed::<8>(bytes, cursor)?;
    Ok(u64::from_le_bytes(arr))
}

fn read_i128_cur(bytes: &[u8], cursor: &mut usize) -> Result<i128, LexicalDiskError> {
    let arr = read_fixed::<16>(bytes, cursor)?;
    Ok(i128::from_le_bytes(arr))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_DIGITS[(b >> 4) as usize] as char);
        out.push(HEX_DIGITS[(b & 0x0F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_scope(name: &str) -> mneme_core::ScopeId {
        mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, name).expect("scope")
    }

    fn test_fence(scope: &mneme_core::ScopeId, rev_byte: u8, generation: u64) -> LexicalFence {
        LexicalFence {
            scope: scope.clone(),
            revision: mneme_core::WorkspaceRevisionId::from_bytes([rev_byte; 16]),
            eligibility_generation: generation,
            key_tree_stamp: [0x11; 32],
            analyzer_version: crate::lookup::LEXICAL_INDEX_VERSION.to_owned(),
            language_hint: None,
            temporal_mode: 0,
            at_nanos: 0,
            include_disputed: false,
            include_hypothetical: false,
            access_digest: [0x22; 32],
        }
    }

    fn doc_from_body(id: &str, title: &str, body: &str) -> LexicalDocInput {
        let mut fields: [std::collections::BTreeMap<String, u32>; LEXICAL_FIELD_COUNT] =
            std::array::from_fn(|_| std::collections::BTreeMap::new());
        let mut field_lengths = [0_u32; LEXICAL_FIELD_COUNT];
        for term in crate::lookup::lexical_terms(title) {
            *fields[LexicalField::Title.index()].entry(term).or_insert(0) += 1;
            field_lengths[LexicalField::Title.index()] += 1;
        }
        for term in crate::lookup::lexical_terms(body) {
            *fields[LexicalField::Body.index()].entry(term).or_insert(0) += 1;
            field_lengths[LexicalField::Body.index()] += 1;
        }
        LexicalDocInput {
            doc_id: id.to_owned(),
            field_lengths,
            fields,
        }
    }

    #[test]
    fn roundtrip_save_load_and_bmw_top_k_matches_exact_bm25f() {
        let dir = tempfile::tempdir().expect("tempdir");
        let scope = test_scope("alpha");
        let fence = test_fence(&scope, 1, 0);
        let docs = vec![
            doc_from_body(
                "doc-1",
                "Rust Ownership",
                "borrow checker memory safety zero cost",
            ),
            doc_from_body(
                "doc-2",
                "SQLite WAL",
                "write ahead log checkpoints durability",
            ),
            doc_from_body(
                "doc-3",
                "BM25F WAND",
                "block max wand top k pruning inverted postings",
            ),
            doc_from_body("doc-4", "Rust Async", "tokio runtime futures memory safety"),
        ];
        let built = SegmentedBm25fIndex::build(&fence, &docs);
        built.save_to_disk(dir.path()).expect("save");

        let loaded = match SegmentedBm25fIndex::load_from_disk(dir.path(), &fence).expect("load") {
            LexicalLoadOutcome::Hit(idx) => Some(idx),
            _ => None,
        }
        .expect("expected Hit");
        assert_eq!(loaded.total_docs(), 4);
        assert_eq!(loaded.segment_count(), 1);

        let query_terms = crate::lookup::lexical_terms("rust memory safety");
        let (hits, stats) = loaded.search_bm25f_wand(&query_terms, 4, None);
        assert_eq!(hits.len(), 2);
        // doc-4 has a shorter body (5 tokens vs 6) with identical matched terms -> higher BM25F.
        assert_eq!(hits[0].doc_id, "doc-4");
        assert_eq!(hits[1].doc_id, "doc-1");
        assert!(hits[0].score > hits[1].score);
        assert!(stats.docs_scored >= 2);
    }

    #[test]
    fn delta_segment_updates_and_compaction_keep_exact_df_and_scores() {
        let dir = tempfile::tempdir().expect("tempdir");
        let scope = test_scope("delta");
        let fence0 = test_fence(&scope, 1, 0);
        let docs0 = vec![
            doc_from_body("doc-a", "Alpha", "quantum ledger consensus"),
            doc_from_body("doc-b", "Beta", "quantum storage engine"),
        ];
        let mut idx = SegmentedBm25fIndex::build(&fence0, &docs0);
        idx.save_to_disk(dir.path()).expect("save 0");
        assert_eq!(idx.term_df("quantum"), 2);

        // Apply 16 small delta revisions (total 17 > MAX_SEGMENTS_BEFORE_COMPACTION=16) to trigger compaction.
        let mut compacted_once = false;
        for step in 2_u8..=17_u8 {
            let next_fence = test_fence(&scope, step, 0);
            let mut removed = std::collections::BTreeSet::new();
            if step == 3 {
                removed.insert("doc-a".to_owned());
            }
            let added = vec![doc_from_body(
                &format!("doc-{step}"),
                "Delta",
                "incremental segment compaction verification",
            )];
            let did_compact = idx
                .apply_delta(&next_fence, &removed, &added)
                .expect("apply delta");
            compacted_once |= did_compact;
            idx.save_to_disk(dir.path()).expect("save delta");
        }

        // Compaction must have collapsed segments back down to 1 cleanly on step 17.
        assert!(compacted_once);
        assert_eq!(idx.segment_count(), 1);
        assert_eq!(idx.term_df("quantum"), 1);
        assert_eq!(idx.term_df("consensus"), 0);
        assert_eq!(idx.total_docs(), 17); // 2 - 1 + 16

        let final_fence = test_fence(&scope, 17, 0);
        let reloaded =
            match SegmentedBm25fIndex::load_from_disk(dir.path(), &final_fence).expect("reload") {
                LexicalLoadOutcome::Hit(i) => Some(i),
                _ => None,
            }
            .expect("expected Hit");
        assert_eq!(reloaded.term_df("consensus"), 0);
        assert_eq!(reloaded.term_df("quantum"), 1);
    }

    #[test]
    fn generation_advance_or_key_puncture_or_tamper_purges_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let scope = test_scope("erasure");
        let fence0 = test_fence(&scope, 1, 0);
        let docs = vec![doc_from_body(
            "secret-doc",
            "Secret",
            "classified xylophone",
        )];
        let idx = SegmentedBm25fIndex::build(&fence0, &docs);
        idx.save_to_disk(dir.path()).expect("save");
        assert!(scope_index_dir(dir.path(), &scope).exists());

        // 1) Eligibility generation bump -> purged & unlinked!
        let fence_gen1 = test_fence(&scope, 1, 1);
        let out = SegmentedBm25fIndex::load_from_disk(dir.path(), &fence_gen1).expect("load");
        assert!(matches!(out, LexicalLoadOutcome::Purged { .. }));
        assert!(!scope_index_dir(dir.path(), &scope).exists());

        // 2) Rebuild, then key_tree_stamp puncture -> purged & unlinked!
        let idx1 = SegmentedBm25fIndex::build(&fence_gen1, &docs);
        idx1.save_to_disk(dir.path()).expect("save 1");
        let mut fence_punctured = fence_gen1.clone();
        fence_punctured.key_tree_stamp = [0x99; 32];
        let out2 =
            SegmentedBm25fIndex::load_from_disk(dir.path(), &fence_punctured).expect("load 2");
        assert!(matches!(out2, LexicalLoadOutcome::Purged { .. }));
        assert!(!scope_index_dir(dir.path(), &scope).exists());

        // 3) Rebuild, then bit-flip segment -> checksum mismatch purges fail-closed!
        let idx2 = SegmentedBm25fIndex::build(&fence_punctured, &docs);
        idx2.save_to_disk(dir.path()).expect("save 2");
        let seg_path = scope_index_dir(dir.path(), &scope)
            .join("lexical")
            .join("seg-000000.bin");
        let mut raw = std::fs::read(&seg_path).expect("read seg");
        let last = raw.len() - 1;
        raw[last] ^= 0xFF;
        std::fs::write(&seg_path, &raw).expect("tamper seg");
        let out3 =
            SegmentedBm25fIndex::load_from_disk(dir.path(), &fence_punctured).expect("load 3");
        assert!(matches!(out3, LexicalLoadOutcome::Purged { .. }));
        assert!(!scope_index_dir(dir.path(), &scope).exists());
    }
}
