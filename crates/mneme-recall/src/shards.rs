//! Scope-partitioned durable erasure-fenced quantized vector shards and
//! deterministic overlapping hierarchical chunking.
//!
//! Each authorized scope owns strictly one shard file under the workspace's
//! registered projection storage (`projection/vector-shards/scope-<blake3>.mvec`).
//! No shared cross-scope index ever exists: querying Scope A opens, verifies,
//! traverses, and scores only Scope A's shard.
//!
//! Every shard header binds `(scope, revision, erasure_generation,
//! embedder_identity, schema_version, blake3_checksum)`. Any mismatch in
//! `erasure_generation`, `blake3_checksum`, `schema_version`, or `scope` fails
//! closed, immediately purges the affected shard file from disk, and forces a
//! clean rebuild from the currently authorized snapshot.

/// On-disk vector shard schema version.
pub const VECTOR_SHARD_SCHEMA_VERSION: u32 = 1;

/// Registered projection index version string for quantized vector shards.
pub const VECTOR_SHARD_INDEX_VERSION: &str = "mneme-vector-shard-quantized-v1";

/// Retention participant storage role for scope-partitioned vector shards.
pub const VECTOR_SHARD_STORAGE_ROLE: &str = "vector-shard-projection";

/// Workspace-relative directory registered as the retention inventory locator.
pub const VECTOR_SHARD_INVENTORY_LOCATOR: &str = "projection/vector-shards";

/// Maximum chunks permitted in one scope shard (lifts the legacy 16,384 / 65,536 ceiling to >= 250k).
pub const MAX_SHARD_CHUNKS: u32 = 262_144;

/// Maximum vector dimensionality permitted in one scope shard.
pub const MAX_SHARD_DIMENSIONS: u32 = 4_096;

/// Maximum shard file size in bytes accepted for read or write (512 MiB).
pub const MAX_SHARD_FILE_BYTES: u64 = 512 * 1024 * 1024;

/// Default top-M f32 exact rescore depth after quantized scanning.
pub const DEFAULT_RESCORE_TOP_M: u32 = 64;

/// Default number of IVF clusters probed during ANN `IvfInt8` routing.
pub const DEFAULT_IVF_NPROBE: u32 = 8;

/// Minimum chunk count in a shard before an IVF-Flat routing index is built automatically.
pub const IVF_MIN_CHUNKS: usize = 32;

/// Maximum IVF centroids per scope shard.
pub const MAX_IVF_CLUSTERS: u32 = 256;

/// Bounded deterministic Lloyd refinement iterations when building IVF centroids.
const IVF_LLOYD_ITERATIONS: usize = 4;

const IVF_FLAG_ABSENT: u8 = 0;
const IVF_FLAG_PRESENT: u8 = 1;

/// Default UTF-8 byte window for hierarchical overlapping chunking.
pub const DEFAULT_CHUNK_BYTES: u32 = 1_024;

/// Default UTF-8 overlap bytes between consecutive chunks.
pub const DEFAULT_CHUNK_OVERLAP_BYTES: u32 = 128;

const SHARD_MAGIC: [u8; 8] = *b"MNEMVS01";
const MAGIC_LEN: usize = 8;
const VERSION_LEN: usize = 4;
const CHECKSUM_LEN: usize = 32;
const REVISION_LEN: usize = 16;
const FIXED_PREFIX_LEN: usize = MAGIC_LEN + VERSION_LEN + CHECKSUM_LEN;
const MIN_CHUNK_BYTES: u32 = 4;
const MAX_CHUNK_BYTES: u32 = 16_384;
const MAX_METADATA_STRING_BYTES: usize = 65_536;
const MAX_HEADING_DEPTH: usize = 6;
const MAX_SECTION_PATH_BYTES: usize = 512;
const INT8_QUANT_MAX_F32: f32 = 127.0;
const INT8_QUANT_MIN_F32: f32 = -127.0;
const BITS_PER_WORD: u32 = 64;
const BINARY_PREFILTER_MULTIPLIER: u32 = 4;
const MIN_BINARY_PREFILTER_CANDIDATES: u32 = 64;
const F32_FLAG_ABSENT: u8 = 0;
const F32_FLAG_PRESENT: u8 = 1;
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

static TEMP_FILE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Quantized scanning mode for a scope vector shard.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum QuantizationMode {
    /// Exact symmetric int8 quantized cosine scan over all chunks, with
    /// optional f32 top-M rescore.
    #[default]
    Int8,
    /// 1-bit binary sign-bitset popcount Hamming prefilter followed by exact
    /// int8 cosine scoring and optional f32 top-M rescore.
    BinaryPrefilterInt8,
    /// Deterministic IVF-Flat cluster routing followed by symmetric int8 cosine
    /// scoring over the probed inverted lists and exact f32 top-M rescore.
    IvfInt8,
    /// Exact float32 cosine scan over all chunks (falls back to dequantized
    /// int8 vectors when the shard was persisted without f32 payloads).
    Float32,
}

impl QuantizationMode {
    /// Stable mode identifier for diagnostics and provenance.
    pub const fn name(self) -> &'static str {
        match self {
            QuantizationMode::Int8 => "int8",
            QuantizationMode::BinaryPrefilterInt8 => "binary-prefilter-int8",
            QuantizationMode::IvfInt8 => "ivf-int8",
            QuantizationMode::Float32 => "float32",
        }
    }
}

/// Whether full f32 unit vectors are persisted alongside int8 + binary payloads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Float32Retention {
    /// Retain unit-normalized f32 vectors in the shard for optional top-M exact rescoring.
    #[default]
    Retain,
    /// Persist only int8 + binary quantized representations (smallest footprint).
    Compact,
}

/// Search parameters for scanning one scope vector shard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardSearchConfig {
    pub mode: QuantizationMode,
    /// Number of top quantized chunk hits rescored with exact f32 cosine (`0` disables rescore).
    pub rescore_top_m: u32,
    /// Number of candidates retained by the binary Hamming prefilter in
    /// [`QuantizationMode::BinaryPrefilterInt8`] (`0` selects an automatic shortlist).
    pub binary_prefilter_candidates: u32,
    /// Number of nearest IVF centroids probed in [`QuantizationMode::IvfInt8`]
    /// (`0` defaults to [`DEFAULT_IVF_NPROBE`]).
    pub ivf_nprobe: u32,
}

impl Default for ShardSearchConfig {
    fn default() -> Self {
        ShardSearchConfig {
            mode: QuantizationMode::Int8,
            rescore_top_m: DEFAULT_RESCORE_TOP_M,
            binary_prefilter_candidates: 0,
            ivf_nprobe: DEFAULT_IVF_NPROBE,
        }
    }
}

impl ShardSearchConfig {
    pub const fn new(mode: QuantizationMode) -> Self {
        ShardSearchConfig {
            mode,
            rescore_top_m: DEFAULT_RESCORE_TOP_M,
            binary_prefilter_candidates: 0,
            ivf_nprobe: DEFAULT_IVF_NPROBE,
        }
    }

    pub const fn with_rescore_top_m(mut self, top_m: u32) -> Self {
        self.rescore_top_m = top_m;
        self
    }

    pub const fn with_binary_prefilter_candidates(mut self, candidates: u32) -> Self {
        self.binary_prefilter_candidates = candidates;
        self
    }

    pub const fn with_ivf_nprobe(mut self, nprobe: u32) -> Self {
        self.ivf_nprobe = nprobe;
        self
    }
}

/// Configuration for deterministic overlapping hierarchical chunking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkingConfig {
    /// Maximum UTF-8 byte length of one chunk window (`4..=16384`).
    pub chunk_bytes: u32,
    /// UTF-8 byte overlap between consecutive chunks (`0..chunk_bytes`).
    pub overlap_bytes: u32,
    /// Maximum total chunks allowed across one scope (`1..=MAX_SHARD_CHUNKS`).
    pub max_chunks: u32,
}

impl Default for ChunkingConfig {
    fn default() -> Self {
        ChunkingConfig {
            chunk_bytes: DEFAULT_CHUNK_BYTES,
            overlap_bytes: DEFAULT_CHUNK_OVERLAP_BYTES,
            max_chunks: MAX_SHARD_CHUNKS,
        }
    }
}

impl ChunkingConfig {
    /// Validate finite bounds and forward-progress invariant (`overlap < chunk_bytes`).
    pub fn validate(&self) -> Result<(), ShardError> {
        if self.chunk_bytes < MIN_CHUNK_BYTES || self.chunk_bytes > MAX_CHUNK_BYTES {
            return Err(ShardError::InvalidConfig(format!(
                "chunk_bytes {} must be in {}..={}",
                self.chunk_bytes, MIN_CHUNK_BYTES, MAX_CHUNK_BYTES
            )));
        }
        if self.overlap_bytes >= self.chunk_bytes {
            return Err(ShardError::InvalidConfig(format!(
                "overlap_bytes {} must be strictly less than chunk_bytes {}",
                self.overlap_bytes, self.chunk_bytes
            )));
        }
        if self.max_chunks == 0 || self.max_chunks > MAX_SHARD_CHUNKS {
            return Err(ShardError::InvalidConfig(format!(
                "max_chunks {} must be in 1..={}",
                self.max_chunks, MAX_SHARD_CHUNKS
            )));
        }
        Ok(())
    }
}

/// One deterministic overlapping chunk with parent document and section hierarchy metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HierarchicalChunk {
    /// Record / candidate identifier that owns this chunk.
    pub record_id: String,
    /// Parent document identifier (defaults to `record_id` for root documents).
    pub parent_id: String,
    /// Active hierarchical section breadcrumb (e.g. `"Architecture > Vector Shards"`).
    pub section_path: String,
    /// Zero-based sequential chunk ordinal within the document.
    pub chunk_index: u32,
    /// Inclusive UTF-8 byte offset within the document text.
    pub byte_start: u32,
    /// Exclusive UTF-8 byte offset within the document text.
    pub byte_end: u32,
    /// Exact UTF-8 slice `text[byte_start..byte_end]`.
    pub text: String,
}

/// Input chunk + raw embedding vector to build a [`ScopeVectorShard`].
#[derive(Clone, Debug)]
pub struct VectorChunkInput {
    pub record_id: String,
    pub parent_id: String,
    pub section_path: String,
    pub source_binding: String,
    pub chunk_index: u32,
    pub byte_start: u32,
    pub byte_end: u32,
    pub vector: Vec<f32>,
}

/// Durable header binding one scope shard to its authorization, revision,
/// erasure generation, embedder identity, schema version, and BLAKE3 checksum.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardHeader {
    pub scope: String,
    pub revision: mneme_core::WorkspaceRevisionId,
    pub erasure_generation: u64,
    pub embedder_identity: String,
    pub context_digest: String,
    pub schema_version: u32,
    pub dimensions: u32,
    pub chunk_count: u32,
    pub f32_retention: Float32Retention,
    pub blake3_checksum: [u8; 32],
}

/// One quantized chunk stored inside a scope vector shard.
#[derive(Clone, Debug, PartialEq)]
pub struct QuantizedChunk {
    pub record_id: String,
    pub parent_id: String,
    pub section_path: String,
    pub source_binding: String,
    pub chunk_index: u32,
    pub byte_start: u32,
    pub byte_end: u32,
    /// Per-vector symmetric int8 quantization scale (`max_abs / 127.0`).
    pub scale: f32,
    /// L2 norm of the quantized-reconstructed vector (`scale * ||q_i8||_2`).
    pub l2_norm: f32,
    /// Symmetric int8 scalar quantized components (`[-127, 127]`).
    pub int8_vector: Vec<i8>,
    /// 1-bit sign bitset packed into `u64` words (bit `i = 1` iff `v[i] >= 0.0`).
    pub binary_bits: Vec<u64>,
    /// Optional unit-normalized f32 vector for exact top-M rescoring.
    pub f32_vector: Option<Vec<f32>>,
}

/// One IVF-Flat cluster: unit-normalized centroid and sorted member chunk ordinals.
#[derive(Clone, Debug, PartialEq)]
pub struct IvfCluster {
    pub centroid: Vec<f32>,
    pub chunk_indices: Vec<u32>,
}

/// Deterministic per-scope IVF-Flat ANN routing graph persisted alongside
/// quantized chunk vectors under the same BLAKE3 checksum and erasure fence.
#[derive(Clone, Debug, PartialEq)]
pub struct IvfRoutingIndex {
    pub nlist: u32,
    pub clusters: Vec<IvfCluster>,
}

/// One self-contained, scope-partitioned quantized vector shard.
#[derive(Clone, Debug, PartialEq)]
pub struct ScopeVectorShard {
    pub header: ShardHeader,
    pub chunks: Vec<QuantizedChunk>,
    /// Optional deterministic IVF-Flat routing index built for shards with
    /// `>= IVF_MIN_CHUNKS` vectors (never shared across scopes).
    pub ivf: Option<IvfRoutingIndex>,
}

/// One deterministic chunk hit produced by scanning a [`ScopeVectorShard`].
#[derive(Clone, Debug, PartialEq)]
pub struct ShardSearchHit {
    pub record_id: String,
    pub parent_id: String,
    pub section_path: String,
    pub chunk_index: u32,
    pub byte_start: u32,
    pub byte_end: u32,
    pub score: f64,
}

/// Expected identity fence verified before any shard vector is read or scored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardFence {
    pub scope: mneme_core::ScopeId,
    pub revision: mneme_core::WorkspaceRevisionId,
    pub erasure_generation: u64,
    pub embedder_identity: String,
    pub context_digest: String,
}

/// Outcome of attempting to load a durable scope shard under its fence.
#[derive(Clone, Debug, PartialEq)]
pub enum ShardLoadOutcome {
    /// Shard passed projection, checksum, schema, scope, revision, embedder, and
    /// erasure-generation verification.
    Hit(ScopeVectorShard),
    /// No shard file or projection existed yet for this scope.
    Missing,
    /// Existing shard failed verification or lagged behind a new revision/generation
    /// and was purged fail-closed from disk.
    Purged { reason: String },
}

/// Lifecycle status reported in [`ShardDiagnostics`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShardStatus {
    Hit,
    Built,
    PurgedAndRebuilt,
    Ephemeral,
}

/// Inspectable diagnostics for durable scope-partitioned vector shard usage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardDiagnostics {
    pub status: ShardStatus,
    pub quantization: QuantizationMode,
    pub rescore_top_m: u32,
    pub chunk_count: u32,
    pub scope_shards_touched: u32,
    pub shard_hashes: Vec<String>,
    pub purge_reason: Option<String>,
}

/// Errors produced by quantization, chunking, persistence, or integrity checks.
#[derive(Debug, thiserror::Error)]
pub enum ShardError {
    #[error("invalid shard configuration: {0}")]
    InvalidConfig(String),
    #[error("non-finite or zero-norm embedding vector rejected fail-closed: {0}")]
    InvalidVector(String),
    #[error("dimension mismatch: expected {expected}, found {actual}")]
    DimensionMismatch { expected: u32, actual: u32 },
    #[error("chunk count exceeds shard ceiling of {max_chunks}")]
    ChunkLimitExceeded { max_chunks: u32 },
    #[error("shard size exceeds bounded limit of {max_bytes} bytes")]
    SizeLimitExceeded { max_bytes: u64 },
    #[error("shard checksum mismatch (tampered or corrupted file)")]
    ChecksumMismatch,
    #[error("shard schema version mismatch: expected {expected}, found {actual}")]
    SchemaVersionMismatch { expected: u32, actual: u32 },
    #[error("shard erasure generation mismatch: expected {expected}, found {actual}")]
    ErasureGenerationMismatch { expected: u64, actual: u64 },
    #[error("shard scope mismatch: expected {expected}, found {actual}")]
    ScopeMismatch { expected: String, actual: String },
    #[error("shard revision mismatch")]
    RevisionMismatch,
    #[error("shard embedder identity mismatch")]
    EmbedderMismatch,
    #[error("shard context digest mismatch")]
    ContextMismatch,
    #[error("corrupted shard payload: {0}")]
    Corrupt(String),
    #[error("store projection contract rejected shard: {0}")]
    Store(#[from] mneme_store::Failure),
    #[error("shard I/O error: {0}")]
    Io(String),
}

/// Compute the deterministic 64-character lowercase hex BLAKE3 digest of a scope ID.
///
/// Used for shard filenames and projection names so raw scope strings never
/// touch filesystem paths (structurally preventing path traversal).
pub fn scope_shard_hash(scope: &mneme_core::ScopeId) -> String {
    let digest = mneme_core::HashAlgorithm::Blake3.hash_bytes(scope.to_string().as_bytes());
    hex_encode(&digest)
}

/// Registered `mneme-store` projection name for one scope's vector shard.
pub fn scope_projection_name(scope: &mneme_core::ScopeId) -> String {
    format!("vector-shard:{}", scope_shard_hash(scope))
}

/// Canonical on-disk shard path under the workspace's registered projection directory.
pub fn scope_shard_path(
    workspace_root: &std::path::Path,
    scope: &mneme_core::ScopeId,
) -> std::path::PathBuf {
    workspace_root
        .join(VECTOR_SHARD_INVENTORY_LOCATOR)
        .join(format!("scope-{}.mvec", scope_shard_hash(scope)))
}

/// Deterministically split one document into overlapping UTF-8 chunks with
/// parent document and Markdown/AsciiDoc section hierarchy metadata.
pub fn chunk_document_hierarchical(
    record_id: &str,
    parent_id: &str,
    default_section: &str,
    text: &str,
    config: ChunkingConfig,
) -> Result<Vec<HierarchicalChunk>, ShardError> {
    config.validate()?;
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let chunk_bytes = to_usize(config.chunk_bytes)?;
    let overlap_bytes = to_usize(config.overlap_bytes)?;
    let max_chunks = to_usize(config.max_chunks)?;
    let headings = extract_section_headings(text);

    let mut chunks = Vec::new();
    let mut start = 0_usize;
    let mut ordinal = 0_u32;

    while start < text.len() {
        if chunks.len() >= max_chunks {
            return Err(ShardError::ChunkLimitExceeded {
                max_chunks: config.max_chunks,
            });
        }
        let end = floor_char_boundary(text, start.saturating_add(chunk_bytes).min(text.len()));
        if end <= start {
            return Err(ShardError::InvalidConfig(
                "chunk_bytes is smaller than one UTF-8 character".to_owned(),
            ));
        }
        let section_path = active_section_path(&headings, start, default_section);
        let byte_start = to_u32(start)?;
        let byte_end = to_u32(end)?;
        chunks.push(HierarchicalChunk {
            record_id: record_id.to_owned(),
            parent_id: parent_id.to_owned(),
            section_path,
            chunk_index: ordinal,
            byte_start,
            byte_end,
            text: text[start..end].to_owned(),
        });
        if end == text.len() {
            break;
        }
        ordinal = ordinal
            .checked_add(1)
            .ok_or(ShardError::ChunkLimitExceeded {
                max_chunks: config.max_chunks,
            })?;
        start = next_overlap_start(text, start, end, overlap_bytes)?;
    }

    Ok(chunks)
}

fn next_overlap_start(
    text: &str,
    start: usize,
    end: usize,
    overlap_bytes: usize,
) -> Result<usize, ShardError> {
    if overlap_bytes == 0 {
        return Ok(end);
    }
    let raw_next = end.saturating_sub(overlap_bytes);
    let mut next_start = ceil_char_boundary(text, raw_next, end);
    if next_start <= start {
        next_start = next_char_boundary_after(text, start).min(end);
    }
    if next_start <= start {
        return Err(ShardError::InvalidConfig(
            "overlapping chunker could not advance past UTF-8 boundary".to_owned(),
        ));
    }
    Ok(next_start)
}

fn floor_char_boundary(text: &str, mut index: usize) -> usize {
    index = index.min(text.len());
    while index > 0 && !text.is_char_boundary(index) {
        index = index.saturating_sub(1);
    }
    index
}

fn ceil_char_boundary(text: &str, mut index: usize, limit: usize) -> usize {
    let bound = limit.min(text.len());
    index = index.min(bound);
    while index < bound && !text.is_char_boundary(index) {
        index = index.saturating_add(1);
    }
    index
}

fn next_char_boundary_after(text: &str, start: usize) -> usize {
    let mut cursor = start.saturating_add(1).min(text.len());
    while cursor < text.len() && !text.is_char_boundary(cursor) {
        cursor = cursor.saturating_add(1);
    }
    cursor
}

struct SectionHeading {
    byte_offset: usize,
    path: String,
}

fn extract_section_headings(text: &str) -> Vec<SectionHeading> {
    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut headings = Vec::new();
    let mut offset = 0_usize;
    for raw_line in text.split_inclusive('\n') {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        if let Some((level, title)) = parse_heading_line(line) {
            while let Some((top_level, _)) = stack.last() {
                if *top_level >= level {
                    stack.pop();
                } else {
                    break;
                }
            }
            if stack.len() < MAX_HEADING_DEPTH {
                stack.push((level, title));
            }
            let joined = stack
                .iter()
                .map(|(_, title)| title.as_str())
                .collect::<Vec<_>>()
                .join(" > ");
            let bounded_end = floor_char_boundary(&joined, MAX_SECTION_PATH_BYTES);
            headings.push(SectionHeading {
                byte_offset: offset,
                path: joined[..bounded_end].to_owned(),
            });
        }
        offset = offset.saturating_add(raw_line.len());
    }
    headings
}

fn parse_heading_line(line: &str) -> Option<(usize, String)> {
    let trimmed = line.trim_start();
    let marker = if trimmed.starts_with('#') {
        '#'
    } else if trimmed.starts_with('=') {
        '='
    } else {
        return None;
    };
    let level = trimmed
        .bytes()
        .take_while(|byte| *byte == marker as u8)
        .count();
    if level == 0 || level > MAX_HEADING_DEPTH {
        return None;
    }
    let rest = &trimmed[level..];
    if !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }
    let title = rest.trim();
    if title.is_empty() {
        return None;
    }
    Some((level, title.to_owned()))
}

fn active_section_path(
    headings: &[SectionHeading],
    byte_offset: usize,
    default_section: &str,
) -> String {
    let position = headings.partition_point(|heading| heading.byte_offset <= byte_offset);
    if position == 0 {
        return default_section.to_owned();
    }
    headings.get(position.saturating_sub(1)).map_or_else(
        || default_section.to_owned(),
        |heading| heading.path.clone(),
    )
}

/// Validate a vector fail-closed (no NaN/Inf/empty/zero-norm) and L2-normalize it.
pub fn validate_and_normalize_f32(raw: &[f32]) -> Result<Vec<f32>, ShardError> {
    if raw.is_empty() {
        return Err(ShardError::InvalidVector(
            "embedding vector must not be empty".to_owned(),
        ));
    }
    let dimensions = to_u32(raw.len())?;
    if dimensions > MAX_SHARD_DIMENSIONS {
        return Err(ShardError::InvalidConfig(format!(
            "embedding dimension {dimensions} exceeds limit {MAX_SHARD_DIMENSIONS}"
        )));
    }
    let mut max_abs = 0.0_f64;
    for &value in raw {
        if !value.is_finite() {
            return Err(ShardError::InvalidVector(
                "embedding vector contains NaN or Inf".to_owned(),
            ));
        }
        max_abs = max_abs.max(f64::from(value).abs());
    }
    if max_abs == 0.0 || !max_abs.is_finite() {
        return Err(ShardError::InvalidVector(
            "embedding vector has zero L2 norm".to_owned(),
        ));
    }
    let scaled_sum_sq: f64 = raw
        .iter()
        .map(|&value| {
            let scaled = f64::from(value) / max_abs;
            scaled * scaled
        })
        .sum();
    let scaled_norm = scaled_sum_sq.sqrt();
    if scaled_norm == 0.0 || !scaled_norm.is_finite() {
        return Err(ShardError::InvalidVector(
            "embedding vector norm is zero or non-finite".to_owned(),
        ));
    }
    let mut unit = Vec::with_capacity(raw.len());
    for &value in raw {
        let normalized = ((f64::from(value) / max_abs) / scaled_norm) as f32;
        if !normalized.is_finite() {
            return Err(ShardError::InvalidVector(
                "normalized f32 component is non-finite".to_owned(),
            ));
        }
        unit.push(normalized);
    }
    Ok(unit)
}

/// Convert a validated finite `f64` vector to a unit-normalized `f32` vector fail-closed.
pub fn validate_and_normalize_f64_to_f32(raw: &[f64]) -> Result<Vec<f32>, ShardError> {
    if raw.is_empty() {
        return Err(ShardError::InvalidVector(
            "embedding vector must not be empty".to_owned(),
        ));
    }
    let dimensions = to_u32(raw.len())?;
    if dimensions > MAX_SHARD_DIMENSIONS {
        return Err(ShardError::InvalidConfig(format!(
            "embedding dimension {dimensions} exceeds limit {MAX_SHARD_DIMENSIONS}"
        )));
    }
    let mut max_abs = 0.0_f64;
    for &value in raw {
        if !value.is_finite() {
            return Err(ShardError::InvalidVector(
                "embedding vector contains NaN or Inf".to_owned(),
            ));
        }
        max_abs = max_abs.max(value.abs());
    }
    if max_abs == 0.0 || !max_abs.is_finite() {
        return Err(ShardError::InvalidVector(
            "embedding vector has zero L2 norm".to_owned(),
        ));
    }
    let scaled_norm = raw
        .iter()
        .map(|&value| {
            let scaled = value / max_abs;
            scaled * scaled
        })
        .sum::<f64>()
        .sqrt();
    if scaled_norm == 0.0 || !scaled_norm.is_finite() {
        return Err(ShardError::InvalidVector(
            "embedding vector norm is zero or non-finite".to_owned(),
        ));
    }
    let mut unit = Vec::with_capacity(raw.len());
    for &value in raw {
        let normalized = ((value / max_abs) / scaled_norm) as f32;
        if !normalized.is_finite() {
            return Err(ShardError::InvalidVector(
                "normalized f32 component is non-finite".to_owned(),
            ));
        }
        unit.push(normalized);
    }
    Ok(unit)
}

/// Symmetric int8 scalar quantization plus 1-bit binary sign bitset packing.
#[derive(Clone, Debug, PartialEq)]
pub struct QuantizedVector {
    pub scale: f32,
    pub l2_norm: f32,
    pub int8_vector: Vec<i8>,
    pub binary_bits: Vec<u64>,
    pub unit_f32: Vec<f32>,
}

/// Validate, L2-normalize, symmetrically int8-quantize, and binary-pack one vector.
pub fn quantize_vector_f32(raw: &[f32]) -> Result<QuantizedVector, ShardError> {
    let unit = validate_and_normalize_f32(raw)?;
    quantize_unit_f32(unit)
}

/// Quantize a validated `f64` vector into symmetric int8 + 1-bit binary representations.
pub fn quantize_vector_f64(raw: &[f64]) -> Result<QuantizedVector, ShardError> {
    let unit = validate_and_normalize_f64_to_f32(raw)?;
    quantize_unit_f32(unit)
}

fn quantize_unit_f32(unit: Vec<f32>) -> Result<QuantizedVector, ShardError> {
    let max_abs = unit.iter().map(|value| value.abs()).fold(0.0_f32, f32::max);
    if max_abs == 0.0 || !max_abs.is_finite() {
        return Err(ShardError::InvalidVector(
            "unit vector has zero or non-finite max component".to_owned(),
        ));
    }
    let scale = max_abs / INT8_QUANT_MAX_F32;
    if scale == 0.0 || !scale.is_finite() {
        return Err(ShardError::InvalidVector(
            "int8 quantization scale underflowed".to_owned(),
        ));
    }
    let mut int8_vector = Vec::with_capacity(unit.len());
    let mut q_sq_sum = 0_i64;
    let word_count = binary_word_count(to_u32(unit.len())?);
    let mut binary_bits = vec![0_u64; to_usize(word_count)?];

    for (idx, &component) in unit.iter().enumerate() {
        let scaled = (component / scale)
            .round()
            .clamp(INT8_QUANT_MIN_F32, INT8_QUANT_MAX_F32);
        let quantized = scaled as i8;
        int8_vector.push(quantized);
        q_sq_sum = q_sq_sum.saturating_add(i64::from(quantized) * i64::from(quantized));
        if component >= 0.0 {
            let word_idx = idx / (BITS_PER_WORD as usize);
            let bit_idx = idx % (BITS_PER_WORD as usize);
            if let Some(word) = binary_bits.get_mut(word_idx) {
                *word |= 1_u64 << bit_idx;
            }
        }
    }

    if q_sq_sum <= 0 {
        return Err(ShardError::InvalidVector(
            "quantized int8 vector collapsed to zero norm".to_owned(),
        ));
    }
    let l2_norm = (f64::from(scale) * (q_sq_sum as f64).sqrt()) as f32;
    if l2_norm <= 0.0 || !l2_norm.is_finite() {
        return Err(ShardError::InvalidVector(
            "quantized L2 norm is non-finite".to_owned(),
        ));
    }
    Ok(QuantizedVector {
        scale,
        l2_norm,
        int8_vector,
        binary_bits,
        unit_f32: unit,
    })
}

/// Exact symmetric int8 quantized cosine similarity in `[-1.0, 1.0]`.
pub fn quantized_int8_cosine(
    query: &[i8],
    query_scale: f32,
    query_l2_norm: f32,
    doc: &[i8],
    doc_scale: f32,
    doc_l2_norm: f32,
) -> f64 {
    if query.len() != doc.len() || query_l2_norm <= 0.0 || doc_l2_norm <= 0.0 {
        return 0.0;
    }
    let dot: i64 = query
        .iter()
        .zip(doc.iter())
        .map(|(&left, &right)| i64::from(left) * i64::from(right))
        .sum();
    let numerator = (dot as f64) * f64::from(query_scale) * f64::from(doc_scale);
    let denominator = f64::from(query_l2_norm) * f64::from(doc_l2_norm);
    if denominator <= 0.0 || !denominator.is_finite() {
        return 0.0;
    }
    let cosine = numerator / denominator;
    if !cosine.is_finite() {
        return 0.0;
    }
    cosine.clamp(-1.0, 1.0)
}

/// Popcount Hamming distance between two packed binary sign bitsets.
pub fn binary_hamming_distance(left: &[u64], right: &[u64]) -> u32 {
    left.iter()
        .zip(right.iter())
        .map(|(&a, &b)| (a ^ b).count_ones())
        .fold(0_u32, u32::saturating_add)
}

fn exact_f32_cosine(left: &[f32], right: &[f32]) -> f64 {
    if left.len() != right.len() {
        return 0.0;
    }
    let dot: f64 = left
        .iter()
        .zip(right.iter())
        .map(|(&a, &b)| f64::from(a) * f64::from(b))
        .sum();
    if !dot.is_finite() {
        return 0.0;
    }
    dot.clamp(-1.0, 1.0)
}

fn dequantized_f32_cosine(query_f32: &[f32], chunk: &QuantizedChunk) -> f64 {
    if query_f32.len() != chunk.int8_vector.len() || chunk.l2_norm <= 0.0 {
        return 0.0;
    }
    let dot: f64 = query_f32
        .iter()
        .zip(chunk.int8_vector.iter())
        .map(|(&q, &d)| f64::from(q) * f64::from(d) * f64::from(chunk.scale))
        .sum();
    let score = dot / f64::from(chunk.l2_norm);
    if !score.is_finite() {
        return 0.0;
    }
    score.clamp(-1.0, 1.0)
}

impl ScopeVectorShard {
    /// Build a new scope-partitioned quantized vector shard from validated inputs.
    pub fn build(
        fence: &ShardFence,
        dimensions: u32,
        f32_retention: Float32Retention,
        inputs: Vec<VectorChunkInput>,
    ) -> Result<Self, ShardError> {
        if dimensions == 0 || dimensions > MAX_SHARD_DIMENSIONS {
            return Err(ShardError::InvalidConfig(format!(
                "shard dimensions {dimensions} must be in 1..={MAX_SHARD_DIMENSIONS}"
            )));
        }
        if fence.embedder_identity.trim().is_empty() {
            return Err(ShardError::InvalidConfig(
                "embedder_identity must not be empty".to_owned(),
            ));
        }
        let chunk_count = to_u32(inputs.len())?;
        if chunk_count > MAX_SHARD_CHUNKS {
            return Err(ShardError::ChunkLimitExceeded {
                max_chunks: MAX_SHARD_CHUNKS,
            });
        }
        let expected_dim = to_usize(dimensions)?;
        let mut chunks = Vec::with_capacity(inputs.len());
        for input in inputs {
            if input.vector.len() != expected_dim {
                return Err(ShardError::DimensionMismatch {
                    expected: dimensions,
                    actual: to_u32(input.vector.len())?,
                });
            }
            let quantized = quantize_vector_f32(&input.vector)?;
            let f32_vector = match f32_retention {
                Float32Retention::Retain => Some(quantized.unit_f32),
                Float32Retention::Compact => None,
            };
            chunks.push(QuantizedChunk {
                record_id: input.record_id,
                parent_id: input.parent_id,
                section_path: input.section_path,
                source_binding: input.source_binding,
                chunk_index: input.chunk_index,
                byte_start: input.byte_start,
                byte_end: input.byte_end,
                scale: quantized.scale,
                l2_norm: quantized.l2_norm,
                int8_vector: quantized.int8_vector,
                binary_bits: quantized.binary_bits,
                f32_vector,
            });
        }

        let ivf = if chunks.len() >= IVF_MIN_CHUNKS {
            let nlist = default_ivf_nlist(chunks.len());
            build_ivf_routing(&chunks, expected_dim, nlist)
        } else {
            None
        };

        let mut shard = ScopeVectorShard {
            header: ShardHeader {
                scope: fence.scope.to_string(),
                revision: fence.revision,
                erasure_generation: fence.erasure_generation,
                embedder_identity: fence.embedder_identity.clone(),
                context_digest: fence.context_digest.clone(),
                schema_version: VECTOR_SHARD_SCHEMA_VERSION,
                dimensions,
                chunk_count,
                f32_retention,
                blake3_checksum: [0_u8; CHECKSUM_LEN],
            },
            chunks,
            ivf,
        };
        let payload = encode_payload(&shard)?;
        shard.header.blake3_checksum = mneme_core::HashAlgorithm::Blake3.hash_bytes(&payload);
        Ok(shard)
    }

    /// Scan this single-scope shard deterministically, returning up to `top_k`
    /// chunk hits sorted by `(score_desc, record_id_asc, chunk_index_asc)`.
    ///
    /// Rejects NaN/Inf/zero-norm or dimension-mismatched query vectors fail-closed.
    pub fn search_chunks(
        &self,
        query_raw: &[f32],
        top_k: u32,
        config: ShardSearchConfig,
        allowed_record_ids: Option<&std::collections::BTreeSet<&str>>,
    ) -> Result<Vec<ShardSearchHit>, ShardError> {
        let query = quantize_vector_f32(query_raw)?;
        let query_dim = to_u32(query.unit_f32.len())?;
        if query_dim != self.header.dimensions {
            return Err(ShardError::DimensionMismatch {
                expected: self.header.dimensions,
                actual: query_dim,
            });
        }
        if top_k == 0 || self.chunks.is_empty() {
            return Ok(Vec::new());
        }
        let scored = match config.mode {
            QuantizationMode::Int8 => self.scan_int8(&query, config, allowed_record_ids),
            QuantizationMode::BinaryPrefilterInt8 => {
                self.scan_binary_prefilter(&query, top_k, config, allowed_record_ids)
            }
            QuantizationMode::IvfInt8 => self.scan_ivf_int8(&query, config, allowed_record_ids),
            QuantizationMode::Float32 => self.scan_f32(&query, allowed_record_ids),
        };
        let mut hits: Vec<ShardSearchHit> = scored
            .into_iter()
            .filter_map(|(idx, score)| {
                if !score.is_finite() || score <= 0.0 {
                    return None;
                }
                let chunk = self.chunks.get(idx)?;
                Some(ShardSearchHit {
                    record_id: chunk.record_id.clone(),
                    parent_id: chunk.parent_id.clone(),
                    section_path: chunk.section_path.clone(),
                    chunk_index: chunk.chunk_index,
                    byte_start: chunk.byte_start,
                    byte_end: chunk.byte_end,
                    score,
                })
            })
            .collect();
        sort_chunk_hits(&mut hits);
        hits.truncate(to_usize(top_k)?);
        Ok(hits)
    }

    /// Scan this scope shard and aggregate chunks into per-record maximum
    /// cosine rankings sorted deterministically by `(score_desc, record_id_asc)`.
    pub fn rank_records(
        &self,
        query_raw: &[f32],
        config: ShardSearchConfig,
        allowed_record_ids: Option<&std::collections::BTreeSet<&str>>,
    ) -> Result<Vec<(String, f64)>, ShardError> {
        let top_k = match config.mode {
            QuantizationMode::BinaryPrefilterInt8 if config.binary_prefilter_candidates == 0 => {
                config
                    .rescore_top_m
                    .max(DEFAULT_RESCORE_TOP_M)
                    .min(self.header.chunk_count.max(1))
            }
            QuantizationMode::Int8
            | QuantizationMode::BinaryPrefilterInt8
            | QuantizationMode::IvfInt8
            | QuantizationMode::Float32 => self.header.chunk_count.max(1),
        };
        let hits = self.search_chunks(query_raw, top_k, config, allowed_record_ids)?;
        Ok(aggregate_chunk_hits_by_record(&hits))
    }

    fn scan_int8(
        &self,
        query: &QuantizedVector,
        config: ShardSearchConfig,
        allowed_record_ids: Option<&std::collections::BTreeSet<&str>>,
    ) -> Vec<(usize, f64)> {
        let mut scored: Vec<(usize, f64)> = self
            .chunks
            .iter()
            .enumerate()
            .filter(|(_, chunk)| is_record_allowed(&chunk.record_id, allowed_record_ids))
            .map(|(idx, chunk)| {
                let score = quantized_int8_cosine(
                    &query.int8_vector,
                    query.scale,
                    query.l2_norm,
                    &chunk.int8_vector,
                    chunk.scale,
                    chunk.l2_norm,
                );
                (idx, score)
            })
            .collect();
        self.sort_index_scores(&mut scored);
        self.apply_f32_top_m_rescore(&mut scored, query, config.rescore_top_m);
        scored
    }

    fn scan_binary_prefilter(
        &self,
        query: &QuantizedVector,
        top_k: u32,
        config: ShardSearchConfig,
        allowed_record_ids: Option<&std::collections::BTreeSet<&str>>,
    ) -> Vec<(usize, f64)> {
        let mut hamming_ranked: Vec<(usize, u32)> = self
            .chunks
            .iter()
            .enumerate()
            .filter(|(_, chunk)| is_record_allowed(&chunk.record_id, allowed_record_ids))
            .map(|(idx, chunk)| {
                let distance = binary_hamming_distance(&query.binary_bits, &chunk.binary_bits);
                (idx, distance)
            })
            .collect();
        hamming_ranked.sort_by(|left, right| {
            left.1.cmp(&right.1).then_with(|| {
                let left_chunk = self.chunks.get(left.0);
                let right_chunk = self.chunks.get(right.0);
                compare_chunk_tie_break(left_chunk, right_chunk)
            })
        });
        let shortlist_u32 = if config.binary_prefilter_candidates > 0 {
            config.binary_prefilter_candidates
        } else {
            top_k
                .max(config.rescore_top_m)
                .saturating_mul(BINARY_PREFILTER_MULTIPLIER)
                .max(MIN_BINARY_PREFILTER_CANDIDATES)
        };
        let shortlist = clamp_u32_to_usize(shortlist_u32, hamming_ranked.len());
        hamming_ranked.truncate(shortlist);

        let mut scored: Vec<(usize, f64)> = hamming_ranked
            .into_iter()
            .filter_map(|(idx, _)| {
                let chunk = self.chunks.get(idx)?;
                let score = quantized_int8_cosine(
                    &query.int8_vector,
                    query.scale,
                    query.l2_norm,
                    &chunk.int8_vector,
                    chunk.scale,
                    chunk.l2_norm,
                );
                Some((idx, score))
            })
            .collect();
        self.sort_index_scores(&mut scored);
        self.apply_f32_top_m_rescore(&mut scored, query, config.rescore_top_m);
        scored
    }

    fn scan_ivf_int8(
        &self,
        query: &QuantizedVector,
        config: ShardSearchConfig,
        allowed_record_ids: Option<&std::collections::BTreeSet<&str>>,
    ) -> Vec<(usize, f64)> {
        let Some(ivf) = self.ivf.as_ref() else {
            return self.scan_int8(query, config, allowed_record_ids);
        };
        if ivf.clusters.is_empty() {
            return self.scan_int8(query, config, allowed_record_ids);
        }
        let mut cluster_scores: Vec<(usize, f64)> = ivf
            .clusters
            .iter()
            .enumerate()
            .map(|(idx, cluster)| (idx, exact_f32_cosine(&query.unit_f32, &cluster.centroid)))
            .collect();
        cluster_scores.sort_by(|left, right| {
            right
                .1
                .total_cmp(&left.1)
                .then_with(|| left.0.cmp(&right.0))
        });
        let nprobe_u32 = if config.ivf_nprobe == 0 {
            DEFAULT_IVF_NPROBE
        } else {
            config.ivf_nprobe
        };
        let nprobe = clamp_u32_to_usize(nprobe_u32, cluster_scores.len());
        let mut scored = Vec::new();
        for &(cluster_idx, _) in cluster_scores.iter().take(nprobe) {
            if let Some(cluster) = ivf.clusters.get(cluster_idx) {
                for &chunk_idx_u32 in &cluster.chunk_indices {
                    let chunk_idx = chunk_idx_u32 as usize;
                    let Some(chunk) = self.chunks.get(chunk_idx) else {
                        continue;
                    };
                    if !is_record_allowed(&chunk.record_id, allowed_record_ids) {
                        continue;
                    }
                    let score = quantized_int8_cosine(
                        &query.int8_vector,
                        query.scale,
                        query.l2_norm,
                        &chunk.int8_vector,
                        chunk.scale,
                        chunk.l2_norm,
                    );
                    scored.push((chunk_idx, score));
                }
            }
        }
        self.sort_index_scores(&mut scored);
        self.apply_f32_top_m_rescore(&mut scored, query, config.rescore_top_m);
        scored
    }

    fn scan_f32(
        &self,
        query: &QuantizedVector,
        allowed_record_ids: Option<&std::collections::BTreeSet<&str>>,
    ) -> Vec<(usize, f64)> {
        let mut scored: Vec<(usize, f64)> = self
            .chunks
            .iter()
            .enumerate()
            .filter(|(_, chunk)| is_record_allowed(&chunk.record_id, allowed_record_ids))
            .map(|(idx, chunk)| {
                let score = match chunk.f32_vector.as_deref() {
                    Some(vec_f32) => exact_f32_cosine(&query.unit_f32, vec_f32),
                    None => dequantized_f32_cosine(&query.unit_f32, chunk),
                };
                (idx, score)
            })
            .collect();
        self.sort_index_scores(&mut scored);
        scored
    }

    fn apply_f32_top_m_rescore(
        &self,
        scored: &mut [(usize, f64)],
        query: &QuantizedVector,
        rescore_top_m: u32,
    ) {
        if rescore_top_m == 0 || self.header.f32_retention != Float32Retention::Retain {
            return;
        }
        let depth = clamp_u32_to_usize(rescore_top_m, scored.len());
        for (idx, score) in scored.iter_mut().take(depth) {
            if let Some(chunk) = self.chunks.get(*idx)
                && let Some(vec_f32) = chunk.f32_vector.as_deref()
            {
                *score = exact_f32_cosine(&query.unit_f32, vec_f32);
            }
        }
        self.sort_index_scores(&mut scored[..depth]);
    }

    fn sort_index_scores(&self, entries: &mut [(usize, f64)]) {
        entries.sort_by(|left, right| {
            right.1.total_cmp(&left.1).then_with(|| {
                compare_chunk_tie_break(self.chunks.get(left.0), self.chunks.get(right.0))
            })
        });
    }
}

fn default_ivf_nlist(chunk_count: usize) -> usize {
    let root = (chunk_count as f64).sqrt().round() as usize;
    root.clamp(4, MAX_IVF_CLUSTERS as usize).min(chunk_count)
}

fn chunk_unit_vec_f32(chunk: &QuantizedChunk) -> Vec<f32> {
    if let Some(vec_f32) = chunk.f32_vector.as_ref() {
        return vec_f32.clone();
    }
    let norm = chunk.l2_norm.max(f32::EPSILON);
    chunk
        .int8_vector
        .iter()
        .map(|&q| (f32::from(q) * chunk.scale) / norm)
        .collect()
}

/// Deterministic farthest-first seeding + bounded Lloyd refinement for
/// per-scope IVF-Flat cluster routing (zero RNG, 100% reproducible).
fn build_ivf_routing(
    chunks: &[QuantizedChunk],
    dimensions: usize,
    nlist: usize,
) -> Option<IvfRoutingIndex> {
    if chunks.len() < IVF_MIN_CHUNKS || nlist == 0 || dimensions == 0 {
        return None;
    }
    let k = nlist.min(chunks.len()).min(MAX_IVF_CLUSTERS as usize);
    let vectors: Vec<Vec<f32>> = chunks.iter().map(chunk_unit_vec_f32).collect();

    // Deterministic farthest-first seeding starting from ordinal 0.
    let mut centroids: Vec<Vec<f32>> = Vec::with_capacity(k);
    centroids.push(vectors[0].clone());
    let mut best_sim = vec![-2.0_f64; vectors.len()];
    for _ in 1..k {
        let Some(last_centroid) = centroids.last() else {
            break;
        };
        let mut farthest_idx = 0_usize;
        let mut lowest_sim = f64::INFINITY;
        for (idx, vec) in vectors.iter().enumerate() {
            let sim = exact_f32_cosine(vec, last_centroid);
            if sim > best_sim[idx] {
                best_sim[idx] = sim;
            }
            if best_sim[idx] < lowest_sim {
                lowest_sim = best_sim[idx];
                farthest_idx = idx;
            }
        }
        centroids.push(vectors[farthest_idx].clone());
    }

    // Bounded Lloyd iterations with deterministic tie-breaking by lowest cluster index.
    let mut assignments = vec![0_usize; vectors.len()];
    for _ in 0..IVF_LLOYD_ITERATIONS {
        let mut sums = vec![vec![0.0_f64; dimensions]; centroids.len()];
        let mut counts = vec![0_usize; centroids.len()];
        for (idx, vec) in vectors.iter().enumerate() {
            let mut best_c = 0_usize;
            let mut best_c_sim = f64::NEG_INFINITY;
            for (c_idx, centroid) in centroids.iter().enumerate() {
                let sim = exact_f32_cosine(vec, centroid);
                if sim > best_c_sim {
                    best_c_sim = sim;
                    best_c = c_idx;
                }
            }
            assignments[idx] = best_c;
            counts[best_c] = counts[best_c].saturating_add(1);
            for (d, &val) in vec.iter().enumerate() {
                sums[best_c][d] += f64::from(val);
            }
        }
        for (c_idx, sum) in sums.iter().enumerate() {
            if counts[c_idx] == 0 {
                continue;
            }
            let norm_sq: f64 = sum.iter().map(|v| v * v).sum();
            let norm = norm_sq.sqrt();
            if norm.is_finite() && norm > 0.0 {
                centroids[c_idx] = sum.iter().map(|v| (*v / norm) as f32).collect();
            }
        }
    }

    let mut cluster_members: Vec<Vec<u32>> = vec![Vec::new(); centroids.len()];
    for (idx, &cluster_id) in assignments.iter().enumerate() {
        if let Ok(idx_u32) = u32::try_from(idx) {
            cluster_members[cluster_id].push(idx_u32);
        }
    }
    let clusters: Vec<IvfCluster> = centroids
        .into_iter()
        .zip(cluster_members)
        .filter(|(_, members)| !members.is_empty())
        .map(|(centroid, chunk_indices)| IvfCluster {
            centroid,
            chunk_indices,
        })
        .collect();
    let final_nlist = u32::try_from(clusters.len()).ok()?;
    Some(IvfRoutingIndex {
        nlist: final_nlist,
        clusters,
    })
}

fn is_record_allowed(
    record_id: &str,
    allowed_record_ids: Option<&std::collections::BTreeSet<&str>>,
) -> bool {
    match allowed_record_ids {
        Some(allowed) => allowed.contains(record_id),
        None => true,
    }
}

fn compare_chunk_tie_break(
    left: Option<&QuantizedChunk>,
    right: Option<&QuantizedChunk>,
) -> std::cmp::Ordering {
    match (left, right) {
        (Some(a), Some(b)) => a
            .record_id
            .cmp(&b.record_id)
            .then_with(|| a.chunk_index.cmp(&b.chunk_index)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
}

fn sort_chunk_hits(hits: &mut [ShardSearchHit]) {
    hits.sort_by(|left, right| {
        right
            .score
            .total_cmp(&left.score)
            .then_with(|| left.record_id.cmp(&right.record_id))
            .then_with(|| left.chunk_index.cmp(&right.chunk_index))
    });
}

/// Aggregate sorted chunk hits into per-record maximum-chunk scores with
/// deterministic `(score_desc, record_id_asc)` tie-breaking.
pub fn aggregate_chunk_hits_by_record(hits: &[ShardSearchHit]) -> Vec<(String, f64)> {
    let mut best = std::collections::BTreeMap::<String, (f64, u32)>::new();
    for hit in hits {
        if !hit.score.is_finite() || hit.score <= 0.0 {
            continue;
        }
        best.entry(hit.record_id.clone())
            .and_modify(|existing| {
                let cmp = hit.score.total_cmp(&existing.0);
                if cmp.is_gt() || (cmp.is_eq() && hit.chunk_index < existing.1) {
                    *existing = (hit.score, hit.chunk_index);
                }
            })
            .or_insert((hit.score, hit.chunk_index));
    }
    let mut entries: Vec<(String, f64, u32)> = best
        .into_iter()
        .map(|(record_id, (score, chunk_index))| (record_id, score, chunk_index))
        .collect();
    entries.sort_by(|left, right| {
        right
            .1
            .total_cmp(&left.1)
            .then_with(|| left.0.cmp(&right.0))
            .then_with(|| left.2.cmp(&right.2))
    });
    entries
        .into_iter()
        .map(|(record_id, score, _)| (record_id, score))
        .collect()
}

/// Atomically persist one scope shard and register its projection with `mneme-store`.
///
/// If the workspace's eligibility generation advanced before registration
/// completes, the just-written shard file is immediately purged fail-closed.
pub fn save_scope_shard(
    workspace: &mut mneme_store::Workspace,
    scope: &mneme_core::ScopeId,
    shard: &ScopeVectorShard,
) -> Result<mneme_store::ProjectionState, ShardError> {
    if shard.header.scope != scope.to_string() {
        return Err(ShardError::ScopeMismatch {
            expected: scope.to_string(),
            actual: shard.header.scope.clone(),
        });
    }
    let encoded = encode_shard(shard)?;
    let encoded_len = u64::try_from(encoded.len()).map_err(|_| ShardError::SizeLimitExceeded {
        max_bytes: MAX_SHARD_FILE_BYTES,
    })?;
    if encoded_len > MAX_SHARD_FILE_BYTES {
        return Err(ShardError::SizeLimitExceeded {
            max_bytes: MAX_SHARD_FILE_BYTES,
        });
    }
    let projection_name = scope_projection_name(scope);
    workspace.register_retention_participant(mneme_store::RetentionParticipant {
        name: projection_name.clone(),
        storage_role: VECTOR_SHARD_STORAGE_ROLE.to_owned(),
        supports_invalidation: true,
        supports_purge: true,
        checks_generation: true,
        inventory_locator: VECTOR_SHARD_INVENTORY_LOCATOR.to_owned(),
    })?;

    let final_path = scope_shard_path(workspace.root(), scope);
    write_atomic_durable(&final_path, &encoded)?;

    let registration = mneme_store::ProjectionRegistration {
        name: projection_name,
        revision: shard.header.revision,
        eligibility_generation: shard.header.erasure_generation,
        schema_version: shard.header.schema_version,
        rule_version: shard.header.embedder_identity.clone(),
        index_version: VECTOR_SHARD_INDEX_VERSION.to_owned(),
        scope: shard.header.scope.clone(),
    };
    match workspace.register_projection(registration) {
        Ok(state) => Ok(state),
        Err(error) => {
            let _ = purge_scope_shard(workspace.root(), scope);
            Err(ShardError::Store(error))
        }
    }
}

/// Load and strictly verify one scope's durable shard under `fence`.
///
/// Checks both `mneme-store`'s projection fence AND the shard file's own
/// header `(scope, revision, erasure_generation, embedder_identity,
/// schema_version, blake3_checksum)`. Any erasure-generation advance, tamper,
/// corruption, or schema/scope mismatch immediately purges the affected shard
/// file fail-closed so forgotten or corrupted vectors can never be scored.
pub fn load_scope_shard(
    workspace: &mneme_store::Workspace,
    fence: &ShardFence,
) -> Result<ShardLoadOutcome, ShardError> {
    let projection_name = scope_projection_name(&fence.scope);
    let shard_path = scope_shard_path(workspace.root(), &fence.scope);
    // Use symlink_metadata so dangling/broken symlinks are also detected and purged fail-closed.
    let file_exists = std::fs::symlink_metadata(&shard_path).is_ok();

    let resolution = workspace.resolve_projection_versions(
        &projection_name,
        fence.revision,
        &fence.scope,
        VECTOR_SHARD_SCHEMA_VERSION,
        &fence.embedder_identity,
        VECTOR_SHARD_INDEX_VERSION,
    )?;

    match resolution {
        mneme_store::ProjectionResolution::Compatible(state) => {
            if state.eligibility_generation != fence.erasure_generation {
                let _ = purge_scope_shard(workspace.root(), &fence.scope);
                return Ok(ShardLoadOutcome::Purged {
                    reason: format!(
                        "projection eligibility generation {} != expected {}",
                        state.eligibility_generation, fence.erasure_generation
                    ),
                });
            }
            if !file_exists {
                return Ok(ShardLoadOutcome::Missing);
            }
            match read_and_verify_shard_file(&shard_path, fence) {
                Ok(shard) => Ok(ShardLoadOutcome::Hit(shard)),
                Err(error) => {
                    let _ = purge_scope_shard(workspace.root(), &fence.scope);
                    Ok(ShardLoadOutcome::Purged {
                        reason: error.to_string(),
                    })
                }
            }
        }
        mneme_store::ProjectionResolution::BarrierAdvanced {
            projection,
            current,
        } => {
            let _ = purge_scope_shard(workspace.root(), &fence.scope);
            Ok(ShardLoadOutcome::Purged {
                reason: format!(
                    "erasure barrier advanced from generation {} to {}",
                    projection.eligibility_generation, current
                ),
            })
        }
        mneme_store::ProjectionResolution::ScopeMismatch {
            projection,
            requested_scope,
        } => {
            let _ = purge_scope_shard(workspace.root(), &fence.scope);
            Ok(ShardLoadOutcome::Purged {
                reason: format!(
                    "projection scope mismatch: {} != {}",
                    projection.scope, requested_scope
                ),
            })
        }
        mneme_store::ProjectionResolution::VersionMismatch { .. } => {
            if file_exists {
                let _ = purge_scope_shard(workspace.root(), &fence.scope);
                Ok(ShardLoadOutcome::Purged {
                    reason: "projection schema or embedder identity changed".to_owned(),
                })
            } else {
                Ok(ShardLoadOutcome::Missing)
            }
        }
        mneme_store::ProjectionResolution::Behind { .. } => {
            if file_exists {
                let _ = purge_scope_shard(workspace.root(), &fence.scope);
                Ok(ShardLoadOutcome::Purged {
                    reason: "projection revision lags behind requested snapshot".to_owned(),
                })
            } else {
                Ok(ShardLoadOutcome::Missing)
            }
        }
        mneme_store::ProjectionResolution::Missing => {
            if file_exists {
                let _ = purge_scope_shard(workspace.root(), &fence.scope);
                Ok(ShardLoadOutcome::Purged {
                    reason: "unregistered orphan shard file purged fail-closed".to_owned(),
                })
            } else {
                Ok(ShardLoadOutcome::Missing)
            }
        }
    }
}

/// Immediately remove one scope's shard file from disk if present.
pub fn purge_scope_shard(
    workspace_root: &std::path::Path,
    scope: &mneme_core::ScopeId,
) -> Result<(), ShardError> {
    let path = scope_shard_path(workspace_root, scope);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ShardError::Io(format!(
            "failed to purge shard {}: {error}",
            path.display()
        ))),
    }
}

/// Read a shard file from disk and strictly verify magic, version, BLAKE3 checksum,
/// header fence, dimensions, chunk bounds, and finite values.
pub fn read_and_verify_shard_file(
    path: &std::path::Path,
    fence: &ShardFence,
) -> Result<ScopeVectorShard, ShardError> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| ShardError::Io(format!("stat {}: {error}", path.display())))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(ShardError::Corrupt(
            "shard path must be a regular file, never a symlink".to_owned(),
        ));
    }
    if metadata.len() > MAX_SHARD_FILE_BYTES {
        return Err(ShardError::SizeLimitExceeded {
            max_bytes: MAX_SHARD_FILE_BYTES,
        });
    }
    let bytes = std::fs::read(path)
        .map_err(|error| ShardError::Io(format!("read {}: {error}", path.display())))?;
    let actual_len = u64::try_from(bytes.len()).map_err(|_| ShardError::SizeLimitExceeded {
        max_bytes: MAX_SHARD_FILE_BYTES,
    })?;
    if actual_len > MAX_SHARD_FILE_BYTES {
        return Err(ShardError::SizeLimitExceeded {
            max_bytes: MAX_SHARD_FILE_BYTES,
        });
    }
    decode_and_verify_shard(&bytes, fence)
}

fn write_atomic_durable(final_path: &std::path::Path, bytes: &[u8]) -> Result<(), ShardError> {
    let parent = final_path
        .parent()
        .ok_or_else(|| ShardError::Io("shard path has no parent directory".to_owned()))?;
    std::fs::create_dir_all(parent)
        .map_err(|error| ShardError::Io(format!("create_dir_all {}: {error}", parent.display())))?;
    let file_name = final_path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .ok_or_else(|| ShardError::Io("shard filename is not valid UTF-8".to_owned()))?;
    let seq = TEMP_FILE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let pid = std::process::id();
    let temp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));

    let write_result = (|| -> Result<(), ShardError> {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
            .map_err(|error| {
                ShardError::Io(format!("create temp {}: {error}", temp_path.display()))
            })?;
        file.write_all(bytes).map_err(|error| {
            ShardError::Io(format!("write temp {}: {error}", temp_path.display()))
        })?;
        file.sync_all().map_err(|error| {
            ShardError::Io(format!("sync temp {}: {error}", temp_path.display()))
        })?;
        drop(file);
        std::fs::rename(&temp_path, final_path).map_err(|error| {
            ShardError::Io(format!(
                "rename {} -> {}: {error}",
                temp_path.display(),
                final_path.display()
            ))
        })?;
        let dir = std::fs::File::open(parent)
            .map_err(|error| ShardError::Io(format!("open dir {}: {error}", parent.display())))?;
        dir.sync_all()
            .map_err(|error| ShardError::Io(format!("sync dir {}: {error}", parent.display())))?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = std::fs::remove_file(&temp_path);
    }
    write_result
}

fn encode_shard(shard: &ScopeVectorShard) -> Result<Vec<u8>, ShardError> {
    let payload = encode_payload(shard)?;
    let checksum = mneme_core::HashAlgorithm::Blake3.hash_bytes(&payload);
    let mut output = Vec::with_capacity(FIXED_PREFIX_LEN.saturating_add(payload.len()));
    output.extend_from_slice(&SHARD_MAGIC);
    output.extend_from_slice(&shard.header.schema_version.to_le_bytes());
    output.extend_from_slice(&checksum);
    output.extend_from_slice(&payload);
    Ok(output)
}

fn encode_payload(shard: &ScopeVectorShard) -> Result<Vec<u8>, ShardError> {
    let mut out = Vec::new();
    write_len_str(&mut out, &shard.header.scope)?;
    out.extend_from_slice(shard.header.revision.as_bytes());
    out.extend_from_slice(&shard.header.erasure_generation.to_le_bytes());
    write_len_str(&mut out, &shard.header.embedder_identity)?;
    write_len_str(&mut out, &shard.header.context_digest)?;
    out.extend_from_slice(&shard.header.dimensions.to_le_bytes());
    let chunk_count = to_u32(shard.chunks.len())?;
    out.extend_from_slice(&chunk_count.to_le_bytes());
    let f32_flag = match shard.header.f32_retention {
        Float32Retention::Retain => F32_FLAG_PRESENT,
        Float32Retention::Compact => F32_FLAG_ABSENT,
    };
    out.push(f32_flag);

    let dim = to_usize(shard.header.dimensions)?;
    let expected_words = to_usize(binary_word_count(shard.header.dimensions))?;
    for chunk in &shard.chunks {
        if chunk.int8_vector.len() != dim || chunk.binary_bits.len() != expected_words {
            return Err(ShardError::Corrupt(
                "chunk vector length does not match shard dimensions".to_owned(),
            ));
        }
        write_len_str(&mut out, &chunk.record_id)?;
        write_len_str(&mut out, &chunk.parent_id)?;
        write_len_str(&mut out, &chunk.section_path)?;
        write_len_str(&mut out, &chunk.source_binding)?;
        out.extend_from_slice(&chunk.chunk_index.to_le_bytes());
        out.extend_from_slice(&chunk.byte_start.to_le_bytes());
        out.extend_from_slice(&chunk.byte_end.to_le_bytes());
        out.extend_from_slice(&chunk.scale.to_bits().to_le_bytes());
        out.extend_from_slice(&chunk.l2_norm.to_bits().to_le_bytes());
        for &value in &chunk.int8_vector {
            out.push(value.to_ne_bytes()[0]);
        }
        for &word in &chunk.binary_bits {
            out.extend_from_slice(&word.to_le_bytes());
        }
        if shard.header.f32_retention == Float32Retention::Retain {
            let Some(vec_f32) = chunk.f32_vector.as_deref() else {
                return Err(ShardError::Corrupt(
                    "shard marked as retaining f32 vectors is missing chunk f32 data".to_owned(),
                ));
            };
            if vec_f32.len() != dim {
                return Err(ShardError::Corrupt(
                    "chunk f32 vector length does not match shard dimensions".to_owned(),
                ));
            }
            for &value in vec_f32 {
                out.extend_from_slice(&value.to_bits().to_le_bytes());
            }
        }
    }
    match &shard.ivf {
        None => {
            out.push(IVF_FLAG_ABSENT);
        }
        Some(ivf) => {
            out.push(IVF_FLAG_PRESENT);
            let cluster_count = to_u32(ivf.clusters.len())?;
            out.extend_from_slice(&cluster_count.to_le_bytes());
            for cluster in &ivf.clusters {
                if cluster.centroid.len() != dim {
                    return Err(ShardError::Corrupt(
                        "IVF centroid length does not match shard dimensions".to_owned(),
                    ));
                }
                for &val in &cluster.centroid {
                    out.extend_from_slice(&val.to_bits().to_le_bytes());
                }
                let member_count = to_u32(cluster.chunk_indices.len())?;
                out.extend_from_slice(&member_count.to_le_bytes());
                for &chunk_idx in &cluster.chunk_indices {
                    out.extend_from_slice(&chunk_idx.to_le_bytes());
                }
            }
        }
    }
    Ok(out)
}

fn decode_and_verify_shard(
    bytes: &[u8],
    fence: &ShardFence,
) -> Result<ScopeVectorShard, ShardError> {
    if bytes.len() < FIXED_PREFIX_LEN {
        return Err(ShardError::Corrupt(
            "shard file shorter than fixed header".to_owned(),
        ));
    }
    if bytes[..MAGIC_LEN] != SHARD_MAGIC {
        return Err(ShardError::Corrupt("invalid shard magic bytes".to_owned()));
    }
    let mut version_bytes = [0_u8; VERSION_LEN];
    version_bytes.copy_from_slice(&bytes[MAGIC_LEN..MAGIC_LEN + VERSION_LEN]);
    let schema_version = u32::from_le_bytes(version_bytes);
    if schema_version != VECTOR_SHARD_SCHEMA_VERSION {
        return Err(ShardError::SchemaVersionMismatch {
            expected: VECTOR_SHARD_SCHEMA_VERSION,
            actual: schema_version,
        });
    }
    let mut stored_checksum = [0_u8; CHECKSUM_LEN];
    stored_checksum.copy_from_slice(&bytes[MAGIC_LEN + VERSION_LEN..FIXED_PREFIX_LEN]);
    let payload = &bytes[FIXED_PREFIX_LEN..];
    let computed_checksum = mneme_core::HashAlgorithm::Blake3.hash_bytes(payload);
    if stored_checksum != computed_checksum {
        return Err(ShardError::ChecksumMismatch);
    }

    let mut reader = ByteReader::new(payload);
    let scope = reader.read_len_str()?;
    if scope != fence.scope.to_string() {
        return Err(ShardError::ScopeMismatch {
            expected: fence.scope.to_string(),
            actual: scope,
        });
    }
    let rev_bytes = reader.read_array::<REVISION_LEN>()?;
    let revision = mneme_core::WorkspaceRevisionId::from_bytes(rev_bytes);
    if revision != fence.revision {
        return Err(ShardError::RevisionMismatch);
    }
    let erasure_generation = reader.read_u64()?;
    if erasure_generation != fence.erasure_generation {
        return Err(ShardError::ErasureGenerationMismatch {
            expected: fence.erasure_generation,
            actual: erasure_generation,
        });
    }
    let embedder_identity = reader.read_len_str()?;
    if embedder_identity != fence.embedder_identity {
        return Err(ShardError::EmbedderMismatch);
    }
    let context_digest = reader.read_len_str()?;
    if context_digest != fence.context_digest {
        return Err(ShardError::ContextMismatch);
    }
    let dimensions = reader.read_u32()?;
    if dimensions == 0 || dimensions > MAX_SHARD_DIMENSIONS {
        return Err(ShardError::Corrupt(format!(
            "invalid shard dimensions {dimensions}"
        )));
    }
    let chunk_count = reader.read_u32()?;
    if chunk_count > MAX_SHARD_CHUNKS {
        return Err(ShardError::ChunkLimitExceeded {
            max_chunks: MAX_SHARD_CHUNKS,
        });
    }
    let f32_flag = reader.read_u8()?;
    let f32_retention = match f32_flag {
        F32_FLAG_ABSENT => Float32Retention::Compact,
        F32_FLAG_PRESENT => Float32Retention::Retain,
        other => {
            return Err(ShardError::Corrupt(format!(
                "unknown f32 retention flag {other}"
            )));
        }
    };

    let dim_usize = to_usize(dimensions)?;
    let word_count = to_usize(binary_word_count(dimensions))?;
    let count_usize = to_usize(chunk_count)?;
    let mut chunks = Vec::with_capacity(count_usize.min(1_024));

    for _ in 0..count_usize {
        let record_id = reader.read_len_str()?;
        let parent_id = reader.read_len_str()?;
        let section_path = reader.read_len_str()?;
        let source_binding = reader.read_len_str()?;
        let chunk_index = reader.read_u32()?;
        let byte_start = reader.read_u32()?;
        let byte_end = reader.read_u32()?;
        let scale = f32::from_bits(reader.read_u32()?);
        let l2_norm = f32::from_bits(reader.read_u32()?);
        if !scale.is_finite() || scale <= 0.0 || !l2_norm.is_finite() || l2_norm <= 0.0 {
            return Err(ShardError::InvalidVector(
                "corrupted non-finite or non-positive chunk scale/norm".to_owned(),
            ));
        }
        let int8_slice = reader.read_slice(dim_usize)?;
        let int8_vector: Vec<i8> = int8_slice
            .iter()
            .map(|&byte| i8::from_ne_bytes([byte]))
            .collect();
        let mut binary_bits = Vec::with_capacity(word_count);
        for _ in 0..word_count {
            binary_bits.push(reader.read_u64()?);
        }
        let f32_vector = match f32_retention {
            Float32Retention::Compact => None,
            Float32Retention::Retain => {
                let mut values = Vec::with_capacity(dim_usize);
                for _ in 0..dim_usize {
                    let value = f32::from_bits(reader.read_u32()?);
                    if !value.is_finite() {
                        return Err(ShardError::InvalidVector(
                            "persisted f32 vector contains NaN or Inf".to_owned(),
                        ));
                    }
                    values.push(value);
                }
                Some(values)
            }
        };
        chunks.push(QuantizedChunk {
            record_id,
            parent_id,
            section_path,
            source_binding,
            chunk_index,
            byte_start,
            byte_end,
            scale,
            l2_norm,
            int8_vector,
            binary_bits,
            f32_vector,
        });
    }

    let ivf = if reader.is_eof() {
        None
    } else {
        match reader.read_u8()? {
            IVF_FLAG_ABSENT => None,
            IVF_FLAG_PRESENT => {
                let cluster_count = reader.read_u32()?;
                if cluster_count > MAX_IVF_CLUSTERS {
                    return Err(ShardError::Corrupt(format!(
                        "IVF cluster count {cluster_count} exceeds max {MAX_IVF_CLUSTERS}"
                    )));
                }
                let mut clusters = Vec::with_capacity(to_usize(cluster_count)?);
                for _ in 0..cluster_count {
                    let mut centroid = Vec::with_capacity(dim_usize);
                    for _ in 0..dim_usize {
                        let val = f32::from_bits(reader.read_u32()?);
                        if !val.is_finite() {
                            return Err(ShardError::InvalidVector(
                                "persisted IVF centroid contains NaN or Inf".to_owned(),
                            ));
                        }
                        centroid.push(val);
                    }
                    let member_count = reader.read_u32()?;
                    if member_count > chunk_count {
                        return Err(ShardError::Corrupt(
                            "IVF cluster member count exceeds shard chunk_count".to_owned(),
                        ));
                    }
                    let mut chunk_indices = Vec::with_capacity(to_usize(member_count)?);
                    for _ in 0..member_count {
                        let idx = reader.read_u32()?;
                        if idx >= chunk_count {
                            return Err(ShardError::Corrupt(
                                "IVF cluster references out-of-bounds chunk index".to_owned(),
                            ));
                        }
                        chunk_indices.push(idx);
                    }
                    clusters.push(IvfCluster {
                        centroid,
                        chunk_indices,
                    });
                }
                Some(IvfRoutingIndex {
                    nlist: cluster_count,
                    clusters,
                })
            }
            other => {
                return Err(ShardError::Corrupt(format!(
                    "unknown IVF routing flag {other}"
                )));
            }
        }
    };

    if !reader.is_eof() {
        return Err(ShardError::Corrupt(
            "unexpected trailing bytes at end of shard".to_owned(),
        ));
    }

    Ok(ScopeVectorShard {
        header: ShardHeader {
            scope,
            revision,
            erasure_generation,
            embedder_identity,
            context_digest,
            schema_version,
            dimensions,
            chunk_count,
            f32_retention,
            blake3_checksum: stored_checksum,
        },
        chunks,
        ivf,
    })
}

struct ByteReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> ByteReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        ByteReader { bytes, offset: 0 }
    }

    const fn is_eof(&self) -> bool {
        self.offset == self.bytes.len()
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], ShardError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| ShardError::Corrupt("shard offset overflow".to_owned()))?;
        if end > self.bytes.len() {
            return Err(ShardError::Corrupt("truncated shard payload".to_owned()));
        }
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], ShardError> {
        let slice = self.read_slice(N)?;
        let mut array = [0_u8; N];
        array.copy_from_slice(slice);
        Ok(array)
    }

    fn read_u8(&mut self) -> Result<u8, ShardError> {
        Ok(self.read_array::<1>()?[0])
    }

    fn read_u32(&mut self) -> Result<u32, ShardError> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, ShardError> {
        Ok(u64::from_le_bytes(self.read_array::<8>()?))
    }

    fn read_len_str(&mut self) -> Result<String, ShardError> {
        let len = to_usize(self.read_u32()?)?;
        if len > MAX_METADATA_STRING_BYTES {
            return Err(ShardError::Corrupt(format!(
                "metadata string length {len} exceeds limit {MAX_METADATA_STRING_BYTES}"
            )));
        }
        let slice = self.read_slice(len)?;
        std::str::from_utf8(slice)
            .map(str::to_owned)
            .map_err(|_| ShardError::Corrupt("invalid UTF-8 string in shard".to_owned()))
    }
}

fn write_len_str(out: &mut Vec<u8>, value: &str) -> Result<(), ShardError> {
    if value.len() > MAX_METADATA_STRING_BYTES {
        return Err(ShardError::Corrupt(format!(
            "metadata string length {} exceeds limit {MAX_METADATA_STRING_BYTES}",
            value.len()
        )));
    }
    let len = to_u32(value.len())?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

const fn binary_word_count(dimensions: u32) -> u32 {
    dimensions.div_ceil(BITS_PER_WORD)
}

fn to_u32(value: usize) -> Result<u32, ShardError> {
    u32::try_from(value)
        .map_err(|_| ShardError::Corrupt("value exceeds u32 shard representation bound".to_owned()))
}

fn to_usize(value: u32) -> Result<usize, ShardError> {
    usize::try_from(value)
        .map_err(|_| ShardError::Corrupt("value exceeds host pointer width".to_owned()))
}

fn clamp_u32_to_usize(value: u32, ceiling: usize) -> usize {
    if u128::from(value) >= ceiling as u128 {
        ceiling
    } else {
        value as usize
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_scope(name: &str) -> mneme_core::ScopeId {
        mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, name).expect("scope")
    }

    fn test_fence(scope: mneme_core::ScopeId, generation: u64) -> ShardFence {
        ShardFence {
            scope,
            revision: mneme_core::WorkspaceRevisionId::from_bytes([0x11; 16]),
            erasure_generation: generation,
            embedder_identity: "test-embedder-v1".to_owned(),
            context_digest: "blake3:ctx".to_owned(),
        }
    }

    #[test]
    fn scope_shard_path_hashes_scope_and_prevents_traversal() {
        let root = std::path::Path::new("/tmp/workspace");
        let scope = test_scope("alpha");
        let path = scope_shard_path(root, &scope);
        let name = path
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .expect("filename");
        assert!(name.starts_with("scope-"));
        assert!(name.ends_with(".mvec"));
        assert!(!name.contains("alpha"));
        assert!(!name.contains(".."));
        assert_eq!(name.len(), "scope-".len() + 64 + ".mvec".len());
    }

    #[test]
    fn non_finite_and_zero_vectors_are_rejected_fail_closed() {
        assert!(quantize_vector_f32(&[]).is_err());
        assert!(quantize_vector_f32(&[0.0, 0.0, 0.0]).is_err());
        assert!(quantize_vector_f32(&[f32::NAN, 1.0]).is_err());
        assert!(quantize_vector_f32(&[f32::INFINITY, 1.0]).is_err());
        assert!(quantize_vector_f32(&[f32::NEG_INFINITY, 1.0]).is_err());
        assert!(quantize_vector_f64(&[f64::NAN, 1.0]).is_err());
        assert!(quantize_vector_f64(&[f64::INFINITY, 1.0]).is_err());
    }

    #[test]
    fn symmetric_int8_and_binary_quantization_preserve_cosine_ordering() {
        let q = quantize_vector_f32(&[0.9, 0.3, -0.2, 0.1, 0.5, -0.4, 0.7, 0.2]).expect("q");
        let close = quantize_vector_f32(&[0.88, 0.32, -0.18, 0.12, 0.48, -0.39, 0.71, 0.18])
            .expect("close");
        let far =
            quantize_vector_f32(&[-0.9, -0.3, 0.2, -0.1, -0.5, 0.4, -0.7, -0.2]).expect("far");

        let cos_close = quantized_int8_cosine(
            &q.int8_vector,
            q.scale,
            q.l2_norm,
            &close.int8_vector,
            close.scale,
            close.l2_norm,
        );
        let cos_far = quantized_int8_cosine(
            &q.int8_vector,
            q.scale,
            q.l2_norm,
            &far.int8_vector,
            far.scale,
            far.l2_norm,
        );
        assert!(cos_close > 0.99);
        assert!(cos_far < -0.99);
        assert_eq!(
            binary_hamming_distance(&q.binary_bits, &close.binary_bits),
            0
        );
        assert_eq!(binary_hamming_distance(&q.binary_bits, &far.binary_bits), 8);
    }

    #[test]
    fn overlapping_hierarchical_chunker_preserves_utf8_and_headings() {
        let doc = "# System Guide\nIntro text with UTF-8 café.\n\n## Sharding\nEach scope keeps an isolated shard with élan and overlap.\n";
        let config = ChunkingConfig {
            chunk_bytes: 32,
            overlap_bytes: 10,
            max_chunks: 100,
        };
        let chunks = chunk_document_hierarchical("src:1", "src:1", "source.content", doc, config)
            .expect("chunks");
        assert!(chunks.len() >= 4);
        assert_eq!(chunks[0].byte_start, 0);
        assert_eq!(chunks[0].section_path, "System Guide");
        assert_eq!(
            chunks.last().expect("last").byte_end,
            u32::try_from(doc.len()).expect("len")
        );
        for window in chunks.windows(2) {
            let prev = &window[0];
            let next = &window[1];
            assert!(next.byte_start > prev.byte_start);
            assert!(next.byte_start < prev.byte_end);
            assert_eq!(next.chunk_index, prev.chunk_index + 1);
            assert!(doc.is_char_boundary(prev.byte_start as usize));
            assert!(doc.is_char_boundary(prev.byte_end as usize));
        }
        assert!(
            chunks
                .iter()
                .any(|chunk| chunk.section_path == "System Guide > Sharding")
        );
    }

    #[test]
    fn shard_encode_decode_detects_tampering_and_generation_mismatch() {
        let scope = test_scope("cedar");
        let fence = test_fence(scope.clone(), 3);
        let shard = ScopeVectorShard::build(
            &fence,
            4,
            Float32Retention::Retain,
            vec![VectorChunkInput {
                record_id: "doc:1".to_owned(),
                parent_id: "doc:1".to_owned(),
                section_path: "Root".to_owned(),
                source_binding: "sha256:bind".to_owned(),
                chunk_index: 0,
                byte_start: 0,
                byte_end: 10,
                vector: vec![1.0, 0.5, -0.25, 0.25],
            }],
        )
        .expect("build shard");
        let encoded = encode_shard(&shard).expect("encode");
        let decoded = decode_and_verify_shard(&encoded, &fence).expect("decode");
        assert_eq!(decoded.header, shard.header);
        assert_eq!(decoded.chunks.len(), 1);

        let mut tampered = encoded.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(matches!(
            decode_and_verify_shard(&tampered, &fence),
            Err(ShardError::ChecksumMismatch)
        ));

        let newer_fence = test_fence(scope, 4);
        assert!(matches!(
            decode_and_verify_shard(&encoded, &newer_fence),
            Err(ShardError::ErasureGenerationMismatch {
                expected: 4,
                actual: 3
            })
        ));
    }
}
