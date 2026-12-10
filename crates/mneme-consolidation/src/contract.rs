//! Versioned CFG/GBNF and JSON Schema extraction contract.
//!
//! Supervised model extraction emits verbatim quote substrings (plus optional
//! surrounding `context_before`/`context_after` hints) instead of raw UTF-8
//! byte offsets. Both the llama.cpp-compatible GBNF grammar and the matching
//! strict JSON Schema document are generated deterministically from one
//! versioned contract and bound into provenance via canonical SHA-256 digests.

use serde::{Deserialize, Serialize};

/// Canonical version identifier for the v1 quote-based extraction contract.
pub const EXTRACTION_CONTRACT_VERSION: &str = "mneme.extraction-contract.v1";

/// Default maximum total extracted items accepted from one model payload.
pub const DEFAULT_MAX_ITEMS: u32 = 32;
/// Default maximum entity items per model payload.
pub const DEFAULT_MAX_ENTITIES: u32 = 16;
/// Default maximum relation items per model payload.
pub const DEFAULT_MAX_RELATIONS: u32 = 16;
/// Default maximum assertion items per model payload.
pub const DEFAULT_MAX_ASSERTIONS: u32 = 16;
/// Default maximum preference items per model payload.
pub const DEFAULT_MAX_PREFERENCES: u32 = 16;
/// Default maximum procedural lesson items per model payload.
pub const DEFAULT_MAX_PROCEDURES: u32 = 8;
/// Default maximum UTF-8 byte length for one verbatim quote.
pub const DEFAULT_MAX_QUOTE_BYTES: u64 = 1_024;
/// Default maximum UTF-8 byte length for one disambiguation context hint.
pub const DEFAULT_MAX_CONTEXT_BYTES: u64 = 256;
/// Default maximum UTF-8 byte length for item identifiers.
pub const DEFAULT_MAX_ID_BYTES: u64 = 128;
/// Default maximum UTF-8 byte length for handles, labels, predicates, and validators.
pub const DEFAULT_MAX_LABEL_BYTES: u64 = 256;
/// Default maximum UTF-8 byte length for scalar claim/relation/preference values.
pub const DEFAULT_MAX_VALUE_BYTES: u64 = 1_024;
/// Default maximum UTF-8 byte length for explicit uncertainty notes.
pub const DEFAULT_MAX_UNCERTAINTY_BYTES: u64 = 1_024;
/// Default maximum UTF-8 byte length for procedural lesson content.
pub const DEFAULT_MAX_PROCEDURE_BYTES: u64 = 2_048;

/// Hard upper bound on any single category item cap so GBNF quantifiers stay finite.
const HARD_MAX_ITEMS_PER_CATEGORY: u32 = 64;
/// Hard upper bound on any bounded string field in the wire contract.
const HARD_MAX_FIELD_BYTES: u64 = 8_192;
/// Maximum consecutive JSON whitespace bytes permitted by the GBNF grammar.
const GBNF_MAX_WS_CHARS: u32 = 16;

/// Finite field-count and byte-length bounds enforced by both the GBNF grammar
/// and the strict Rust wire parser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContractBounds {
    pub max_items: u32,
    pub max_entities: u32,
    pub max_relations: u32,
    pub max_assertions: u32,
    pub max_preferences: u32,
    pub max_procedures: u32,
    pub max_quote_bytes: u64,
    pub max_context_bytes: u64,
    pub max_id_bytes: u64,
    pub max_label_bytes: u64,
    pub max_value_bytes: u64,
    pub max_uncertainty_bytes: u64,
    pub max_procedure_bytes: u64,
}

impl ContractBounds {
    /// Conservative deterministic bounds for `mneme.extraction-contract.v1`.
    pub const fn v1_default() -> Self {
        ContractBounds {
            max_items: DEFAULT_MAX_ITEMS,
            max_entities: DEFAULT_MAX_ENTITIES,
            max_relations: DEFAULT_MAX_RELATIONS,
            max_assertions: DEFAULT_MAX_ASSERTIONS,
            max_preferences: DEFAULT_MAX_PREFERENCES,
            max_procedures: DEFAULT_MAX_PROCEDURES,
            max_quote_bytes: DEFAULT_MAX_QUOTE_BYTES,
            max_context_bytes: DEFAULT_MAX_CONTEXT_BYTES,
            max_id_bytes: DEFAULT_MAX_ID_BYTES,
            max_label_bytes: DEFAULT_MAX_LABEL_BYTES,
            max_value_bytes: DEFAULT_MAX_VALUE_BYTES,
            max_uncertainty_bytes: DEFAULT_MAX_UNCERTAINTY_BYTES,
            max_procedure_bytes: DEFAULT_MAX_PROCEDURE_BYTES,
        }
    }

    /// Verify that every count and byte bound is positive and within hard caps.
    pub fn validate(&self) -> Result<(), String> {
        let counts = [
            ("max_items", self.max_items),
            ("max_entities", self.max_entities),
            ("max_relations", self.max_relations),
            ("max_assertions", self.max_assertions),
            ("max_preferences", self.max_preferences),
            ("max_procedures", self.max_procedures),
        ];
        for (name, count) in counts {
            if count == 0 || count > HARD_MAX_ITEMS_PER_CATEGORY {
                return Err(format!(
                    "contract bound {name} must be in 1..={HARD_MAX_ITEMS_PER_CATEGORY}"
                ));
            }
        }
        let lengths = [
            ("max_quote_bytes", self.max_quote_bytes),
            ("max_context_bytes", self.max_context_bytes),
            ("max_id_bytes", self.max_id_bytes),
            ("max_label_bytes", self.max_label_bytes),
            ("max_value_bytes", self.max_value_bytes),
            ("max_uncertainty_bytes", self.max_uncertainty_bytes),
            ("max_procedure_bytes", self.max_procedure_bytes),
        ];
        for (name, length) in lengths {
            if length == 0 || length > HARD_MAX_FIELD_BYTES {
                return Err(format!(
                    "contract bound {name} must be in 1..={HARD_MAX_FIELD_BYTES}"
                ));
            }
        }
        Ok(())
    }
}

/// A deterministic, versioned CFG/GBNF + JSON Schema extraction contract with
/// canonical SHA-256 digests recorded in extraction provenance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractionContract {
    pub contract_version: String,
    pub bounds: ContractBounds,
    /// Deterministic llama.cpp-compatible GBNF grammar enforcing JSON structure
    /// without Markdown fences and with bounded field counts and lengths.
    pub gbnf_grammar: String,
    /// Matching strict JSON Schema (Draft 2020-12) document.
    pub json_schema: serde_json::Value,
    /// Canonical deterministic JSON serialization of `json_schema`.
    pub json_schema_canonical: String,
    /// Canonical `sha256:<hex>` digest of `gbnf_grammar`.
    pub grammar_digest: String,
    /// Canonical `sha256:<hex>` digest of `json_schema_canonical`.
    pub schema_digest: String,
    /// Canonical `sha256:<hex>` digest binding version, grammar digest, and schema digest.
    pub contract_digest: String,
}

impl ExtractionContract {
    /// Build the default `mneme.extraction-contract.v1` contract deterministically.
    pub fn v1() -> Self {
        let bounds = ContractBounds::v1_default();
        build_v1_contract(bounds)
    }

    /// Build a `mneme.extraction-contract.v1` contract with custom validated bounds.
    pub fn v1_with_bounds(bounds: ContractBounds) -> Result<Self, String> {
        bounds.validate()?;
        Ok(build_v1_contract(bounds))
    }

    /// Canonical `blake3:<64 hex>` digest of `gbnf_grammar`.
    pub fn blake3_grammar_digest(&self) -> String {
        crate::schema_v1::blake3_digest(self.gbnf_grammar.as_bytes())
    }
}

fn build_v1_contract(bounds: ContractBounds) -> ExtractionContract {
    let gbnf_grammar = build_gbnf_grammar(&bounds);
    let json_schema = build_json_schema(&bounds);
    let json_schema_canonical = canonical_json_string(&json_schema);
    let grammar_digest = mneme_recall::inference::input_digest(gbnf_grammar.as_bytes());
    let schema_digest = mneme_recall::inference::input_digest(json_schema_canonical.as_bytes());
    let contract_digest = mneme_recall::inference::input_digest(
        format!(
            "{EXTRACTION_CONTRACT_VERSION}\0{grammar_digest}\0{schema_digest}\0{}",
            bounds.max_items
        )
        .as_bytes(),
    );
    ExtractionContract {
        contract_version: EXTRACTION_CONTRACT_VERSION.to_owned(),
        bounds,
        gbnf_grammar,
        json_schema,
        json_schema_canonical,
        grammar_digest,
        schema_digest,
        contract_digest,
    }
}

/// Kind of extracted wire item inside [`ModelExtractionPayload`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractedItemKind {
    Entity,
    Relation,
    Assertion,
    Preference,
    Procedure,
}

impl ExtractedItemKind {
    /// Stable wire and diagnostic name.
    pub const fn name(self) -> &'static str {
        match self {
            ExtractedItemKind::Entity => "entity",
            ExtractedItemKind::Relation => "relation",
            ExtractedItemKind::Assertion => "assertion",
            ExtractedItemKind::Preference => "preference",
            ExtractedItemKind::Procedure => "procedure",
        }
    }
}

/// Polarity for a typed preference item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreferencePolarity {
    Prefer,
    Avoid,
    Neutral,
}

impl PreferencePolarity {
    /// Stable symbol name recorded on proposed preference assertions.
    pub const fn name(self) -> &'static str {
        match self {
            PreferencePolarity::Prefer => "prefer",
            PreferencePolarity::Avoid => "avoid",
            PreferencePolarity::Neutral => "neutral",
        }
    }

    /// Parse a strict wire polarity string.
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "prefer" => Ok(PreferencePolarity::Prefer),
            "avoid" => Ok(PreferencePolarity::Avoid),
            "neutral" => Ok(PreferencePolarity::Neutral),
            _ => Err("model preference polarity must be prefer, avoid, or neutral".to_owned()),
        }
    }
}

/// Quote-based extraction wire payload emitted by a grammar-constrained model.
///
/// The model emits verbatim quote substrings (plus optional `context_before` /
/// `context_after` hints) rather than raw UTF-8 byte offsets. Unknown fields
/// (including raw `span`, `start`, or `end` fields) are strictly rejected.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelExtractionPayload {
    pub schema: String,
    pub entities: Vec<WireEntity>,
    pub relations: Vec<WireRelation>,
    pub assertions: Vec<WireAssertion>,
    pub preferences: Vec<WirePreference>,
    pub procedures: Vec<WireProcedure>,
}

impl ModelExtractionPayload {
    /// An empty v1 payload with no extracted items.
    pub fn empty_v1() -> Self {
        ModelExtractionPayload {
            schema: EXTRACTION_CONTRACT_VERSION.to_owned(),
            entities: Vec::new(),
            relations: Vec::new(),
            assertions: Vec::new(),
            preferences: Vec::new(),
            procedures: Vec::new(),
        }
    }

    /// Total number of extracted items across all five typed categories.
    pub fn total_items(&self) -> Result<u32, String> {
        let total = self
            .entities
            .len()
            .checked_add(self.relations.len())
            .and_then(|n| n.checked_add(self.assertions.len()))
            .and_then(|n| n.checked_add(self.preferences.len()))
            .and_then(|n| n.checked_add(self.procedures.len()))
            .ok_or_else(|| "extracted payload item count overflows".to_owned())?;
        u32::try_from(total).map_err(|_| "extracted payload item count exceeds u32".to_owned())
    }
}

/// A typed entity mention grounded by a verbatim source quote.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireEntity {
    pub item_id: String,
    pub entity_handle: String,
    pub name: String,
    pub entity_type: String,
    pub quote: String,
    #[serde(default)]
    pub context_before: Option<String>,
    #[serde(default)]
    pub context_after: Option<String>,
}

/// A typed relation grounded by a verbatim source quote and optional temporal bounds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireRelation {
    pub item_id: String,
    pub subject_handle: String,
    pub predicate: String,
    pub object: String,
    pub stance: String,
    #[serde(default)]
    pub valid_time: Option<WireValidTime>,
    #[serde(default)]
    pub uncertainty: Option<String>,
    pub quote: String,
    #[serde(default)]
    pub context_before: Option<String>,
    #[serde(default)]
    pub context_after: Option<String>,
}

/// A typed scalar assertion grounded by a verbatim source quote and optional temporal bounds.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireAssertion {
    pub item_id: String,
    pub entity_handle: String,
    pub predicate: String,
    pub value: serde_json::Value,
    pub stance: String,
    #[serde(default)]
    pub valid_time: Option<WireValidTime>,
    #[serde(default)]
    pub uncertainty: Option<String>,
    pub quote: String,
    #[serde(default)]
    pub context_before: Option<String>,
    #[serde(default)]
    pub context_after: Option<String>,
}

/// A typed preference grounded by a verbatim source quote and optional temporal bounds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WirePreference {
    pub item_id: String,
    pub entity_handle: String,
    pub topic: String,
    pub preference: String,
    pub polarity: String,
    pub stance: String,
    #[serde(default)]
    pub valid_time: Option<WireValidTime>,
    #[serde(default)]
    pub uncertainty: Option<String>,
    pub quote: String,
    #[serde(default)]
    pub context_before: Option<String>,
    #[serde(default)]
    pub context_after: Option<String>,
}

/// A non-executable procedural lesson grounded by a verbatim source quote.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireProcedure {
    pub item_id: String,
    pub kind: String,
    pub content: String,
    pub validator: String,
    pub quote: String,
    #[serde(default)]
    pub context_before: Option<String>,
    #[serde(default)]
    pub context_after: Option<String>,
}

/// Temporal validity field in the quote-based wire format.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WireValidTime {
    Unknown(String),
    Bounded(WireTimeBounds),
}

/// Optional RFC 3339 start/end bounds for a temporal validity interval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireTimeBounds {
    #[serde(default)]
    pub start: Option<String>,
    #[serde(default)]
    pub end: Option<String>,
}

/// Emit the deterministic llama.cpp-compatible GBNF grammar for `bounds`.
pub fn build_gbnf_grammar(bounds: &ContractBounds) -> String {
    let entity_list = bounded_array_rule("entity-item", bounds.max_entities);
    let relation_list = bounded_array_rule("relation-item", bounds.max_relations);
    let assertion_list = bounded_array_rule("assertion-item", bounds.max_assertions);
    let preference_list = bounded_array_rule("preference-item", bounds.max_preferences);
    let procedure_list = bounded_array_rule("procedure-item", bounds.max_procedures);

    let mut grammar = String::with_capacity(3_072);
    grammar.push_str(&format!(
        "root ::= ws \"{{\" ws \"\\\"schema\\\"\" ws \":\" ws \"\\\"{EXTRACTION_CONTRACT_VERSION}\\\"\" \
         ws \",\" ws \"\\\"entities\\\"\" ws \":\" ws entity-list \
         ws \",\" ws \"\\\"relations\\\"\" ws \":\" ws relation-list \
         ws \",\" ws \"\\\"assertions\\\"\" ws \":\" ws assertion-list \
         ws \",\" ws \"\\\"preferences\\\"\" ws \":\" ws preference-list \
         ws \",\" ws \"\\\"procedures\\\"\" ws \":\" ws procedure-list \
         ws \"}}\" ws\n"
    ));
    grammar.push_str(&format!("entity-list ::= {entity_list}\n"));
    grammar.push_str(&format!("relation-list ::= {relation_list}\n"));
    grammar.push_str(&format!("assertion-list ::= {assertion_list}\n"));
    grammar.push_str(&format!("preference-list ::= {preference_list}\n"));
    grammar.push_str(&format!("procedure-list ::= {procedure_list}\n"));
    grammar.push_str(
        "entity-item ::= \"{\" ws \
         \"\\\"item_id\\\"\" ws \":\" ws id-string \
         ws \",\" ws \"\\\"entity_handle\\\"\" ws \":\" ws handle-string \
         ws \",\" ws \"\\\"name\\\"\" ws \":\" ws label-string \
         ws \",\" ws \"\\\"entity_type\\\"\" ws \":\" ws label-string \
         ws \",\" ws \"\\\"quote\\\"\" ws \":\" ws quote-string \
         opt-context-before? opt-context-after? ws \"}\"\n",
    );
    grammar.push_str(
        "relation-item ::= \"{\" ws \
         \"\\\"item_id\\\"\" ws \":\" ws id-string \
         ws \",\" ws \"\\\"subject_handle\\\"\" ws \":\" ws handle-string \
         ws \",\" ws \"\\\"predicate\\\"\" ws \":\" ws label-string \
         ws \",\" ws \"\\\"object\\\"\" ws \":\" ws nonempty-value-string \
         ws \",\" ws \"\\\"stance\\\"\" ws \":\" ws stance \
         opt-valid-time? opt-uncertainty? \
         ws \",\" ws \"\\\"quote\\\"\" ws \":\" ws quote-string \
         opt-context-before? opt-context-after? ws \"}\"\n",
    );
    grammar.push_str(
        "assertion-item ::= \"{\" ws \
         \"\\\"item_id\\\"\" ws \":\" ws id-string \
         ws \",\" ws \"\\\"entity_handle\\\"\" ws \":\" ws handle-string \
         ws \",\" ws \"\\\"predicate\\\"\" ws \":\" ws label-string \
         ws \",\" ws \"\\\"value\\\"\" ws \":\" ws scalar-value \
         ws \",\" ws \"\\\"stance\\\"\" ws \":\" ws stance \
         opt-valid-time? opt-uncertainty? \
         ws \",\" ws \"\\\"quote\\\"\" ws \":\" ws quote-string \
         opt-context-before? opt-context-after? ws \"}\"\n",
    );
    grammar.push_str(
        "preference-item ::= \"{\" ws \
         \"\\\"item_id\\\"\" ws \":\" ws id-string \
         ws \",\" ws \"\\\"entity_handle\\\"\" ws \":\" ws handle-string \
         ws \",\" ws \"\\\"topic\\\"\" ws \":\" ws label-string \
         ws \",\" ws \"\\\"preference\\\"\" ws \":\" ws nonempty-value-string \
         ws \",\" ws \"\\\"polarity\\\"\" ws \":\" ws preference-polarity \
         ws \",\" ws \"\\\"stance\\\"\" ws \":\" ws stance \
         opt-valid-time? opt-uncertainty? \
         ws \",\" ws \"\\\"quote\\\"\" ws \":\" ws quote-string \
         opt-context-before? opt-context-after? ws \"}\"\n",
    );
    grammar.push_str(
        "procedure-item ::= \"{\" ws \
         \"\\\"item_id\\\"\" ws \":\" ws id-string \
         ws \",\" ws \"\\\"kind\\\"\" ws \":\" ws procedure-kind \
         ws \",\" ws \"\\\"content\\\"\" ws \":\" ws procedure-string \
         ws \",\" ws \"\\\"validator\\\"\" ws \":\" ws label-string \
         ws \",\" ws \"\\\"quote\\\"\" ws \":\" ws quote-string \
         opt-context-before? opt-context-after? ws \"}\"\n",
    );
    grammar.push_str(
        "opt-valid-time ::= ws \",\" ws \"\\\"valid_time\\\"\" ws \":\" ws (valid-time | \"null\")\n",
    );
    grammar.push_str(
        "opt-uncertainty ::= ws \",\" ws \"\\\"uncertainty\\\"\" ws \":\" ws (uncertainty-string | \"null\")\n",
    );
    grammar.push_str(
        "opt-context-before ::= ws \",\" ws \"\\\"context_before\\\"\" ws \":\" ws (context-string | \"null\")\n",
    );
    grammar.push_str(
        "opt-context-after ::= ws \",\" ws \"\\\"context_after\\\"\" ws \":\" ws (context-string | \"null\")\n",
    );
    grammar.push_str("stance ::= \"\\\"affirm\\\"\" | \"\\\"deny\\\"\" | \"\\\"hypothesis\\\"\"\n");
    grammar.push_str(
        "preference-polarity ::= \"\\\"prefer\\\"\" | \"\\\"avoid\\\"\" | \"\\\"neutral\\\"\"\n",
    );
    grammar.push_str(
        "procedure-kind ::= \"\\\"runbook\\\"\" | \"\\\"prompt\\\"\" | \"\\\"datalog_rule\\\"\" | \"\\\"rule\\\"\"\n",
    );
    grammar.push_str("scalar-value ::= value-string | json-number | json-bool\n");
    grammar.push_str(
        "valid-time ::= \"\\\"unknown\\\"\" | \"{\" ws \"\\\"start\\\"\" ws \":\" ws timestamp-or-null ws \",\" ws \"\\\"end\\\"\" ws \":\" ws timestamp-or-null ws \"}\"\n",
    );
    grammar.push_str("timestamp-or-null ::= rfc3339-timestamp | \"null\"\n");
    grammar.push_str(
        "rfc3339-timestamp ::= \"\\\"\" [0-9]{4} \"-\" [0-9]{2} \"-\" [0-9]{2} \"T\" \
         [0-9]{2} \":\" [0-9]{2} \":\" [0-9]{2} (\".\" [0-9]{1,9})? \
         (\"Z\" | (\"+\" | \"-\") [0-9]{2} \":\" [0-9]{2}) \"\\\"\"\n",
    );
    grammar.push_str(&format!(
        "id-string ::= \"\\\"\" json-char{{1,{}}} \"\\\"\"\n",
        bounds.max_id_bytes
    ));
    grammar.push_str(&format!(
        "handle-string ::= \"\\\"\" [a-zA-Z0-9._:-]{{1,{}}} \"\\\"\"\n",
        bounds.max_label_bytes
    ));
    grammar.push_str(&format!(
        "label-string ::= \"\\\"\" json-char{{1,{}}} \"\\\"\"\n",
        bounds.max_label_bytes
    ));
    grammar.push_str(&format!(
        "value-string ::= \"\\\"\" json-char{{0,{}}} \"\\\"\"\n",
        bounds.max_value_bytes
    ));
    grammar.push_str(&format!(
        "nonempty-value-string ::= \"\\\"\" json-char{{1,{}}} \"\\\"\"\n",
        bounds.max_value_bytes
    ));
    grammar.push_str(&format!(
        "uncertainty-string ::= \"\\\"\" json-char{{1,{}}} \"\\\"\"\n",
        bounds.max_uncertainty_bytes
    ));
    grammar.push_str(&format!(
        "procedure-string ::= \"\\\"\" json-char{{1,{}}} \"\\\"\"\n",
        bounds.max_procedure_bytes
    ));
    grammar.push_str(&format!(
        "quote-string ::= \"\\\"\" json-char{{1,{}}} \"\\\"\"\n",
        bounds.max_quote_bytes
    ));
    grammar.push_str(&format!(
        "context-string ::= \"\\\"\" json-char{{1,{}}} \"\\\"\"\n",
        bounds.max_context_bytes
    ));
    grammar.push_str("json-bool ::= \"true\" | \"false\"\n");
    grammar.push_str(
        "json-number ::= \"-\"? (\"0\" | [1-9] [0-9]{0,18}) (\".\" [0-9]{1,12})? ([eE] [+-]? [0-9]{1,3})?\n",
    );
    grammar.push_str(
        "json-char ::= [^\"\\\\\\x7F\\x00-\\x1F] | \"\\\\\" ([\"\\\\/bfnrt] | \"u\" [0-9a-fA-F]{4})\n",
    );
    grammar.push_str(&format!("ws ::= [ \\t\\n\\r]{{0,{GBNF_MAX_WS_CHARS}}}\n"));
    grammar
}

fn bounded_array_rule(item_rule: &str, max_items: u32) -> String {
    match max_items {
        0 => "\"[\" ws \"]\"".to_owned(),
        1 => format!("\"[\" ws ({item_rule})? ws \"]\""),
        limit => {
            let tail_max = limit.saturating_sub(1);
            format!("\"[\" ws ({item_rule} (ws \",\" ws {item_rule}){{0,{tail_max}}})? ws \"]\"")
        }
    }
}

/// Build the strict JSON Schema (Draft 2020-12) matching `build_gbnf_grammar`.
pub fn build_json_schema(bounds: &ContractBounds) -> serde_json::Value {
    let context_schema = serde_json::json!({
        "type": ["string", "null"],
        "minLength": 1,
        "maxLength": bounds.max_context_bytes
    });
    let valid_time_schema = serde_json::json!({
        "oneOf": [
            { "const": "unknown" },
            { "type": "null" },
            {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "start": { "type": ["string", "null"], "format": "date-time" },
                    "end": { "type": ["string", "null"], "format": "date-time" }
                }
            }
        ]
    });
    let uncertainty_schema = serde_json::json!({
        "type": ["string", "null"],
        "minLength": 1,
        "maxLength": bounds.max_uncertainty_bytes
    });
    let stance_schema = serde_json::json!({
        "type": "string",
        "enum": ["affirm", "deny", "hypothesis"]
    });
    let id_schema = serde_json::json!({
        "type": "string",
        "minLength": 1,
        "maxLength": bounds.max_id_bytes
    });
    let label_schema = serde_json::json!({
        "type": "string",
        "minLength": 1,
        "maxLength": bounds.max_label_bytes
    });
    let quote_schema = serde_json::json!({
        "type": "string",
        "minLength": 1,
        "maxLength": bounds.max_quote_bytes
    });

    serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": format!("https://mneme.onixresearch.dev/schemas/{EXTRACTION_CONTRACT_VERSION}.json"),
        "title": EXTRACTION_CONTRACT_VERSION,
        "type": "object",
        "additionalProperties": false,
        "required": ["schema", "entities", "relations", "assertions", "preferences", "procedures"],
        "x-mneme-max-total-items": bounds.max_items,
        "properties": {
            "schema": { "const": EXTRACTION_CONTRACT_VERSION },
            "entities": {
                "type": "array",
                "maxItems": bounds.max_entities,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["item_id", "entity_handle", "name", "entity_type", "quote"],
                    "properties": {
                        "item_id": id_schema,
                        "entity_handle": label_schema,
                        "name": label_schema,
                        "entity_type": label_schema,
                        "quote": quote_schema,
                        "context_before": context_schema,
                        "context_after": context_schema
                    }
                }
            },
            "relations": {
                "type": "array",
                "maxItems": bounds.max_relations,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["item_id", "subject_handle", "predicate", "object", "stance", "quote"],
                    "properties": {
                        "item_id": id_schema,
                        "subject_handle": label_schema,
                        "predicate": label_schema,
                        "object": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": bounds.max_value_bytes
                        },
                        "stance": stance_schema,
                        "valid_time": valid_time_schema,
                        "uncertainty": uncertainty_schema,
                        "quote": quote_schema,
                        "context_before": context_schema,
                        "context_after": context_schema
                    }
                }
            },
            "assertions": {
                "type": "array",
                "maxItems": bounds.max_assertions,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["item_id", "entity_handle", "predicate", "value", "stance", "quote"],
                    "properties": {
                        "item_id": id_schema,
                        "entity_handle": label_schema,
                        "predicate": label_schema,
                        "value": {
                            "oneOf": [
                                { "type": "string", "maxLength": bounds.max_value_bytes },
                                { "type": "number" },
                                { "type": "boolean" }
                            ]
                        },
                        "stance": stance_schema,
                        "valid_time": valid_time_schema,
                        "uncertainty": uncertainty_schema,
                        "quote": quote_schema,
                        "context_before": context_schema,
                        "context_after": context_schema
                    }
                }
            },
            "preferences": {
                "type": "array",
                "maxItems": bounds.max_preferences,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["item_id", "entity_handle", "topic", "preference", "polarity", "stance", "quote"],
                    "properties": {
                        "item_id": id_schema,
                        "entity_handle": label_schema,
                        "topic": label_schema,
                        "preference": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": bounds.max_value_bytes
                        },
                        "polarity": {
                            "type": "string",
                            "enum": ["prefer", "avoid", "neutral"]
                        },
                        "stance": stance_schema,
                        "valid_time": valid_time_schema,
                        "uncertainty": uncertainty_schema,
                        "quote": quote_schema,
                        "context_before": context_schema,
                        "context_after": context_schema
                    }
                }
            },
            "procedures": {
                "type": "array",
                "maxItems": bounds.max_procedures,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["item_id", "kind", "content", "validator", "quote"],
                    "properties": {
                        "item_id": id_schema,
                        "kind": {
                            "type": "string",
                            "enum": ["runbook", "prompt", "datalog_rule", "rule"]
                        },
                        "content": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": bounds.max_procedure_bytes
                        },
                        "validator": label_schema,
                        "quote": quote_schema,
                        "context_before": context_schema,
                        "context_after": context_schema
                    }
                }
            }
        }
    })
}

/// Deterministic canonical JSON string (keys ordered lexicographically).
fn canonical_json_string(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => "null".to_owned(),
        serde_json::Value::Bool(flag) => {
            if *flag {
                "true".to_owned()
            } else {
                "false".to_owned()
            }
        }
        serde_json::Value::Number(number) => number.to_string(),
        serde_json::Value::String(text) => {
            serde_json::to_string(text).unwrap_or_else(|_| "\"\"".to_owned())
        }
        serde_json::Value::Array(items) => {
            let mut out = String::from("[");
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json_string(item));
            }
            out.push(']');
            out
        }
        serde_json::Value::Object(map) => {
            let mut entries = map.iter().collect::<Vec<_>>();
            entries.sort_by(|left, right| left.0.cmp(right.0));
            let mut out = String::from("{");
            for (index, (key, val)) in entries.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                let encoded_key = serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_owned());
                out.push_str(&encoded_key);
                out.push(':');
                out.push_str(&canonical_json_string(val));
            }
            out.push('}');
            out
        }
    }
}

/// Structurally verify a generated GBNF grammar:
/// - declares `root ::=`,
/// - contains no Markdown code fences,
/// - has no duplicate rule definitions,
/// - defines every non-terminal referenced on any rule right-hand side.
pub fn validate_gbnf_grammar(grammar: &str) -> Result<(), String> {
    if grammar.contains("```") {
        return Err("GBNF grammar must not permit Markdown code fences".to_owned());
    }
    let mut defined = std::collections::BTreeSet::new();
    let mut referenced = std::collections::BTreeSet::new();
    for raw_line in grammar.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once("::=") else {
            return Err(format!("GBNF rule line missing '::=': {line}"));
        };
        let rule_name = lhs.trim();
        if !is_valid_gbnf_identifier(rule_name) {
            return Err(format!("invalid GBNF rule identifier: {rule_name}"));
        }
        if !defined.insert(rule_name.to_owned()) {
            return Err(format!("duplicate GBNF rule definition: {rule_name}"));
        }
        collect_gbnf_references(rhs, &mut referenced)?;
    }
    if !defined.contains("root") {
        return Err("GBNF grammar is missing required root rule".to_owned());
    }
    for reference in referenced {
        if !defined.contains(&reference) {
            return Err(format!(
                "GBNF grammar references undefined rule: {reference}"
            ));
        }
    }
    Ok(())
}

fn is_valid_gbnf_identifier(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_lowercase()
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn collect_gbnf_references(
    rhs: &str,
    referenced: &mut std::collections::BTreeSet<String>,
) -> Result<(), String> {
    let bytes = rhs.as_bytes();
    let mut index = 0_usize;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => {
                index = skip_gbnf_quoted_literal(bytes, index)?;
            }
            b'[' => {
                index = skip_gbnf_char_class(bytes, index)?;
            }
            b'{' => {
                index = skip_gbnf_quantifier(bytes, index)?;
            }
            byte if byte.is_ascii_lowercase() => {
                let start = index;
                index += 1;
                while index < bytes.len()
                    && (bytes[index].is_ascii_lowercase()
                        || bytes[index].is_ascii_digit()
                        || bytes[index] == b'-')
                {
                    index += 1;
                }
                referenced.insert(rhs[start..index].to_owned());
            }
            _ => {
                index += 1;
            }
        }
    }
    Ok(())
}

fn skip_gbnf_quoted_literal(bytes: &[u8], start: usize) -> Result<usize, String> {
    let mut index = start + 1;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index += 2;
            continue;
        }
        if bytes[index] == b'"' {
            return Ok(index + 1);
        }
        index += 1;
    }
    Err("unterminated string literal in GBNF grammar".to_owned())
}

fn skip_gbnf_char_class(bytes: &[u8], start: usize) -> Result<usize, String> {
    let mut index = start + 1;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index += 2;
            continue;
        }
        if bytes[index] == b']' {
            return Ok(index + 1);
        }
        index += 1;
    }
    Err("unterminated character class in GBNF grammar".to_owned())
}

fn skip_gbnf_quantifier(bytes: &[u8], start: usize) -> Result<usize, String> {
    let mut index = start + 1;
    while index < bytes.len() {
        if bytes[index] == b'}' {
            return Ok(index + 1);
        }
        index += 1;
    }
    Err("unterminated repetition quantifier in GBNF grammar".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_contract_generation_is_deterministic_and_digest_pinned() {
        let first = ExtractionContract::v1();
        let second = ExtractionContract::v1();
        assert_eq!(first, second);
        assert_eq!(first.contract_version, EXTRACTION_CONTRACT_VERSION);
        assert!(first.grammar_digest.starts_with("sha256:"));
        assert_eq!(first.grammar_digest.len(), 71);
        assert!(first.schema_digest.starts_with("sha256:"));
        assert_eq!(first.schema_digest.len(), 71);
        assert!(first.contract_digest.starts_with("sha256:"));
        assert_eq!(first.contract_digest.len(), 71);
        validate_gbnf_grammar(&first.gbnf_grammar).expect("valid llama.cpp GBNF grammar");
    }

    #[test]
    fn gbnf_grammar_forbids_markdown_fences_and_raw_span_offsets() {
        let contract = ExtractionContract::v1();
        assert!(!contract.gbnf_grammar.contains("```"));
        assert!(!contract.gbnf_grammar.contains("\\\"span\\\""));
        assert!(contract.gbnf_grammar.contains("\\\"quote\\\""));
        assert!(contract.gbnf_grammar.contains("\\\"context_before\\\""));
        assert!(contract.gbnf_grammar.contains("\\\"context_after\\\""));
        assert!(
            contract
                .gbnf_grammar
                .starts_with("root ::= ws \"{\" ws \"\\\"schema\\\"\"")
        );
    }

    #[test]
    fn json_schema_matches_contract_bounds_and_forbids_extra_properties() {
        let contract = ExtractionContract::v1();
        assert_eq!(
            contract.json_schema["additionalProperties"],
            serde_json::json!(false)
        );
        assert_eq!(
            contract.json_schema["properties"]["schema"]["const"],
            serde_json::json!(EXTRACTION_CONTRACT_VERSION)
        );
        assert_eq!(
            contract.json_schema["properties"]["assertions"]["maxItems"],
            serde_json::json!(DEFAULT_MAX_ASSERTIONS)
        );
        assert_eq!(
            contract.json_schema["properties"]["procedures"]["maxItems"],
            serde_json::json!(DEFAULT_MAX_PROCEDURES)
        );
        assert!(
            contract.json_schema["properties"]["assertions"]["items"]["properties"]
                .get("span")
                .is_none()
        );
    }

    #[test]
    fn custom_bounds_change_grammar_schema_and_digests() {
        let base = ExtractionContract::v1();
        let mut tighter = ContractBounds::v1_default();
        tighter.max_assertions = 4;
        tighter.max_quote_bytes = 128;
        let custom = ExtractionContract::v1_with_bounds(tighter).expect("valid tighter bounds");
        validate_gbnf_grammar(&custom.gbnf_grammar).expect("valid custom GBNF");
        assert_ne!(base.grammar_digest, custom.grammar_digest);
        assert_ne!(base.schema_digest, custom.schema_digest);
        assert_ne!(base.contract_digest, custom.contract_digest);
    }

    #[test]
    fn invalid_contract_bounds_are_refused() {
        let mut zero_items = ContractBounds::v1_default();
        zero_items.max_assertions = 0;
        assert!(ExtractionContract::v1_with_bounds(zero_items).is_err());

        let mut oversized_quote = ContractBounds::v1_default();
        oversized_quote.max_quote_bytes = HARD_MAX_FIELD_BYTES + 1;
        assert!(ExtractionContract::v1_with_bounds(oversized_quote).is_err());
    }

    #[test]
    fn wire_payload_rejects_raw_byte_span_injection() {
        let injected = serde_json::json!({
            "schema": EXTRACTION_CONTRACT_VERSION,
            "entities": [],
            "relations": [],
            "assertions": [{
                "item_id": "a1",
                "entity_handle": "entity-1",
                "predicate": "storage-engine",
                "value": "SQLite",
                "stance": "affirm",
                "quote": "SQLite",
                "span": {"start": 0, "end": 5}
            }],
            "preferences": [],
            "procedures": []
        });
        assert!(serde_json::from_value::<ModelExtractionPayload>(injected).is_err());
    }

    #[test]
    fn wire_payload_requires_all_top_level_contract_arrays_and_gbnf_enforces_nonempty_relation_object()
     {
        let missing_arrays = serde_json::json!({
            "schema": EXTRACTION_CONTRACT_VERSION,
            "assertions": []
        });
        assert!(serde_json::from_value::<ModelExtractionPayload>(missing_arrays).is_err());

        for omitted in [
            "entities",
            "relations",
            "assertions",
            "preferences",
            "procedures",
        ] {
            let mut complete = serde_json::json!({
                "schema": EXTRACTION_CONTRACT_VERSION,
                "entities": [],
                "relations": [],
                "assertions": [],
                "preferences": [],
                "procedures": []
            });
            complete.as_object_mut().expect("object").remove(omitted);
            assert!(serde_json::from_value::<ModelExtractionPayload>(complete).is_err());
        }

        let contract = ExtractionContract::v1();
        assert!(
            contract
                .gbnf_grammar
                .contains("\\\"object\\\"\" ws \":\" ws nonempty-value-string")
        );
        assert!(
            contract
                .gbnf_grammar
                .contains("\\\"preference\\\"\" ws \":\" ws nonempty-value-string")
        );
        assert!(contract.gbnf_grammar.contains(&format!(
            "nonempty-value-string ::= \"\\\"\" json-char{{1,{}}} \"\\\"\"",
            DEFAULT_MAX_VALUE_BYTES
        )));
    }
}
