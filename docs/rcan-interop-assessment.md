# RCAN capability wire interoperability assessment (`mneme-core#73`)

**Decision: BRIDGE.** Keep `mneme-sync::capability` and the Lean-verified
`mneme_kernel::capability` kernel as the sole security authority, and ship a
strict, versioned, fail-closed RCAN-shaped wire bridge codec
(`mneme.rcan-bridge/v1`) in
[`crates/mneme-sync/src/capability/rcanbridge.rs`](../crates/mneme-sync/src/capability/rcanbridge.rs).
Replacing Mneme's convergent capability core with `n0-computer/rcan` (`0.4.1`)
would drop offline CRDT revocation dominance, mandatory finite expiry and
clock-skew bounds, fixed per-link depth budgets, and Lean-proved kernel
attenuation invariants, while importing a pre-1.0 binary wire format and
external dependency surface. The bridge preserves zero new dependencies,
`#![forbid(unsafe_code)]`, and full offline verifiability, and defines explicit
re-opening criteria for `n0-computer/rcan >= 1.0`.

## Current authoritative core

Mneme's capability system splits cryptographic envelope handling from formally
verified policy rules:

- **Imperative shell** ([`crates/mneme-sync/src/capability/mod.rs`](../crates/mneme-sync/src/capability/mod.rs)):
  Ed25519-signed delegation chains (`CapabilityToken`, `CapabilityLink`) bound
  to Iroh NodeIds (`iroh::EndpointId`), signed revocation tombstones
  (`RevocationTombstone`) in a bounded G-Set CRDT (`RevocationSet`), bounded
  live lease caches (`SharedCapabilityLeases`), and fail-closed offline
  verification (`verify_capability`).
- **Verified kernel** ([`crates/mneme-kernel/src/capability.rs`](../crates/mneme-kernel/src/capability.rs))
  and **Lean 4 proofs** ([`proofs/kernel/MnemeKernelProofs/Capability.lean`](../proofs/kernel/MnemeKernelProofs/Capability.lean)):
  Aeneas-translated pure functions (`authority_attenuates`, `scope_subset`,
  `attenuation_valid`, `is_revoked`, `merge_revocation_state`,
  `is_revoked_in_merge`) with machine-checked theorems establishing transitive
  non-escalation across arbitrary valid chains (`chain_non_escalation`) and
  G-Set revocation ACI semilattice laws plus monotonicity/dominance
  (`merge_revocation_state_comm`, `merge_revocation_state_assoc`,
  `merge_revocation_state_idem`, `merge_revocation_state_dominance`,
  `is_revoked_monotone`, `is_revoked_in_merge_monotone`).
- **Property and integration checks**:
  [`crates/mneme-sync/tests/rbsr_concap_proptest.rs`](../crates/mneme-sync/tests/rbsr_concap_proptest.rs)
  and [`crates/mneme-sync/tests/sync.rs`](../crates/mneme-sync/tests/sync.rs)
  exercise ACI convergence, attenuation non-escalation, and revocation
  dominance across live sync nodes.

## Point-by-point comparison against `n0-computer/rcan` `0.4.1`

`n0-computer/rcan` (`0.4.1`) is Iroh's lightweight Rust capability-token crate
providing `Rcan<C>`, `RcanBuilder`, `Payload<C>`, `Authorizer`, the
`Capability` trait, `CapabilityOrigin` / `Origin`, `Expires` (`Never` |
`At(u64)`), domain separation tag `DST`, and `VERSION`, serialized via
`postcard` (`^1.1.1`) and signed with `ed25519-dalek`.

| Invariant | `mneme-sync::capability` + `mneme_kernel::capability` | `n0-computer/rcan` (`0.4.1`) | Gap / risk if replaced |
|---|---|---|---|
| **1. Offline CRDT revocation tombstones** | `RevocationSet` G-Set CRDT (`MAX_REVOCATION_TOMBSTONES = 4096`, `MAX_REVOCATION_SET_BYTES = 2 MiB`, `MAX_REVOCATIONS_PER_PAGE = 256`, `MAX_REVOCATION_REASON_BYTES = 256`), domain-separated Ed25519-signed `RevocationTombstone`, causal ancestor-issuer authorization (`check_causal_revocations`), Lean-verified G-Set ACI + `Revoked` dominance. | No revocation CRDT, no signed tombstone wire format, no causal ancestor-issuer revocation check, no bounded paginated revocation sync. Relies on token expiration or external caller state. | Drops offline revocation convergence or requires maintaining an out-of-band revocation layer outside `rcan`'s verification boundary. |
| **2. Bounded delegation depth & clock-skew bounds** | `MAX_DELEGATION_DEPTH = 8`, strictly decreasing per-link `remaining_depth: u8` (`child.remaining_depth < parent.remaining_depth`), mandatory finite validity window (`expires_at_secs > issued_at_secs`), forward clock-skew cap `MAX_CLOCK_SKEW_SECS = 300` (`issued_at_secs <= now_secs + 300`), monotonic expiry (`child.expires_at_secs <= parent.expires_at_secs`). | `Expires::Never` allows non-expiring tokens; no built-in `issued_at_secs`/`nbf` forward clock-skew bound; no mandatory strictly-decrementing per-link delegation depth budget capped at 8. | Non-expiring tokens, future-dated skew bypasses, and unbounded delegation chains would have to be re-enforced externally. |
| **3. Vault + scope attenuation** | Immutable per-chain `vault_id` (checked via `digest_eq` in kernel), closed ordered lattice `CapabilityAuthority` (`ReadOnly < SyncPull < SyncPush`), closed `CapabilityScope` (`Wildcard` `scope:*` or non-empty `BTreeSet<String>` of validated `class:local` `ScopeId`s; `Explicit` can never widen back to `Wildcard`), chain continuity (`child.parent_id == Some(parent.token_id)` and `child.issuer == parent.subject`), presenter match (`leaf.subject == presenter`). | Generic `Rcan<C>` delegates attenuation rules to caller-implemented `Capability` trait methods; no closed vault/scope/authority lattice built in. | Unverified trait implementations or loose RCAN wildcard mappings risk silent cross-vault or cross-scope privilege escalation. |
| **4. Canonical encoding, safety, and formal proofs** | Deterministic domain-separated length-prefixed binary signing payloads (`mneme.sync.cap.link.v1\0`, `mneme.sync.cap.revocation.v1\0`), `#[serde(deny_unknown_fields)]`, bounded size (`MAX_CAPABILITY_BYTES = 64 KiB`), workspace `#![forbid(unsafe_code)]`, locked offline zero-new-dep build, Aeneas + Lean 4 proofs over `mneme_kernel::capability`. | Pre-1.0 (`0.4.1`) `postcard` binary encoding and external `ed25519-dalek` dependency surface; no Aeneas/Lean proof binding; wire format not yet frozen at `1.0`. | Widens trusted computing base, breaks Lean proof coverage of attenuation/revocation, and exposes Mneme to pre-1.0 wire churn. |

### 1. Offline CRDT revocation tombstones

Mneme sync operates offline-first across intermittently connected peers. When a
root or intermediate delegator compromises or withdraws a grant, a signed
`RevocationTombstone` propagates over `SyncRevocations` and joins into each
peer's `RevocationSet`. Because `RevocationSet` is a bounded G-Set CRDT whose
decision predicate (`mneme_kernel::capability::is_revoked_in_merge`) is proved
commutative, associative, idempotent, and monotone in Lean, any replica that
observes an authorized ancestor's tombstone permanently rejects the chain
regardless of message order, and unauthorized third-party tombstones cannot
deny service (`check_causal_revocations`). `rcan 0.4.1` provides no revocation
primitive; relying on `Expires::At` alone cannot revoke a compromised grant
before its TTL expires.

### 2. Bounded delegation depth and clock-skew bounds

Every Mneme `CapabilityLink` carries both `issued_at_secs` and
`expires_at_secs` with `expires_at_secs > issued_at_secs` (forbidding immortal
tokens) and rejects links issued more than `MAX_CLOCK_SKEW_SECS` (300 s) ahead
of the verifier's clock. Delegation depth is bounded twice: globally by
`MAX_DELEGATION_DEPTH` (8 links) and locally by each link's strictly decreasing
`remaining_depth` field so an issuer can cap downstream re-delegation to `0`
(non-delegable leaf) or any smaller budget. `rcan 0.4.1` exposes
`Expires::Never` and omits mandatory `nbf`/skew and per-link depth budgets.

### 3. Vault and scope attenuation

Mneme capabilities govern multi-vault, multi-scope knowledge stores where
crossing a vault or scope boundary is a tenancy violation. `attenuation_valid`
checks six invariants on every hop: identical `vault_id` digest, non-escalating
`Authority` (`ReadOnly < SyncPull < SyncPush`), non-escalating `ScopeMode` and
scope-digest subset (`scope_subset`), monotonic expiration, strictly decreasing
`remaining_depth`, and bounded `depth <= max_depth`. `rcan 0.4.1` leaves
capability semantics to a user-provided `Capability` trait without formal
verification, making it unsuitable as the policy authority for Mneme tenancy.

### 4. Deterministic canonical encoding, `#![forbid(unsafe_code)]`, and kernel proofs

Mneme signs exact length-prefixed binary bytes with explicit null-terminated
domain tags (`mneme.sync.cap.link.v1\0` and `mneme.sync.cap.revocation.v1\0`)
using the node's Iroh Ed25519 keypair, rejects unknown JSON fields via
`#[serde(deny_unknown_fields)]`, bounds token documents to 64 KiB, enforces
`#![forbid(unsafe_code)]` across the workspace, and ties policy enforcement
directly to `mneme_kernel::capability` theorems in
[`proofs/kernel/MnemeKernelProofs/Capability.lean`](../proofs/kernel/MnemeKernelProofs/Capability.lean).
Adopting pre-1.0 `rcan 0.4.1` as the native format would bypass those proofs
and introduce external wire instability before `1.0`.

## Architectural decision: versioned fail-closed bridge (`mneme.rcan-bridge/v1`)

Mneme keeps `CapabilityToken`, `RevocationSet`, and `verify_capability`
authoritative and adds a strict wire bridge in
[`crates/mneme-sync/src/capability/rcanbridge.rs`](../crates/mneme-sync/src/capability/rcanbridge.rs):

- **Format version and bounds**: `RCAN_BRIDGE_FORMAT_VERSION = "mneme.rcan-bridge/v1"`,
  `MAX_RCAN_BRIDGE_ENVELOPE_BYTES = 128 KiB`, `MAX_RCAN_BRIDGE_ABILITIES = 256`,
  and `#[serde(deny_unknown_fields)]` on every wire type.
- **Closed ability & URI grammar (`RcanBridgeAbility`)**:
  - `sub`: `mneme:vault/<vault-hex>` (canonical lowercase hex encoding of
    `vault_id` UTF-8 bytes, unambiguous under arbitrary vault names).
  - `resource`: `mneme:vault/<vault-hex>/scope/<scope-id>` for explicit
    `class:local` scopes, or `mneme:vault/<vault-hex>/scope/all` for
    vault-bound `CapabilityScope::Wildcard`.
  - `ability`: strictly one of `mneme/read-only`, `mneme/sync-pull`, or
    `mneme/sync-push`. Any `*` wildcard (`*`, `mneme/*`, `mneme:vault/*`,
    `scope/*`), unknown ability, mixed authority, duplicate/unsorted entry, or
    mixed `all` + explicit scope fails closed.
- **Envelope and cryptographic binding (`RcanBridgeEnvelope`)**:
  - Carries leaf RCAN claims (`iss`, `aud`, `sub`, `nbf`, `exp`, `abilities`,
    `remaining_depth`, `token_id`, `parent_id`, `signature`), full ancestor
    delegation chain (`proofs: Vec<RcanBridgeProofLink>`), domain-separated
    BLAKE3 `token_digest` over every link's canonical signed bytes and Ed25519
    signature, and the canonical signed `mneme_token: CapabilityToken`.
  - **Fail-closed non-escalation invariant**: `decode_rcan_bridge_token` never
    trusts RCAN envelope claims over the signed payload. It verifies the bridge
    version, byte/count bounds, strict ability grammar, `token_digest`, and
    exact field-by-field equality between every `RcanBridgeEnvelope` / `proofs`
    field and the deterministic projection of `mneme_token`.
  - `decode_and_verify_rcan_bridge` then executes `verify_capability` on the
    decoded `CapabilityToken`, enforcing Ed25519 signatures,
    `mneme_kernel::capability::attenuation_valid`, `MAX_DELEGATION_DEPTH`,
    `MAX_CLOCK_SKEW_SECS`, `RevocationSet` G-Set tombstone dominance,
    presenter match, and vault/scope/authority containment.
- **Verification suite**:
  [`crates/mneme-sync/tests/rcan_bridge.rs`](../crates/mneme-sync/tests/rcan_bridge.rs)
  pins down single-hop and multi-hop round-trips plus negative security tests
  for every tampered envelope field, wildcard/unknown abilities, unsupported
  version, oversized envelopes, root/intermediate G-Set revocation dominance,
  signed privilege escalation and depth violations, cross-vault/cross-scope
  refusal, expiry, and clock-skew bounds.

## Upgrade criteria for `n0-computer/rcan >= 1.0`

Re-evaluate native `rcan` wire adoption (either as an additional wire codec or
a deeper integration) only when **all** of the following hold:

1. **Stable `>= 1.0` wire specification**: `n0-computer/rcan` publishes `>= 1.0`
   with a frozen, versioned canonical binary specification and documented
   compatibility guarantees.
2. **Mandatory temporal and depth bounds**: `rcan` supports forbidding
   non-expiring tokens (`Expires::Never`), enforcing `nbf` / forward clock-skew
   bounds (`<= MAX_CLOCK_SKEW_SECS`), and bounding per-link delegation depth
   (`<= MAX_DELEGATION_DEPTH`) without caller-side escape hatches.
3. **Composable offline revocation**: `rcan` specifies (or cleanly composes
   with) signed causal revocation tombstones that preserve G-Set CRDT ACI
   convergence and bounded storage (`MAX_REVOCATION_TOMBSTONES`).
4. **TCB and formal-verification preservation**: Any integration stays under
   `#![forbid(unsafe_code)]` (or an audited zero-unsafe core), preserves
   locked/offline builds, and continues routing all attenuation and revocation
   decisions through the Lean-verified `mneme_kernel::capability` laws.
5. **Concrete peer interoperability requirement**: External Iroh/RCAN peers
   require native `Rcan<C>` frames on the wire that cannot be served by a
   versioned bridge envelope (`mneme.rcan-bridge/v1`).
