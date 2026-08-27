# Crypto Intelligence Layer — Audit & Design Proposal

**Status:** IMPLEMENTED (v1 annotate-only) — crate `pqc-dump-crypto-intel`, API + Flow Inspector tab, flag `CRYPTO_INTELLIGENCE_ENABLED` (default ON)  
**Principle:** ADD, DON'T REPLACE  
**Date:** 2026-08-27  
**App version baseline:** 0.1.0

---

## 1. Existing architecture

```
NIC / PCAPNG
  → pqc-dump-capture (TShark -T ek / offline -r)
  → pqc-dump-parser (TsharkFrame → Flow + HandshakeEvent)
  → pqc-dump-core (algorithm + classify_engine + evidence)
  → pqc-dump-db (SQLite sessions.db — flows/handshakes as JSON)
  → pqc-dump-server (Axum REST + WebSocket)
  → apps/web (Live Capture, Sessions, Flow Inspector, PCAP/Encrypt Analyzer)
```

| Crate | Role |
|-------|------|
| `pqc-dump-core` | Algorithms, classification, evidence, CBOM, strength, key_trial, reports |
| `pqc-dump-parser` | EK parse, flow aggregation helpers |
| `pqc-dump-capture` | Live TShark + PCAP import |
| `pqc-dump-db` | SQLite persistence |
| `pqc-dump-server` | API |
| `apps/web` + `packages/shared` | UI + shared TS types |

---

## 2. Existing crypto pipeline

```
TsharkFrame (groups, ciphers, cleartext/encrypted hints)
  → Algorithm::from_detected / lookup
  → Evidence (key_share, cipher_suite, cleartext, heuristic)
  → CryptoProfile::classify_with_hints / decide_class
  → apply_primary_class (on upsert/decode)
  → Flow.crypto → UI / Encrypt Analyzer / Reports
```

**Primary class priority (code):**  
HYBRID → PQC → CLASSICAL → UNKNOWN (encrypted, no algs) → UNENCRYPTED → UNKNOWN  

**Rule already enforced:** ports alone do **not** invent Classical/PQC.

---

## 3. Existing classifier

- **File:** `crates/pqc-dump-core/src/classify_engine.rs`
- **APIs:** `decide_class`, `apply_primary_class`, `profile_from_parts`, `looks_encrypted`, `looks_plaintext`
- **Catalog:** `algorithm.rs` (classical / PQC / hybrid names + TLS cipher hex aliases)

**Must not replace.** Crypto Intelligence may only *suggest* / *enrich*; primary `Flow.crypto.class` stays owned by `classify_engine` unless a future, explicit, gated migration is approved.

---

## 4. Existing evidence system

- **File:** `crates/pqc-dump-core/src/evidence.rs`
- **Kinds:** Handshake, CipherSuite, KeyShare, Certificate, CleartextBanner, Heuristic, Plugin, Policy
- **Actually constructed today:** CleartextBanner, CipherSuite, KeyShare, Heuristic (`insufficient`), Plugin (HTTP cleartext plugin)
- **Handshake / Certificate / Policy:** defined but largely unused as constructors

Attached on `Flow.crypto.evidence`; Flow Inspector already has an Evidence tab.

---

## 5. Existing flow system

- Bidirectional key: `transport|endpoint_lo|endpoint_hi`
- Stable ID: `Uuid::new_v5(session_id, key)`
- Handshake peer inheritance for algorithm backfill (encrypted flows only)
- Storage: full `Flow` JSON in `flows` table; PCAPNG on disk

---

## 6. Proposed Crypto Intelligence Architecture

Additive layer **after** existing Flow/crypto is produced:

```
Existing Packet / Flow / Handshake / Evidence
        ↓
[Feature flag] CRYPTO_INTELLIGENCE_ENABLED
        ↓
Crypto Intelligence Engine (new crate or core submodule)
   ├── Protocol Intelligence
   ├── Handshake Intelligence (timeline/state machine)
   ├── Packet / Structure Analysis
   ├── Crypto Fingerprint Engine
   ├── Evidence Engine (extends, does not replace Evidence)
   ├── Knowledge Base (versioned, file + optional SQLite)
   ├── Confidence Engine (intel-specific; parallel to Confidence on Flow)
   └── Knowledge Enrichment (CANDIDATE → VALIDATED → VERIFIED)
        ↓
CryptoIntelligenceResult (NEW, optional attachment)
        ↓
API / Flow Inspector panel / Report appendix
```

**Critical:** If intel fails → existing pipeline still returns the same Flow/class as today.

---

## 7. Knowledge Base design

**Storage (proposed):**

1. **Seed KB (shipped):** JSON/YAML under `crates/pqc-dump-crypto-intel/knowledge/` (or `data/crypto-kb/`)
2. **Runtime KB (optional SQLite tables):** verified + candidate fingerprints under `PQC_DUMP_DATA`

**Entry fields:**

| Field | Purpose |
|-------|---------|
| id | Stable KB id (e.g. `alg-mlkem-768`) |
| name, aliases | Matching |
| category | symmetric / asymmetric / hash / mac / pqc / hybrid |
| family | kex / auth / bulk / hash / … |
| sizes | key, pubkey, ciphertext, signature, nonce, tag (optional) |
| protocol_context | TLS, QUIC, SSH, PQ-PTT, … |
| fingerprints | Linked fingerprint IDs |
| confidence_rules | Structured match rules |
| status | VERIFIED (seed) / CANDIDATE / VALIDATED |
| version, source, created_at | Traceability |

**Not** a pile of if/else for every algorithm — seed data + match engine.

---

## 8. Fingerprint Engine design

**Input:** protocol hint, handshake timeline, field lengths/positions, sequence, flow behavior, existing algorithms/evidence  

**Output:** `FingerprintMatch { id, candidates[], scores, evidence_refs[] }`

**Rules:**

- No algorithm claim from entropy alone
- Size matches (e.g. 32 / 1088) are **supporting** evidence only when protocol + handshake context agree
- Unknown patterns → `CF-#####` with status CANDIDATE, class UNKNOWN

---

## 9. Evidence Engine design

Extend/reuse `Evidence` + new `IntelEvidence` records that always include:

- algorithm/candidate (or UNKNOWN)
- category
- packet_number (when known)
- length / field name (when known)
- protocol context
- confidence
- provenance (`existing_parser` | `fingerprint` | `kb_match` | `enrichment`)

**NO EVIDENCE = NO CLAIM.**

---

## 10. Handshake Engine design

Additive state machine **on top of** existing `HandshakeEvent` list:

```
INITIAL → HELLO → PONG → HS1 → HS2 → ESTABLISHED → ENCRYPTED_DATA
```

(Protocol-specific maps: TLS ClientHello/ServerHello/…; PQ-PTT HS1/HS2; etc.)

**Output:** `HandshakeIntel { status: COMPLETE|PARTIAL|NONE, timeline[], encryption_state }`

Does not delete incomplete events.

---

## 11. Confidence Engine design

Parallel enum for intel results (map to UI HIGH/MEDIUM/LOW/UNKNOWN):

| Level | Criteria |
|-------|----------|
| HIGH | Protocol + handshake + structure + crypto evidence align |
| MEDIUM | Strong but incomplete |
| LOW | Weak indicators |
| UNKNOWN | Insufficient |

Store **reasons** as structured strings/fields.  
Does **not** overwrite `Flow.crypto.confidence` unless explicitly merged behind a future flag.

---

## 12. Knowledge Enrichment design

```
Observed unknown pattern
  → CANDIDATE (UNVERIFIED, LOW)
  → VALIDATED (consistent across N flows/sessions, no conflict with VERIFIED KB)
  → VERIFIED (threshold + optional operator confirm)
```

**Never** auto-promote guesses.  
No executable content in KB. Passive data/metadata only. PassivePassive analysis only.**

---

## 13. Files to CREATE (proposed)

| Path | Role |
|------|------|
| `crates/pqc-dump-crypto-intel/` (new crate) **or** `crates/pqc-dump-core/src/crypto_intel/` | Entire intel layer |
| `.../knowledge/*.json` | Seed algorithm + protocol KB |
| `.../fingerprint.rs` | Fingerprint matcher |
| `.../handshake_intel.rs` | Timeline / state |
| `.../evidence_intel.rs` | Evidence correlation |
| `.../confidence.rs` | Intel confidence |
| `.../enrichment.rs` | Candidate store |
| `.../models.rs` | DTOs (`CryptoIntelligenceResult`, …) |
| `apps/web/src/components/CryptoIntelligencePanel.tsx` | Optional Flow Inspector section |
| Tests under `crypto-intel` + regression fixtures |

Prefer **new crate** so core classifier stays untouched and intel can fail independently.

---

## 14. Existing files that MAY be touched (minimal)

| File | Change type | Why |
|------|-------------|-----|
| `Cargo.toml` (workspace) | Add member | Wire new crate |
| `pqc-dump-server/src/state.rs` | Optional hook after flow upsert | Async/sync call to intel; never change class on failure |
| `pqc-dump-server/src/routes.rs` | New endpoints only | e.g. `GET /api/flows/{id}/crypto-intel` |
| `pqc-dump-server/src/main.rs` | Read `CRYPTO_INTELLIGENCE_ENABLED` | Feature flag |
| `pqc-dump-db/src/lib.rs` | `CREATE TABLE IF NOT EXISTS` only | Optional candidate/verified fingerprints |
| `packages/shared/src/index.ts` | Additive types | FE contract |
| `apps/web/src/lib/api.ts` | New client method | Fetch intel |
| `apps/web/src/pages/SessionInspector.tsx` | Optional panel/tab | Display only |
| `apps/web/src/lib/flow-inspector-report.ts` | Optional appendix | Reports enhancement |

**Do not touch (unless later approved):** `classify_engine.rs` decision order, capture engine, parser EK core, Live Capture UI layout, View Filter logic, existing Encrypt Analyzer formulas.

---

## 15. Rationale for each change

| Change | Why |
|--------|-----|
| New crate/module | Isolation; rollback = disable flag / remove crate |
| Seed KB files | Learn once, reuse; no per-PCAP manual teaching |
| Fingerprint + evidence | Evidence-first identification beyond name matching |
| Handshake intel | Explain COMPLETE vs PARTIAL without inventing algs |
| Optional SQLite tables | Persist candidates/verified without rewriting `flows.json` |
| New API, not mutating `/api/flows` body | Preserve API contract for existing clients |
| Optional UI panel | Additive UX; old tabs unchanged |
| Feature flag | Safe default OFF or ON-with-no-op-on-error |

---

## 16. Risks

| Risk | Mitigation |
|------|------------|
| Double classification / conflicting badges | Intel never overwrites `Flow.crypto.class` in v1 |
| False positive KB pollution | Candidate ≠ Verified; thresholds + conflict checks |
| Live Capture latency | Run intel async after flow emit; timeout/skip |
| Schema breakage | Only `IF NOT EXISTS` tables; no required ALTER on flows |
| Shared type drift | New fields with `serde(default)` / optional JSON |
| Over-claiming decryption | Explicit `Decryption: NOT AVAILABLE` |

---

## 17. Regression test plan

**Before any merge:**

1. Capture existing golden outputs for: PCAP import class counts, sample flow classes, Live Capture start/stop, Session Detail, Flow Inspector tabs, Encrypt Analyzer.
2. Unit tests already in `classify_engine` must remain green.

**After additive implementation:**

| Test | Expect |
|------|--------|
| Live Capture start/stop | Unchanged |
| Gateway BPF / flows | Unchanged |
| PCAP import | Same primary class for known fixtures |
| Classification tests | Same |
| View Filter / Sessions / Reports API | Same |
| Flag OFF | Zero intel side effects |
| Flag ON + intel panic | Flow API still returns existing crypto |
| Unknown encrypted fixture | ENCRYPTED + Algorithm UNKNOWN, no false HYBRID/PQC |
| Known hybrid fixture | Class still HYBRID; intel may add Key Exchange detail |

---

## 18. Rollback plan

1. Set `CRYPTO_INTELLIGENCE_ENABLED=false` (or remove env / default false).
2. Stop calling intel from `state.rs` (one hook).
3. Hide FE panel (conditional render).
4. Drop optional tables only if needed: `DROP TABLE IF EXISTS crypto_intel_*` (data loss of candidates only).
5. Remove crate from workspace members if full revert required.

Existing sessions/flows/PCAPNG remain valid.

---

## Encryption / Decryption policy (confirmed)

| Capability | v1 |
|------------|----|
| Detect / Identify / Classify / Explain | Yes |
| Decrypt TLS/QUIC/SSH / invent session keys | **No** |
| Key trial synthetic keys | Existing only; not session recovery |

---

## Feature flag (proposed)

```
CRYPTO_INTELLIGENCE_ENABLED=true|false
```

Default for v1 ship: **`true`** (unset → on). Set `false` to disable instantly without code change.

---

## Phased implementation (only after approval)

| Phase | Scope |
|-------|--------|
| A | New crate + models + seed KB + flag + API stub returning empty/safe result |
| B | Fingerprint + evidence correlation on offline PCAP/session flows |
| C | Handshake timeline intel |
| D | Candidate enrichment store |
| E | Flow Inspector panel + report appendix |
| F | Async live enrichment (non-blocking) |

Each phase must keep existing green tests.

---

## Decision requested from product owner

Please confirm before any coding:

1. **New crate** `pqc-dump-crypto-intel` vs submodule under `pqc-dump-core`?
2. Default flag **OFF** or **ON** for first ship?
3. May intel **annotate only** (v1), or also **optionally refine** `Flow.crypto` when confidence HIGH and no conflict?
4. Persist candidates in SQLite now, or file-only in phase A–C?

---

*End of proposal. No application code was modified for this deliverable.*
