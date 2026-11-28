# PR-07 contracts — AI Parser & Entity Extraction

**Authoritative references:** `docs/contracts/pr-02-data-model.md` (schema §3.3 `llm_runs`, §3.8 `entities`, §3.11 `findings`, §5.1 `raw_documents`, §1 database conventions), `docs/runbook.md` §6.12, `packages/shared/schemas/` (`Role`, `LLMTaskType`, `LLMProvider`, `Effort` enums mirrored as `varchar` CHECKs). Implementers of `apps/worker/sentinelforge_worker/parser/` (`chunker.py`, `deterministic.py`, `extractor.py`, `schemas.py`, `span_verifier.py`, `store.py`), `apps/api/sentinelforge_api/parser/` (FastAPI routes), `packages/shared-ts/src/index.ts`, and `apps/web/src/app/api/parser/*` (Next.js proxy routes) adhere to this document.

PR-07 adds: normalized-text chunking (`chunker.py`: `chunk_document` with exact global char offsets, overlap, and hard chunk cap; `merge_extracted_records`), LLM extraction (`extractor.py`: `DocumentParser` through `LLMRouter` with `Role.CORPUS_ANALYST`, `LLMTaskType.EXTRACTION`, Draft 2020-12 `PARSER_RESPONSE_SCHEMA`, per-chunk SHA-256 document boundary prompt-injection hardening, and case-insensitive combo password drop/scrubbing) with a deterministic fallback (`deterministic.py`: combo lists with password isolation, emails, domains, IPs, E.164 phones, hashes, stealer/paste classification), zero-trust span verification & grounding (`span_verifier.py`: `verify_and_ground_span` against `normalized_text` and `normalize_entity_value` mirroring `sf_normalized_value_valid`), entity upsert + idempotent findings insert with `ON CONFLICT (tenant_id, fingerprint) DO NOTHING` + `llm_runs` audit (`store.py`: `PostgresParserStore` / `InMemoryParserStore`), Celery task `sentinelforge.parse_document`, the 5 `/api/v1/parser/*` API endpoints, 5 Next.js same-origin proxy routes, and the live `/modules/darkweb` Evidence Viewer workspace. It ships **no** changes to the PR-02 schema; all invariants are enforced by existing `raw_documents` / `entities` / `findings` / `llm_runs` checks plus the `sf_normalized_value_valid`, `sf_evidence_spans_valid`, and `sf_check_span_documents` functions. Model IDs are opaque (ADR-001 §4.2), never hardcoded.

## 0. Scope and invariant summary

PR-07 modifies no table, column, constraint name or migration number. Everything below is enforced by `pr-02-data-model.md` (PR-02 revisions `0001`–`0008`) and the verbatim check constraints:

| Constraint | Meaning |
|---|---|
| `sf_normalized_value_valid(kind, value)` | `value` is lowercased, trimmed, 1–1024 chars, and kind-valid: `email` / `domain` / `username` / `phone` (`^\+[1-9][0-9]{6,14}$`) / `ip` / `hash` (32/40/64/128 hex) / `keyword` |
| `sf_evidence_spans_valid(spans, min_items)` | `spans` is a JSON array of objects with exactly `{document_id, end_char, excerpt_sha256, start_char}`; `end_char > start_char`; `excerpt_sha256` is 64-hex |
| `sf_check_span_documents()` | each cited `document_id` exists, belongs to the same tenant, and carries text (`normalized_text_sha256 IS NOT NULL`); checked at commit |
| `ck_findings_risk_breakdown` | `risk_breakdown` is a non-empty JSON object |
| `ck_findings_anchor` | `breach_exposure` requires `breach_event_id`; any other `finding_type` requires `raw_document_id` |
| `ck_llm_runs_status_consistent` | `status = 'succeeded'` requires `response_sha256` set and no `error_detail`; every other status has `error_detail` |
| `ck_llm_runs_role` / `ck_llm_runs_task_type` | role `corpus_analyst`, task_type `extraction` are valid members |

Database convention reminders (PR-02 §1): every table is tenant-scoped (`tenant_id` NOT NULL, no default, no `tenants` table); composite FKs are `(tenant_id, fk) REFERENCES parent(tenant_id, id)`; enums are `varchar` with named `CHECK`; floats reject `NaN` via range checks; tenant scoping is resolved server-side (`DEV_TENANT_ID` until PR-13 auth/RBAC), never from client input.

## 1. Architecture overview

The parser pipeline is one unidirectional pass per document; the LLM proposes entities/spans and never writes to the database. Code verifies every span, computes all scores (`score_record`), scrubs secrets, and enforces every gate.

```
raw_documents (normalized_text_sha256 set, text-bearing; full text from MinIO or text_excerpt fallback)
      │
      ▼
chunk_document (chunker.py)
│  oversized chunking: exact global char offsets (start_char/end_char
│  into normalized_text), PARSER_CHUNK_OVERLAP_CHARS overlap between
│  adjacent chunks, hard cap PARSER_MAX_CHUNKS_PER_DOC; remainder
│  truncated and chunks_truncated=True recorded in task summary
│
▼
DocumentParser / LLMRouter (extractor.py — Role.CORPUS_ANALYST, LLMTaskType.EXTRACTION)
│  Draft 2020-12 PARSER_RESPONSE_SCHEMA; document text wrapped in
│  per-chunk SHA-256 boundary markers (never inline in system prompt);
│  prompt-injection hardened; max_tokens=4096; unconfigured provider,
│  budget_exceeded, or schema failure degrades chunk-by-chunk to
│  DeterministicExtractor; missed combo credentials added (hybrid mode)
▼
DeterministicExtractor (deterministic.py)
│  combo lists (password half isolated via offsets only, never persisted;
│  combo_secrets + case-insensitive drop & scrub_secrets protect LLM output),
│  emails, domains, IPs, E.164 phones, hashes, stealer/paste classification
│
▼
verify_and_ground_span & normalize_entity_value (span_verifier.py)
│  zero-trust: start_char/end_char within normalized_text bounds AND
│  excerpt_sha256 == sha256(normalized_text[start:end].encode());
│  entity value normalized to mirror sf_normalized_value_valid and
│  checked against combo secrets (case-insensitive drop); any failing
│  record or span is dropped, never stored
│
▼
merge_extracted_records (chunker.py)
│  dedupe within the document by (finding_type, entity_type, entity_value);
│  merge unique verified spans, data classes, and max confidence/risk
│
▼
PostgresParserStore (store.py)
│  entities upsert ON CONFLICT (tenant_id, entity_type,
│  normalized_value) DO UPDATE SET last_seen_at = greatest(...)
│  findings insert ON CONFLICT (tenant_id, fingerprint) DO NOTHING
│  (fingerprint = SHA-256 of finding_type|entity_id|breach_event_id|
│  raw_document_id, ids canonical lowercase or "" when NULL)
│  one llm_runs row per LLMRouter.complete() call (append-only)
```

### 1.1 Chunking (`chunker.py`)

Input: a `raw_documents` row whose `normalized_text_sha256 IS NOT NULL`. `PostgresParserStore.load_document` reads the archived normalized text from MinIO (verifying its SHA-256 against `normalized_text_sha256`), falling back to `raw_documents.text_excerpt` when MinIO is unconfigured.

- Chunks carry **exact global char offsets** into `normalized_text` (`start_char`, `end_char`), not offsets relative to the chunk.
- Adjacent chunks overlap by `PARSER_CHUNK_OVERLAP_CHARS` characters (default `500`, must be `< PARSER_CHUNK_MAX_CHARS`) so an entity spanning a chunk boundary is not split.
- Chunk size cap `PARSER_CHUNK_MAX_CHARS` (default `12000`); hard document cap `PARSER_MAX_CHUNKS_PER_DOC` chunks (default `32`). When exceeded the tail is truncated and `chunks_truncated: true` is returned in the task summary.
- Non-text captures (`normalized_text_sha256 IS NULL`) are rejected by `POST /api/v1/parser/parse` with `422` and return `status: "not_found"` in `sentinelforge.parse_document`.

### 1.2 LLM extraction (`extractor.py`)

Role `corpus_analyst`, task_type `extraction`, provider/model/effort bound by role config. The response is parsed against the Draft 2020-12 `PARSER_RESPONSE_SCHEMA` (`records[]` containing `finding_type`, `entity_type`, `entity_value`, `title`, `summary`, `data_classes`, `confidence`, `evidence_quotes[]`).

Prompt-injection & credential hardening:
- Document text is treated as untrusted data; it is wrapped in per-chunk SHA-256 boundary lines (`-----BEGIN DOCUMENT <sha24>-----` / `-----END DOCUMENT <sha24>-----`) in the user message and is never placed in the system instruction.
- System and user message roles are kept separate; `PARSER_RESPONSE_SCHEMA` rejects extra fields (`additionalProperties: false`).
- Every LLM-proposed `entity_value` is checked case-insensitively against detected combo-list passwords (`any(secret.lower() in value for secret in secrets)`) and dropped if it matches; `title` and `summary` are scrubbed case-insensitively (`re.sub(..., flags=re.IGNORECASE)` in `scrub_secrets`) so combo passwords never leak even in mixed case.
- Severity and `risk_score` are always computed deterministically by `score_record`, never trusted from model output.
- `prompt_sha256` / `response_sha256` are recorded in `llm_runs`; prompts and responses are not stored in Postgres (ADR-001 §4.2).

### 1.3 Deterministic fallback (`deterministic.py`)

Used when `force_deterministic=True`, no LLM provider is configured, `LLMRouter` returns `budget_exceeded` / provider failure, or a chunk response fails schema validation. Also augments LLM chunks with any missed combo-credential emails (`extraction_mode = "hybrid"`):

- **Combo lists** (`email:password` / `email;password` / `email|password` lines): only the email span is grounded; the **password half is isolated via offsets and never persisted** — it contributes only to the `Passwords` data class / `paste_leak` or `stealer_log` classification signal, and its value is used exclusively in-memory to drop/scrub password leaks from LLM output (case-insensitively).
- **Emails**, **Domains** (filtering common web noise domains and file extensions), **IPs** (IPv4 dotted quad or IPv6 compressed lowercase via `ipaddress.ip_address(v).compressed`), **E.164 phones** (`^\+[1-9][0-9]{6,14}$`), and **Hashes** (MD5/SHA-1/SHA-256/SHA-512 lowercase hex `32|40|64|128`, requiring at least one digit).
- **Stealer/paste classification**: stealer markers (`redline`, `raccoon`, `lumma`, `vidar`, `infostealer`, `stealer log`, `passwords.txt`) map to `stealer_log`; paste/dump markers and combo lines map to `paste_leak`; other documents map to `darkweb_mention`; never `breach_exposure` (which requires `breach_event_id`).

### 1.4 Span verification & grounding (`span_verifier.py`)

Zero-trust, executed before every write:

- `0 <= start_char < end_char <= len(normalized_text)` (bounds check against the archived text).
- `excerpt_sha256 == sha256(normalized_text[start_char:end_char].encode("utf-8"))`.
- For LLM quotes, `_mentions(entity_type, value, excerpt)` additionally confirms the grounded quote actually names the claimed entity.
- Any span or record that fails is **dropped** (counted in `dropped_unverified_records`); hallucinated spans never reach the database. `ck_findings_evidence_spans` (shape via `sf_evidence_spans_valid`, min 1) and `sf_check_span_documents` (document exists, same tenant, carries text, checked at commit) enforce this at the database layer.

### 1.5 Entity normalization (`span_verifier.py`)

`normalize_entity_value` mirrors `sf_normalized_value_valid` exactly (lowercased, trimmed, 1–1024 chars, kind-regex). Kinds: `email`, `domain`, `username`, `phone`, `ip`, `hash`, `keyword`. Values failing normalization are dropped before upsert.

### 1.6 Merge & store (`chunker.py`, `store.py`)

- Within one document, `merge_extracted_records` dedupes by `(finding_type, entity_type, entity_value)`, merging unique verified spans, data classes, and max confidence/risk.
- **Entities upsert:** `ON CONFLICT (tenant_id, entity_type, normalized_value) DO UPDATE SET last_seen_at = greatest(entities.last_seen_at, excluded.last_seen_at)`. `ck_entities_normalized_value` enforces `sf_normalized_value_valid`.
- **Findings insert:** `ON CONFLICT (tenant_id, fingerprint) DO NOTHING`; Celery retries and manual re-parses are therefore idempotent no-ops for existing findings. `ck_findings_evidence_spans` requires ≥ 1 verified span; `ck_findings_anchor` anchors the finding; `fk_findings_tenant_id_llm_run_id_llm_runs` cites the audit run.
- **`llm_runs` audit:** one append-only row per `LLMRouter.complete()` call (`trg_llm_runs_append_only` forbids UPDATE/DELETE/TRUNCATE); `ck_llm_runs_status_consistent` binds `status` to `response_sha256` / `error_detail`.

## 2. API wire schemas

All 5 parser API paths live under `/api/v1/parser` (`apps/api/sentinelforge_api/parser/router.py` & `schemas.py`), mirrored 1:1 by TypeScript interfaces and runtime guards in `packages/shared-ts/src/index.ts`. Tenant scoping is resolved server-side (`DEV_TENANT_ID` until PR-13 auth/RBAC). All timestamps are RFC 3339 UTC (`AwareDatetime`). UUIDs are lowercase canonical form.

### 2.1 `GET /api/v1/parser/documents` — document index

Query params: `source_id` (optional UUID string; invalid UUID yields `{total: 0, items: []}`), `limit` (int `1..200`, default `50`), `offset` (int `>= 0`, default `0`).

Response (200): `RawDocumentListResponse` `{ "total": int, "items": RawDocumentSummary[] }`, where each `RawDocumentSummary` contains:

| Field | Type | Notes |
|---|---|---|
| `id` | UUID string | document primary key |
| `source_id` | UUID string \| null | owning source, if any |
| `crawl_job_id` | UUID string \| null | originating crawl job, if any |
| `content_sha256` | string | 64-hex, content digest |
| `content_type` | string | `text/html`, `text/plain`, `application/json`, … |
| `byte_size` | integer | `>= 0` |
| `has_normalized_text` | boolean | `true` iff `normalized_text_sha256 IS NOT NULL` |
| `text_excerpt_preview` | string \| null | first 280 chars of `text_excerpt`, or null |
| `finding_count` | integer | count of findings anchored to this document |
| `captured_at` | timestamp | RFC 3339 UTC |
| `created_at` | timestamp | RFC 3339 UTC |

### 2.2 `GET /api/v1/parser/documents/{document_id}` — document detail + extracted findings

Path param: `document_id` (UUID). `404` when not found, invalid UUID, or not in the caller's tenant.

Response (200): `RawDocumentDetailResponse`:

| Field | Type | Notes |
|---|---|---|
| `id` | UUID string | document primary key |
| `source_id` | UUID string \| null | owning source |
| `crawl_job_id` | UUID string \| null | originating crawl job |
| `content_sha256` | string | 64-hex, content digest |
| `content_type` | string | MIME type |
| `byte_size` | integer | `>= 0` |
| `normalized_text_sha256` | string \| null | 64-hex; null for non-text captures |
| `text_excerpt` | string \| null | bounded excerpt (≤ 4096 chars); full MinIO `normalized_text` is **never** returned |
| `metadata_json` | object | document metadata |
| `captured_at` | timestamp | RFC 3339 UTC |
| `created_at` | timestamp | RFC 3339 UTC |
| `findings` | `ExtractedFindingResponse[]` | findings anchored to this document (`raw_document_id`), ordered by `risk_score DESC, discovered_at DESC` |

### 2.3 `GET /api/v1/parser/findings` — findings index

Query params: `finding_type` (optional: `breach_exposure`, `darkweb_mention`, `paste_leak`, `stealer_log`; when omitted, defaults to document-anchored findings `raw_document_id IS NOT NULL`), `severity` (optional: `info`, `low`, `medium`, `high`, `critical`), `status` (optional: `open`, `triaged`, `resolved`, `false_positive`), `document_id` (optional UUID string), `min_confidence` (optional float `0.0..1.0`), `limit` (int `1..200`, default `50`), `offset` (int `>= 0`, default `0`).

Response (200): `ExtractedFindingListResponse` `{ "total": int, "items": ExtractedFindingResponse[] }`, where each `ExtractedFindingResponse` (`ExtractedFindingRecord` in TS) contains:

| Field | Type | Notes |
|---|---|---|
| `id` | UUID string | finding primary key |
| `finding_type` | `FindingType` | `breach_exposure`, `darkweb_mention`, `paste_leak`, `stealer_log` |
| `title` | string | ≤ 512, non-blank, secret-scrubbed |
| `summary` | string | ≤ 16384, non-blank, secret-scrubbed |
| `severity` | `Severity` | `critical`, `high`, `medium`, `low`, `info` |
| `risk_score` | float | `0..100` |
| `risk_breakdown` | object | non-empty scorer input → contribution map |
| `confidence` | float | `0..1` |
| `entity_id` | UUID string \| null | linked entity |
| `entity_type` | `EntityType` \| null | joined from `entities` |
| `entity_value` | string \| null | `entities.canonical_value`, joined from `entities` |
| `raw_document_id` | UUID string \| null | anchored raw document |
| `evidence_spans` | `EvidenceSpan[]` | ≥ 1 verified span: `{document_id, start_char, end_char, excerpt_sha256}` |
| `llm_run_id` | UUID string \| null | audit provenance |
| `status` | `FindingStatus` | `open`, `triaged`, `resolved`, `false_positive` |
| `discovered_at` | timestamp | RFC 3339 UTC |
| `created_at` | timestamp | RFC 3339 UTC |

### 2.4 `POST /api/v1/parser/parse` — trigger a parse run [202]

Body (`ParseDocumentRequest`): `{ "document_id": UUID, "force_deterministic": boolean (default false) }`.

Enqueues the Celery task `sentinelforge.parse_document` with JSON-only kwargs `{ "tenant_id": tenant_id, "document_id": document_id, "force_deterministic": force_deterministic }` and writes an `audit_log` row `parser.parse_triggered`.

Response (202): `ParseTriggerResponse` `{ "task_id": string | null, "document_id": UUID, "status": "queued" | "unavailable", "tenant_id": UUID, "detail": string | null }`. When Celery is unconfigured or unreachable, `status: "unavailable"` and `task_id: null`.

- `422` when the document has no normalized text (`normalized_text_sha256 IS NULL`).
- `404` when the document is not found, invalid UUID, or not in the caller's tenant.
- Re-parsing an already-parsed document is idempotent (`ON CONFLICT (tenant_id, fingerprint) DO NOTHING`).

### 2.5 `GET /api/v1/parser/runs` — LLM extraction audit

Query params: `limit` (int `1..200`, default `25`), `offset` (int `>= 0`, default `0`).

Response (200): `ParserRunListResponse` `{ "total": int, "items": ParserRunResponse[] }`, where each `ParserRunResponse` (`ParserRunRecord` in TS) contains:

| Field | Type | Notes |
|---|---|---|
| `id` | UUID string | `llm_runs` primary key |
| `role` | `Role` | `corpus_analyst` |
| `task_type` | `LLMTaskType` | `extraction` |
| `provider` | `LLMProvider` | LLM provider |
| `model` | string | opaque, ≤ 256, never hardcoded |
| `effort` | `Effort` | `low`, `medium`, `high` |
| `prompt_tokens` | integer | `>= 0` |
| `completion_tokens` | integer | `>= 0` |
| `estimated_cost_usd` | float | `>= 0` |
| `latency_ms` | float | `>= 0` |
| `attempts` | integer | `>= 0` |
| `fallback_depth` | integer | `>= 0` |
| `status` | string | `succeeded`, `failed`, `budget_exceeded` |
| `error_detail` | string \| null | set unless `succeeded`, ≤ 2000 |
| `created_at` | timestamp | RFC 3339 UTC |

### 2.6 Next.js same-origin proxy routes

Five routes under `apps/web/src/app/api/parser/`:
- `GET /api/parser/documents` (forwards allowlisted `source_id`, `limit`, `offset`)
- `GET /api/parser/documents/[id]` (validates UUID on `id`, returns `400` on invalid UUID)
- `GET /api/parser/findings` (forwards allowlisted `finding_type`, `severity`, `status`, `document_id`, `min_confidence`, `limit`, `offset`)
- `POST /api/parser/parse` (validates JSON, UUID on `document_id`, boolean on optional `force_deterministic`, returns `202` on success)
- `GET /api/parser/runs` (forwards allowlisted `limit`, `offset`)

Every proxy route uses `export const dynamic = "force-dynamic"`, validates upstream responses against `@sentinelforge/shared-ts` guards, sanitizes upstream error details so internal hostnames are never leaked, sends `Cache-Control: no-store`, and serves the `/modules/darkweb` Evidence Viewer workspace.

## 3. Database invariants enforced

| Layer | Enforcement |
|---|---|
| `raw_documents` | `ck_raw_documents_normalized_text_sha256_hex`; `ck_raw_documents_text_pair` (`text_excerpt` and `normalized_text_sha256` are NULL together); `text_excerpt` ≤ 4096; triggers freeze text-bearing columns after normalization |
| `entities` | `ck_entities_entity_type`; `ck_entities_normalized_value` via `sf_normalized_value_valid`; `uq_entities_tenant_id_entity_type_normalized_value`; upsert updates `last_seen_at` only |
| `findings` | `ck_findings_finding_type`; `ck_findings_severity`; `ck_findings_status`; `ck_findings_risk_score` 0–100; `ck_findings_confidence` 0–1; `ck_findings_risk_breakdown`; `ck_findings_evidence_spans` via `sf_evidence_spans_valid(evidence_spans, 1)`; `ck_findings_anchor`; `fingerprint` 64-hex; `uq_findings_tenant_id_fingerprint`; triggers freeze evidence columns after insert |
| `llm_runs` | `ck_llm_runs_role` (incl. `corpus_analyst`); `ck_llm_runs_task_type` (incl. `extraction`); `ck_llm_runs_status_consistent`; append-only trigger |
| Span/document link | `sf_check_span_documents()` at commit: cited document exists, same tenant, `normalized_text_sha256 IS NOT NULL` |

## 4. Security guardrails

- **Untrusted document isolation:** the parser worker operates per tenant on the archived `text.txt` (or bounded `text_excerpt` when MinIO is unconfigured); document text never crosses a tenant boundary, every query is scoped by `tenant_id` with composite FKs, and full normalized text is never returned by any API.
- **Zero plaintext password persistence (case-insensitive drop & scrub):** combo-list password halves are isolated via character offsets and never persisted; LLM-proposed entities containing any combo secret (case-insensitive) are dropped, and `title`/`summary` are scrubbed case-insensitively (`scrub_secrets` with `re.IGNORECASE`). Keyed hashes (`hmac-sha256$v<N>$<hex>`) exist only in `breach_accounts.password_keyed_hash`.
- **Hallucinated span rejection:** `verify_and_ground_span` enforces offset bounds and `excerpt_sha256 == sha256(text[start:end])` before any write; failing spans/records are dropped and never stored; `ck_findings_evidence_spans` and `sf_check_span_documents` enforce shape and document membership at commit.
- **Cross-tenant isolation:** `tenant_id` is NOT NULL with no default and is resolved server-side, never from client input; composite FKs `(tenant_id, fk) REFERENCES parent(tenant_id, id)` prevent cross-tenant references.
- **Prompt injection hardened:** document text is wrapped in per-chunk SHA-256 boundary markers in the user message (never inline in the system instruction), responses are validated against `PARSER_RESPONSE_SCHEMA`, severity/risk are always scored in code (`score_record`), and failing chunks fall through to `DeterministicExtractor`.
