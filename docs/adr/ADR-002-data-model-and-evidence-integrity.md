# ADR-002 — Data model and evidence integrity

- **Status:** Accepted
- **Date:** 2026-11-27
- **Scope:** PR-02 (data model and migrations); binding on every later PR that adds a table, writes evidence or stores a model output.
- **Companion documents:** [`docs/contracts/pr-02-data-model.md`](../contracts/pr-02-data-model.md) (normative DDL, bucket layout, index mappings, migration chain), [ADR-001](ADR-001-monorepo-and-architecture.md) (system boundaries).
- **Amends:** ADR-001 §6.1 (object-key layout, object-lock timing) and §6.2 (evidence-span shape); see section 11.

## 1. Context

PR-02 creates the first tables. Everything SENTINELFORGE later shows an analyst, a manager or a lawyer rests on them: a finding is only as credible as the chain from it back to the bytes that were captured, and the platform handles material — leaked credentials, stealer logs, dark-web posts — whose mishandling is itself a breach.

ADR-001 set the rules (immutable content-addressed evidence, mechanically verified spans, keyed hashes for leaked secrets, explainable scores, provenance on every derived row). This ADR decides how the schema makes those rules true when application code has a bug, a Celery task runs twice, or an operator runs SQL by hand. The guiding choice: **an invariant that can be stated over one row, or over a row and its tenant, is enforced by PostgreSQL**, not only by the code that writes it.

## 2. Decision summary

1. Fourteen tables in one schema, PostgreSQL 16, SQLAlchemy 2.0 models in `packages/shared`, hand-written Alembic revisions owned by `apps/api`.
2. Every row carries `tenant_id`; every foreign key between tenant-scoped tables is composite on `(tenant_id, id)`.
3. Closed sets are `varchar` + named `CHECK`, not native enums.
4. Evidence (`raw_documents`) is content-addressed, its object keys are pinned by `CHECK`, and the row is frozen except for four write-once columns; `audit_log` and `llm_runs` are append-only — all enforced by triggers.
5. Spans, excerpts, search and LLM prompts all read one redacted normalized text per document (`text.txt`), whose hash is stored on the row.
6. Secrets: leaked passwords only as versioned HMAC strings with a pattern that rejects cleartext; user passwords as Argon2id PHC strings; TOTP seeds AES-GCM-encrypted with the user id as associated data; alert destinations by reference only.
7. Idempotency is a unique key, not a convention: findings by `fingerprint`, notifications by `dedupe_key`, documents by `content_sha256`, one active crawl per source by a partial unique index.
8. Postgres is the source of truth and carries a full-text and trigram fallback; OpenSearch is an optional derived index with strict mappings.
9. A linear, numbered revision chain, each step reversible, with a guard against data-losing downgrades.

## 3. Tenancy

**Decision.** A `tenant_id uuid NOT NULL` column on all 14 tables, `UNIQUE (tenant_id, id)` on every referenced table, and every foreign key written as `(tenant_id, x_id) REFERENCES parent (tenant_id, id)`. No `tenants` table yet, no row-level security yet.

**Why composite keys.** A single-column foreign key proves the parent exists, not that it belongs to the same tenant; a bug in one query builder would let tenant A's finding point at tenant B's breach event, and every later join would leak it. With the composite key that row cannot be written. The cost is one extra unique index per parent and slightly longer key declarations.

**Why `SET NULL (column)`.** A composite key's plain `ON DELETE SET NULL` would null `tenant_id` too, which `NOT NULL` rejects. PostgreSQL 15+ accepts a column list; `notifications.alert_rule_id` uses it.

**Rejected for now.** Row-level security with a `SET app.tenant_id` per transaction is the stronger second line and stays on the roadmap; it needs a non-owner application role (owners bypass RLS unless forced) and connection-pool discipline, both deployment changes this PR does not own. A `tenants` table and a foreign key to it arrive with tenant administration; adding them is one revision. Schema-per-tenant was rejected: migrations would multiply by tenant count and cross-tenant operator tooling would need dynamic SQL.

## 4. Closed sets: `varchar` + `CHECK`, not native enums

A native enum cannot lose a value, cannot be reordered, and adding a value cannot be used in the transaction that added it; a downgrade that removes a value means rebuilding the type and every column that uses it. A named `CHECK` is dropped and re-added `NOT VALID`, then validated under a lock that does not block writes, and its downgrade is the inverse statement. The Python `StrEnum`s in `sentinelforge_shared` stay the single definition the code uses; the checks mirror them and a test compares the two.

The closed sets mirror existing contracts: `llm_runs.role`, `task_type`, `provider`, `effort` mirror `Role`, `LLMTaskType`, `LLMProvider`, `Effort`; `source_type`, `network_tier`, `status`, `discovered_via` mirror `source_registry.schema.json`. A new member is a contract change in both places plus one revision.

## 5. Evidence integrity

### 5.1 Content addressing pinned in the database

`raw_documents.content_sha256` is the SHA-256 of the captured bytes, unique per tenant. The object key is not free text: `ck_raw_documents_object_key_layout` requires `minio_object_key = 'tenants/<tenant_id>/sha256/<content_sha256>/raw'`, and the WARC and screenshot keys are pinned the same way. A row cannot be made to point at another document's bytes or at another tenant's prefix, whatever the writer computed.

### 5.2 Frozen and write-once columns

Capture and normalization are separate steps (a capture may be normalized by a later task, a screenshot may come after the HTML). The row is therefore not insert-only but **write-once**: a generic trigger function `sf_guard_columns` freezes every capture column and lets `warc_object_key`, `screenshot_object_key`, `normalized_text_sha256` and `text_excerpt` change only from `NULL`. The function takes column names as trigger arguments and raises on an unknown name, so a renamed column cannot silently fall out of the guard. The same function freezes the evidence-bearing columns of `findings` (type, fingerprint, anchors, spans, run) and `breach_accounts` (event, entity, keyed hash, spans), while their status and scores stay updatable.

### 5.3 Deletion

Evidence is never deleted in normal operation: every foreign key into `raw_documents` is `RESTRICT`, and a `BEFORE DELETE` trigger refuses the row unless the transaction set `sentinelforge.allow_purge = 'on'`. That flag exists for retention and legal erasure, which are real obligations for a store of personal data; the purge procedure removes citing rows first, deletes the objects with a governance bypass, and writes `evidence.purge` to the audit log. `TRUNCATE` is refused unconditionally because a statement-level purge bypasses that procedure.

### 5.4 Object lock from day one

MinIO can enable object lock only when a bucket is created. ADR-001 deferred object lock to "when retention lands"; that would require recreating a bucket full of evidence. The three evidence buckets (`evidence`, `warc`, `screenshots`) are therefore created locked now, with no default retention; the retention PR only sets the default rule. The reports bucket is versioned but not locked, because a report is regenerated from evidence and its old versions are kept by versioning.

### 5.5 Write order

Objects first, then the row, in that order. An object without a row is an orphan a reconciler removes; a row without its object would be a finding whose proof does not exist. Every PUT carries `x-amz-checksum-sha256`, so MinIO itself rejects a corrupted upload.

## 6. One text per document: normalized, redacted, hashed

ADR-001 §6.8 says leaked secrets never reach Postgres, logs, the UI or a prompt, and §6.2 says spans point into the normalized text. Both hold only if the normalized text is **already redacted**: otherwise an excerpt, a search hit or an extraction prompt would carry the cleartext password from a combo list.

**Decision.** The normalizer writes `text.txt` once: decoded, NFC, `\n` line endings, and every recognized credential replaced by `[REDACTED:<kind>:<8 hex of its HMAC>]`. Offsets are computed after redaction, so spans, `text_excerpt`, the Postgres and OpenSearch indexes and LLM prompts all read the same string. The marker's HMAC prefix lets an analyst see that two documents leak the same secret without seeing it.

`raw_documents.normalized_text_sha256` stores the hash of that file. Span verification (code, not the database — it needs MinIO) loads `text.txt`, checks its hash against the row, then checks each span's `excerpt_sha256`. A tampered or regenerated `text.txt` fails the first check instead of silently shifting every offset. A later, better redactor does not rewrite old text; re-processing is purge and re-ingest, so offsets that a report has already cited never move.

The `raw` object keeps the original bytes, because it is the evidence. It is never indexed, never sent to a model and never rendered; an administrator can download it through a presigned URL, and each download is audited. This narrows ADR-001's "never reaches the UI" to "is never displayed by the UI" — a deliberate forensic exception, not a leak path.

## 7. Spans in JSONB, checked twice

`findings.evidence_spans` and `breach_accounts.evidence_spans` are JSONB arrays of `EvidenceSpan` objects rather than a child table. Spans are immutable value objects, always read with their parent, never queried alone except "who cites document X", which a `jsonb_path_ops` GIN index answers. A child table would add a join to every finding read and a second place for the immutability rule.

The database checks them in two layers:

- `sf_evidence_spans_valid` (a `CHECK`): exact key set, types, UUID and hex formats, `0 <= start_char < end_char`; a minimum count of 1 for findings, 0 for breach accounts. Its checks are sequential `IF`s, because SQL does not promise left-to-right `OR` evaluation and the integer casts must only see validated digits.
- `sf_check_span_documents` (a deferred constraint trigger): every cited document exists, belongs to the same tenant, and has text. It runs at commit, so a document and the finding citing it can be written in either order inside one transaction.

What stays in code is the byte comparison against `text.txt`. A finding is inserted only after that comparison passes; unverified claims are not stored as findings (their storage is a later decision, not this table).

## 8. Secrets and identity

- **Leaked passwords** are `hmac-sha256$v<n>$<hex>` over the password with key version `n` from `EVIDENCE_HMAC_KEYS`. HMAC rather than a slow hash because the platform needs equality (password reuse across breaches, matching redaction markers) and the key, held outside the database, is what makes offline guessing impossible from a database dump. The version prefix lets keys rotate: new rows use the newest key, old rows stay comparable within their version. The column's `CHECK` pattern means a cleartext value — the most likely bug — is rejected rather than stored. The masked hint and length class of ADR-001 §6.8 are separate columns that require a hash to be present.
- **User passwords** are Argon2id PHC strings, checked by pattern so that a bcrypt hash or a plaintext cannot be stored by a mistaken code path.
- **TOTP seeds** are AES-256-GCM with the user's `id` as associated data and a key version prefix; a ciphertext copied to another user's row fails authentication.
- **Alert destinations** are references (`destination_ref`) to environment secrets; the `CHECK` on `channels_json` admits only `[a-z0-9_]` references, so a Slack or Teams webhook URL — a bearer credential — cannot enter the database.
- **What is never stored:** prompts and model responses (only their SHA-256 in `llm_runs`), session tokens, API keys found in dumps (redacted at normalization), and anything in `audit_log.details_json` beyond ids and non-secret field values.

## 9. Search: Postgres first, OpenSearch derived

Postgres holds `simple`-configuration `tsvector` expression indexes over document excerpts, findings and breach events, trigram indexes over entity values, breach names and domains, finding titles, and `jsonb_path_ops` indexes for containment. `simple` rather than `english`: the corpus is multilingual and full of handles, hashes and domains that a stemmer would mangle. The indexes are expression indexes, not generated columns, so `raw_documents` gains no column that the write-once trigger would have to reason about; the price is that queries must reproduce the expression exactly, which one query builder owns.

`btree_gin` (to lead GIN indexes with `tenant_id`) was rejected to keep a single extension; the planner combines the GIN index with the btree tenant index through a bitmap AND, which is sufficient at single-organization volumes.

OpenSearch adds full-document search (Postgres only indexes the 4096-character excerpt). It is derived: index ids are Postgres ids, writes happen after commit and retry without rolling back Postgres, and a reindex command rebuilds an index from Postgres behind an alias swap. One index per kind for all tenants with a mandatory `tenant_id` filter, because per-tenant indices multiply shard counts and make a forgotten index name a cross-tenant leak just as surely as a forgotten filter. Mappings are `dynamic: strict`. `breach_accounts`, users, audit and LLM runs are never indexed there: identifiers and password hashes stay in the one store with tenant-scoped keys.

## 10. Migrations

**Linear numbered revisions** (`0001` … `0008`), one concern each — functions, identity and audit, LLM runs, sources, evidence, intelligence, alerting, search indexes — so `downgrade -1` is meaningful and a reviewer can read each step. Hand-written, because autogenerate does not see functions, triggers, expression or partial indexes, and the migration is the only place they exist. Autogenerate remains a drift check (`alembic check`) in CI.

**Reversibility** is tested, not asserted: upgrade, schema dump, downgrade to base, upgrade, second dump, compare; and per revision up/down/up. The one exception is `pg_trgm`, which a downgrade leaves installed because an extension is database-scoped and may serve others. Downgrades of tables that hold data refuse unless invoked with `-x allow_data_loss=true`, so a mistyped command against production cannot drop the evidence index or the audit trail.

**Tests never use `metadata.create_all()`**: it would build a schema with none of the functions, triggers or expression indexes this ADR depends on, and every integrity test would pass against the wrong database.

## 11. Amendments to ADR-001

- **§6.1 key layout.** Evidence objects live at `tenants/<tenant_id>/sha256/<sha256>/raw` and `…/text.txt` (not `evidence/<sha256>/…`): deduplication is per tenant, and a tenant prefix keeps a purge and an access policy expressible as a prefix. The Postgres table is `raw_documents`, not `evidence`.
- **§6.1 object lock.** Enabled at bucket creation in PR-02, not deferred (section 5.4).
- **§6.2 span shape.** The span stored and exchanged is `EvidenceSpan` from `sentinelforge_shared.schemas`: `{document_id, start_char, end_char, excerpt_sha256}`. It names the document by `raw_documents.id` and proves the quote by hash; the quote itself is not stored, since it is recoverable from `text.txt` and storing it would duplicate evidence text into every finding. The shape `{evidence_sha256, start, end, quote}` in ADR-001 is superseded.
- **§6.8 clarification.** "Never reaches the UI" means never rendered; the audited raw download of section 6 is the only path to unredacted bytes.

## 12. Consequences

- A whole class of bugs — cross-tenant references, cleartext passwords, overwritten evidence, a finding without a proof, duplicate findings from a retried task, a crawl started twice, an inline webhook secret — fails at write time with a named constraint or SQLSTATE `SF001`/`SF002` instead of surfacing in a report.
- Writers must be explicit: idempotent inserts use `ON CONFLICT` on the declared keys, rescoring updates only the unfrozen columns, and an evidence correction is a purge plus re-ingest, never an `UPDATE`.
- Adding a closed-set member (a provider, a role, a source type) is a code change and a migration together.
- The triggers stop the application and careless SQL, not the table owner, who can disable them. Separate owner and application database roles close that gap and are listed as a deployment follow-up in the contract.
- Deduplicating documents by content means a second sighting of identical bytes is not recorded on the document; a sightings table is a known gap for the collection PR.
- MinIO object lock on a single-drive deployment must be confirmed on the pinned image during implementation; if it is unavailable, the image choice is revisited before the PR merges rather than the lock being dropped.
