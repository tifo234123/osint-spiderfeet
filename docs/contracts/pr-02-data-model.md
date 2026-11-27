# PR-02 contracts — data model, evidence storage and search

Storage contracts shipped by PR-02: the PostgreSQL 16 schema (14 tables, their constraints, triggers and indexes), the MinIO bucket and object-key layout, the OpenSearch index mappings, and the Alembic revision chain that creates all of it. Implementers of `packages/shared` (ORM models), `apps/api` (migrations, bucket bootstrap) and `apps/worker` (writers) adhere to this document. The reasoning behind each decision lives in [ADR-002](../adr/ADR-002-data-model-and-evidence-integrity.md); the system boundaries it builds inside are in [ADR-001](../adr/ADR-001-monorepo-and-architecture.md).

The DDL below is normative. Column names, types, nullability, defaults, constraint names and index names are the contract; the SQLAlchemy models and the Alembic revisions must produce exactly this schema, and the acceptance tests in section 10 compare against it.

## 0. Scope and deviations from the PR-02 brief

PR-02 ships tables, constraints, triggers, indexes, the ORM models, the migrations and the bucket bootstrap. It ships no endpoints beyond what authentication needs, no ingestion and no OpenSearch deployment (the mappings are a contract for the PR that deploys it).

The brief listed the columns of the 14 tables. This design keeps every listed column and adds the following, each required by an invariant stated in ADR-001 or ADR-002:

| Table | Addition | Why |
|---|---|---|
| every parent table | `UNIQUE (tenant_id, id)` | target of the composite tenant-scoped foreign keys (ADR-002 §3) |
| `sources` | `candidate_id uuid NULL` → `source_candidates`, plus `ck_sources_enabled_requires_approval` | `SourceRegistryEntry.candidate_id` is required in `source_registry.schema.json`; a source becomes crawlable only through a human-approved candidate |
| `source_candidates` | `UNIQUE (tenant_id, canonical_url_or_handle)` | rediscovery upserts the same candidate instead of queueing duplicates for review |
| `raw_documents` | `normalized_text_sha256 char(64) NULL` | span verification must prove the `text.txt` it reads is the one the spans were computed against (ADR-002 §5) |
| `breach_events` | `updated_at` | provider records change after first ingest (`pwn_count`, `is_verified`) |
| `breach_accounts` | `password_hint`, `password_length_class` | the masked hint and length class mandated by ADR-001 §6.8 |
| `findings` | `fingerprint char(64)` + `UNIQUE (tenant_id, fingerprint)` | Celery delivers at least once; a retried scoring task must not create a second finding |
| `alert_rules` | `UNIQUE (tenant_id, name)` | rules are addressed by name in the UI and in audit entries |

Enum-typed columns are `varchar(n)` with a named `CHECK`, not native PostgreSQL enums (ADR-002 §4). Where the brief says "enum", read "closed set enforced by `ck_<table>_<column>`".

## 1. Conventions

- **Engine:** PostgreSQL 16, database encoding `UTF8`, one schema (`public`). Extension `pg_trgm` is the only extension.
- **Primary keys:** `id uuid NOT NULL DEFAULT gen_random_uuid()`. The application may supply its own UUID (it must be a v4 or v7, lowercase canonical form on the wire).
- **Tenancy:** every table has `tenant_id uuid NOT NULL` with no default and no foreign key (there is no `tenants` table in PR-02). Every foreign key between tenant-scoped tables is composite, `(tenant_id, <fk>) REFERENCES parent (tenant_id, id)`, so a row can never reference another tenant's row. Every query the api or worker issues filters on `tenant_id`.
- **Timestamps:** `timestamptz`, UTC on the wire. `created_at` defaults to `now()`. `updated_at` defaults to `now()` and is maintained by the trigger `sf_set_updated_at` (section 2), never by the ORM.
- **Strings:** `text` with length bounded by `CHECK`; enum-like columns are `varchar(16|32)`. "Non-blank" in a check means `col ~ '\S'`.
- **Hashes:** lowercase hex in `char(64)` for SHA-256 (or `text` where the brief said `text`), always checked with `'^[0-9a-f]{64}$'`.
- **JSONB:** every JSONB column is `NOT NULL` with a typed default (`'{}'::jsonb` or `'[]'::jsonb`) and a shape check.
- **Floats:** `double precision`. `NaN` is rejected by every range check (PostgreSQL orders `NaN` above every number, so `BETWEEN 0 AND 1` is false for it).
- **Constraint naming** (SQLAlchemy `MetaData(naming_convention=...)` in `sentinelforge_shared.db.base`):

```python
NAMING_CONVENTION = {
    "pk": "pk_%(table_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "fk": "fk_%(table_name)s_%(column_0_N_name)s_%(referred_table_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
}
```

Expression and partial indexes carry an explicit name (listed in sections 3 and 6). No generated name exceeds PostgreSQL's 63-byte limit; the longest is `fk_breach_accounts_tenant_id_breach_event_id_breach_events` (57).

- **Custom SQLSTATEs** raised by triggers, mapped by the api to HTTP 409 with the PR-01 error envelope:

| SQLSTATE | Raised by | Meaning |
|---|---|---|
| `SF001` | `sf_forbid_mutation`, `sf_guard_columns` | write to an append-only table or a frozen/write-once column |
| `SF002` | `sf_check_span_documents` | an evidence span cites a document that is not a text-bearing `raw_documents` row of the same tenant |

## 2. Shared SQL functions (revision `0001`)

All functions are created in revision `0001` and dropped by its downgrade. Trigger functions pin `search_path` so a hostile `search_path` cannot redirect the table they read.

```sql
CREATE FUNCTION sf_set_updated_at() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END $$;

-- TG_ARGV[0] = 'purgeable' lets a DELETE through when the transaction set
-- sentinelforge.allow_purge = 'on' (retention and legal erasure only). TRUNCATE never passes.
CREATE FUNCTION sf_forbid_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
  IF TG_OP = 'DELETE'
     AND TG_NARGS > 0 AND TG_ARGV[0] = 'purgeable'
     AND current_setting('sentinelforge.allow_purge', true) = 'on' THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION USING
    ERRCODE = 'SF001',
    MESSAGE = format('%s on %I is forbidden: the table is append-only', TG_OP, TG_TABLE_NAME);
END $$;

-- TG_ARGV[0] = 'frozen' (column may never change) or 'write_once' (may change only from NULL).
-- TG_ARGV[1..] = column names; an unknown name raises, so a typo cannot silently unguard a column.
CREATE FUNCTION sf_guard_columns() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
  old_row jsonb := to_jsonb(OLD);
  new_row jsonb := to_jsonb(NEW);
  col text;
BEGIN
  FOR i IN 1 .. TG_NARGS - 1 LOOP
    col := TG_ARGV[i];
    IF NOT new_row ? col THEN
      RAISE EXCEPTION 'sf_guard_columns: %.% does not exist', TG_TABLE_NAME, col;
    END IF;
    IF new_row -> col IS DISTINCT FROM old_row -> col
       AND (TG_ARGV[0] = 'frozen' OR old_row -> col <> 'null'::jsonb) THEN
      RAISE EXCEPTION USING
        ERRCODE = 'SF001',
        MESSAGE = format('column %I.%I is %s', TG_TABLE_NAME, col, TG_ARGV[0]);
    END IF;
  END LOOP;
  RETURN NEW;
END $$;

CREATE FUNCTION sf_normalized_value_valid(kind text, value text) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
  SELECT value = lower(value)
     AND value = btrim(value)
     AND char_length(value) BETWEEN 1 AND 1024
     AND CASE kind
       WHEN 'email'    THEN value ~ '^[^@\s]+@[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'
                            AND char_length(value) <= 320
       WHEN 'domain'   THEN value ~ '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'
                            AND char_length(value) <= 253
       WHEN 'username' THEN value ~ '^\S+$' AND char_length(value) <= 256
       WHEN 'phone'    THEN value ~ '^\+[1-9][0-9]{6,14}$'
       WHEN 'ip'       THEN value ~ '^([0-9]{1,3}(\.[0-9]{1,3}){3}|[0-9a-f:]*:[0-9a-f:.]*)$'
       WHEN 'hash'     THEN value ~ '^([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$'
       WHEN 'keyword'  THEN value ~ '\S' AND char_length(value) <= 256
       ELSE false
     END
$$;

CREATE FUNCTION sf_jsonb_is_string_set(items jsonb, item_pattern text) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE AS $$
BEGIN
  IF jsonb_typeof(items) <> 'array' THEN
    RETURN false;
  END IF;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(items) AS e
             WHERE jsonb_typeof(e.value) <> 'string' OR (e.value #>> '{}') !~ item_pattern) THEN
    RETURN false;
  END IF;
  RETURN (SELECT count(DISTINCT e.value) FROM jsonb_array_elements(items) AS e) = jsonb_array_length(items);
END $$;

-- The element shape is EvidenceSpan.model_dump(mode="json") from sentinelforge_shared.schemas.
-- Checks run as separate IFs because SQL does not guarantee left-to-right OR evaluation,
-- and the bigint casts must only see strings that passed the digit regex.
CREATE FUNCTION sf_evidence_spans_valid(spans jsonb, min_items integer) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE AS $$
DECLARE
  span jsonb;
BEGIN
  IF jsonb_typeof(spans) <> 'array' THEN RETURN false; END IF;
  IF jsonb_array_length(spans) < min_items THEN RETURN false; END IF;
  FOR span IN SELECT value FROM jsonb_array_elements(spans) LOOP
    IF jsonb_typeof(span) <> 'object' THEN RETURN false; END IF;
    IF (SELECT array_agg(k ORDER BY k) FROM jsonb_object_keys(span) AS k)
       IS DISTINCT FROM ARRAY['document_id', 'end_char', 'excerpt_sha256', 'start_char'] THEN
      RETURN false;
    END IF;
    IF jsonb_typeof(span -> 'document_id') <> 'string'
       OR jsonb_typeof(span -> 'excerpt_sha256') <> 'string'
       OR jsonb_typeof(span -> 'start_char') <> 'number'
       OR jsonb_typeof(span -> 'end_char') <> 'number' THEN
      RETURN false;
    END IF;
    IF span ->> 'document_id' !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
       OR span ->> 'excerpt_sha256' !~ '^[0-9a-f]{64}$'
       OR span ->> 'start_char' !~ '^[0-9]{1,10}$'
       OR span ->> 'end_char' !~ '^[0-9]{1,10}$' THEN
      RETURN false;
    END IF;
    IF (span ->> 'end_char')::bigint <= (span ->> 'start_char')::bigint THEN RETURN false; END IF;
  END LOOP;
  RETURN true;
END $$;

CREATE FUNCTION sf_alert_channels_valid(channels jsonb) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE AS $$
DECLARE
  ch jsonb;
BEGIN
  IF jsonb_typeof(channels) <> 'array' OR jsonb_array_length(channels) < 1 THEN RETURN false; END IF;
  FOR ch IN SELECT value FROM jsonb_array_elements(channels) LOOP
    IF jsonb_typeof(ch) <> 'object' THEN RETURN false; END IF;
    IF (SELECT array_agg(k ORDER BY k) FROM jsonb_object_keys(ch) AS k)
       IS DISTINCT FROM ARRAY['channel', 'destination_ref'] THEN
      RETURN false;
    END IF;
    IF jsonb_typeof(ch -> 'channel') <> 'string' OR jsonb_typeof(ch -> 'destination_ref') <> 'string' THEN
      RETURN false;
    END IF;
    IF ch ->> 'channel' NOT IN ('email', 'webhook', 'slack', 'teams') THEN RETURN false; END IF;
    IF ch ->> 'destination_ref' !~ '^[a-z0-9][a-z0-9_]{0,63}$' THEN RETURN false; END IF;
  END LOOP;
  RETURN true;
END $$;

-- Deferred constraint trigger: a document and the finding citing it may be inserted in
-- either order inside one transaction. The span shape was already checked by a CHECK.
CREATE FUNCTION sf_check_span_documents() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
  missing text;
BEGIN
  SELECT s.value ->> 'document_id' INTO missing
  FROM jsonb_array_elements(NEW.evidence_spans) AS s
  WHERE NOT EXISTS (
    SELECT 1 FROM raw_documents d
    WHERE d.tenant_id = NEW.tenant_id
      AND d.id = (s.value ->> 'document_id')::uuid
      AND d.normalized_text_sha256 IS NOT NULL)
  LIMIT 1;
  IF missing IS NOT NULL THEN
    RAISE EXCEPTION USING
      ERRCODE = 'SF002',
      MESSAGE = format('evidence span on %I cites document %s, which is not a text-bearing raw document of this tenant',
                       TG_TABLE_NAME, missing);
  END IF;
  RETURN NULL;
END $$;
```

`lower()` follows the database collation. The database is created `ENCODING 'UTF8'` and the application normalizes with Python `str.casefold()` (keywords: NFKC first) before writing; the CHECK only rejects values the application failed to normalize.

## 3. Tables

Tables appear in creation order (section 8). Each block is the exact DDL; notes below a block state the application-side rules the database cannot check.

### 3.1 `users` (revision `0002`)

```sql
CREATE TABLE users (
  id                    uuid        NOT NULL DEFAULT gen_random_uuid(),
  tenant_id             uuid        NOT NULL,
  email                 text        NOT NULL,
  password_hash         text        NOT NULL,
  role                  varchar(16) NOT NULL DEFAULT 'viewer',
  totp_secret_encrypted text,
  is_active             boolean     NOT NULL DEFAULT true,
  created_at            timestamptz NOT NULL DEFAULT now(),
  updated_at            timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT pk_users PRIMARY KEY (id),
  CONSTRAINT uq_users_email UNIQUE (email),
  CONSTRAINT uq_users_tenant_id_id UNIQUE (tenant_id, id),
  CONSTRAINT ck_users_role CHECK (role IN ('admin', 'analyst', 'viewer')),
  CONSTRAINT ck_users_email_normalized CHECK (sf_normalized_value_valid('email', email)),
  CONSTRAINT ck_users_password_hash_argon2id CHECK (
    password_hash ~ '^\$argon2id\$v=19\$m=[0-9]+,t=[0-9]+,p=[0-9]+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$'),
  CONSTRAINT ck_users_totp_secret_format CHECK (
    totp_secret_encrypted IS NULL
    OR totp_secret_encrypted ~ '^aesgcm\$v[1-9][0-9]*\$[A-Za-z0-9_-]{16}\$[A-Za-z0-9_-]+$')
);
CREATE TRIGGER trg_users_updated_at BEFORE UPDATE ON users
  FOR EACH ROW EXECUTE FUNCTION sf_set_updated_at();
```

- `email` is globally unique (login resolves the tenant from the user), stored casefolded.
- `password_hash` is the PHC string from `argon2-cffi` with at least `m=65536, t=3, p=4`; the password policy of the PR-02 auth contract is checked before hashing. Users are deactivated (`is_active = false`), never deleted: every user foreign key is `RESTRICT`.
- `totp_secret_encrypted` is `aesgcm$v<key version>$<12-byte nonce, base64url unpadded>$<ciphertext+tag, base64url unpadded>`, AES-256-GCM with the key `TOTP_ENCRYPTION_KEYS[v]` and the user's `id` as associated data, so a ciphertext copied onto another user's row fails to decrypt.

### 3.2 `audit_log` (revision `0002`) — append-only

```sql
CREATE TABLE audit_log (
  id            uuid        NOT NULL DEFAULT gen_random_uuid(),
  tenant_id     uuid        NOT NULL,
  actor_user_id uuid,
  actor_type    varchar(16) NOT NULL,
  action        text        NOT NULL,
  resource_type text        NOT NULL,
  resource_id   text        NOT NULL,
  details_json  jsonb       NOT NULL DEFAULT '{}'::jsonb,
  request_id    text,
  created_at    timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT pk_audit_log PRIMARY KEY (id),
  CONSTRAINT fk_audit_log_tenant_id_actor_user_id_users FOREIGN KEY (tenant_id, actor_user_id)
    REFERENCES users (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT ck_audit_log_actor_type CHECK (actor_type IN ('user', 'system', 'agent')),
  CONSTRAINT ck_audit_log_actor_consistent CHECK ((actor_type = 'user') = (actor_user_id IS NOT NULL)),
  CONSTRAINT ck_audit_log_action_format CHECK (
    action ~ '^[a-z][a-z_]*(\.[a-z][a-z_]*)+$' AND char_length(action) <= 128),
  CONSTRAINT ck_audit_log_resource_type_format CHECK (
    resource_type ~ '^[a-z][a-z_]*$' AND char_length(resource_type) <= 64),
  CONSTRAINT ck_audit_log_resource_id_present CHECK (resource_id ~ '\S' AND char_length(resource_id) <= 256),
  CONSTRAINT ck_audit_log_details_object CHECK (jsonb_typeof(details_json) = 'object'),
  CONSTRAINT ck_audit_log_request_id_format CHECK (request_id IS NULL OR request_id ~ '^[A-Za-z0-9._-]{1,128}$')
);
CREATE TRIGGER trg_audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION sf_forbid_mutation();
CREATE TRIGGER trg_audit_log_no_truncate BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION sf_forbid_mutation();
CREATE INDEX ix_audit_log_tenant_id_created_at ON audit_log (tenant_id, created_at DESC);
CREATE INDEX ix_audit_log_tenant_id_resource ON audit_log (tenant_id, resource_type, resource_id, created_at DESC);
CREATE INDEX ix_audit_log_tenant_id_actor_user_id ON audit_log (tenant_id, actor_user_id, created_at DESC)
  WHERE actor_user_id IS NOT NULL;
```

- `action` is `<resource>.<verb>`: `user.login`, `user.login_failed`, `source.approve`, `source_candidate.reject`, `finding.status_change`, `evidence.raw_download`, `evidence.purge`, `alert_rule.update`, … The set is open; the format is closed.
- `request_id` is the PR-01 `X-Request-ID` of the HTTP request that caused the entry; `NULL` for worker entries.
- `details_json` never holds a secret, a password (hashed or not), a TOTP value, or evidence text. It holds ids, before/after values of the changed non-secret fields and counts.
- `audit_log` has no purge path: `sf_forbid_mutation()` is attached without the `purgeable` argument.

### 3.3 `llm_runs` (revision `0003`) — append-only

```sql
CREATE TABLE llm_runs (
  id                 uuid          NOT NULL DEFAULT gen_random_uuid(),
  tenant_id          uuid          NOT NULL,
  role               varchar(32)   NOT NULL,
  task_type          varchar(32)   NOT NULL,
  provider           varchar(32)   NOT NULL,
  model              text          NOT NULL,
  effort             varchar(16)   NOT NULL,
  prompt_sha256      char(64)      NOT NULL,
  response_sha256    char(64),
  prompt_tokens      integer       NOT NULL DEFAULT 0,
  completion_tokens  integer       NOT NULL DEFAULT 0,
  estimated_cost_usd numeric(12,6) NOT NULL DEFAULT 0,
  latency_ms         double precision NOT NULL DEFAULT 0,
  attempts           integer       NOT NULL DEFAULT 1,
  fallback_depth     integer       NOT NULL DEFAULT 0,
  status             varchar(32)   NOT NULL,
  error_detail       text,
  created_at         timestamptz   NOT NULL DEFAULT now(),
  CONSTRAINT pk_llm_runs PRIMARY KEY (id),
  CONSTRAINT uq_llm_runs_tenant_id_id UNIQUE (tenant_id, id),
  CONSTRAINT ck_llm_runs_role CHECK (role IN ('architect', 'scout', 'implementer_core', 'implementer_surface',
                                              'corpus_analyst', 'verifier', 'reviewer', 'redteamer')),
  CONSTRAINT ck_llm_runs_task_type CHECK (task_type IN ('architecture', 'discovery', 'extraction', 'triage',
                                                        'narrative', 'review', 'health_probe')),
  CONSTRAINT ck_llm_runs_provider CHECK (provider IN ('anthropic', 'nvidia', 'gemini')),
  CONSTRAINT ck_llm_runs_effort CHECK (effort IN ('low', 'medium', 'high')),
  CONSTRAINT ck_llm_runs_model_present CHECK (model ~ '\S' AND char_length(model) <= 256),
  CONSTRAINT ck_llm_runs_prompt_sha256_hex CHECK (prompt_sha256 ~ '^[0-9a-f]{64}$'),
  CONSTRAINT ck_llm_runs_response_sha256_hex CHECK (response_sha256 IS NULL OR response_sha256 ~ '^[0-9a-f]{64}$'),
  CONSTRAINT ck_llm_runs_counters CHECK (prompt_tokens >= 0 AND completion_tokens >= 0 AND estimated_cost_usd >= 0
                                         AND latency_ms >= 0 AND attempts >= 0 AND fallback_depth >= 0),
  CONSTRAINT ck_llm_runs_status CHECK (status IN ('succeeded', 'failed', 'budget_exceeded')),
  CONSTRAINT ck_llm_runs_status_consistent CHECK (CASE status
    WHEN 'succeeded' THEN response_sha256 IS NOT NULL AND error_detail IS NULL AND attempts >= 1
    ELSE error_detail IS NOT NULL END),
  CONSTRAINT ck_llm_runs_error_detail_length CHECK (error_detail IS NULL OR char_length(error_detail) <= 2000)
);
CREATE TRIGGER trg_llm_runs_append_only BEFORE UPDATE OR DELETE ON llm_runs
  FOR EACH ROW EXECUTE FUNCTION sf_forbid_mutation('purgeable');
CREATE TRIGGER trg_llm_runs_no_truncate BEFORE TRUNCATE ON llm_runs
  FOR EACH STATEMENT EXECUTE FUNCTION sf_forbid_mutation();
CREATE INDEX ix_llm_runs_tenant_id_created_at ON llm_runs (tenant_id, created_at DESC);
CREATE INDEX ix_llm_runs_created_at_cost ON llm_runs (created_at) INCLUDE (estimated_cost_usd);
CREATE INDEX ix_llm_runs_tenant_id_prompt_sha256 ON llm_runs (tenant_id, prompt_sha256);
```

- One row per `LLMRouter.complete()` call, written once when the call ends, whatever the outcome. The enum lists mirror `Role`, `LLMTaskType`, `LLMProvider` and `Effort` in `sentinelforge_shared.schemas`; adding a member there needs a revision that widens the check (section 8.5).
- `model` is opaque (ADR-001 §4.2): no pattern beyond non-blank.
- `prompt_sha256` is the `LLMResponse.prompt_sha256`; `response_sha256` is SHA-256 of the UTF-8 response `content`. Prompts and responses are not stored anywhere in Postgres; what a response produced lives in the rows that cite this run.
- `budget_exceeded` rows have `attempts = 0`: no provider was called. `provider`/`model`/`effort` are the role's bound values.
- `LLM_MONTHLY_COST_CAP_USD` is deployment-wide: month-to-date spend is `SELECT coalesce(sum(estimated_cost_usd), 0) FROM llm_runs WHERE created_at >= date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'`, served by `ix_llm_runs_created_at_cost` as an index-only scan.

### 3.4 `source_candidates` (revision `0004`)

```sql
CREATE TABLE source_candidates (
  id                             uuid             NOT NULL DEFAULT gen_random_uuid(),
  tenant_id                      uuid             NOT NULL,
  source_type                    varchar(32)      NOT NULL,
  network_tier                   varchar(32)      NOT NULL,
  canonical_url_or_handle        text             NOT NULL,
  discovered_via                 varchar(16)      NOT NULL,
  discovery_query                text,
  reasoning                      text             NOT NULL,
  watch_term_hit_rate            double precision NOT NULL,
  freshness_score                double precision NOT NULL,
  link_centrality_score          double precision NOT NULL,
  composite_score                double precision NOT NULL,
  admission_threshold            double precision NOT NULL DEFAULT 0.5,
  auto_scrape_eligible           boolean          NOT NULL DEFAULT false,
  status                         varchar(32)      NOT NULL DEFAULT 'discovered',
  tor_circuit_isolation_required boolean          NOT NULL,
  evidence_doc_ids               jsonb            NOT NULL DEFAULT '[]'::jsonb,
  llm_run_id                     uuid,
  discovered_at                  timestamptz      NOT NULL DEFAULT now(),
  CONSTRAINT pk_source_candidates PRIMARY KEY (id),
  CONSTRAINT uq_source_candidates_tenant_id_id UNIQUE (tenant_id, id),
  CONSTRAINT uq_source_candidates_tenant_id_canonical_url_or_handle UNIQUE (tenant_id, canonical_url_or_handle),
  CONSTRAINT fk_source_candidates_tenant_id_llm_run_id_llm_runs FOREIGN KEY (tenant_id, llm_run_id)
    REFERENCES llm_runs (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT ck_source_candidates_source_type CHECK (source_type IN ('paste_site', 'breach_forum', 'leak_forum',
    'market_listing', 'telegram_channel', 'hibp_feed', 'local_corpus')),
  CONSTRAINT ck_source_candidates_network_tier CHECK (network_tier IN ('clearnet', 'tor_onion', 'telegram_mtproto', 'local')),
  CONSTRAINT ck_source_candidates_discovered_via CHECK (discovered_via IN ('query', 'link_graph', 'seed')),
  CONSTRAINT ck_source_candidates_status CHECK (status IN ('discovered', 'pending_review', 'approved', 'rejected', 'quarantined')),
  CONSTRAINT ck_source_candidates_canonical_format CHECK (
    canonical_url_or_handle ~ '^\S+$' AND char_length(canonical_url_or_handle) <= 2048),
  CONSTRAINT ck_source_candidates_discovery_query_length CHECK (discovery_query IS NULL OR char_length(discovery_query) <= 1024),
  CONSTRAINT ck_source_candidates_query_when_query_discovered CHECK (
    discovered_via <> 'query' OR (discovery_query IS NOT NULL AND discovery_query ~ '\S')),
  CONSTRAINT ck_source_candidates_reasoning_present CHECK (reasoning ~ '\S' AND char_length(reasoning) <= 8000),
  CONSTRAINT ck_source_candidates_unit_scores CHECK (
    watch_term_hit_rate BETWEEN 0 AND 1 AND freshness_score BETWEEN 0 AND 1
    AND link_centrality_score BETWEEN 0 AND 1 AND composite_score BETWEEN 0 AND 1),
  CONSTRAINT ck_source_candidates_admission_threshold CHECK (admission_threshold = 0.5),
  CONSTRAINT ck_source_candidates_auto_scrape_requires_approval CHECK (
    NOT auto_scrape_eligible OR (composite_score >= 0.5 AND status = 'approved')),
  CONSTRAINT ck_source_candidates_approval_requires_threshold CHECK (status <> 'approved' OR composite_score >= 0.5),
  CONSTRAINT ck_source_candidates_onion_isolation CHECK (network_tier <> 'tor_onion' OR tor_circuit_isolation_required),
  CONSTRAINT ck_source_candidates_evidence_doc_ids CHECK (sf_jsonb_is_string_set(evidence_doc_ids,
    '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'))
);
CREATE INDEX ix_source_candidates_review_queue ON source_candidates (tenant_id, status, composite_score DESC);
```

- The row is the persisted form of `$defs.SourceCandidate` in `source_registry.schema.json`; the checks mirror its `allOf` rules one for one. `admission_threshold` is pinned to the schema's `const 0.5`; moving it is a schema version bump plus a revision.
- `canonical_url_or_handle` is normalized before insert: URLs lowercase scheme and host, default port removed, fragment removed, no trailing `/` on an empty path; onion hosts are v3 (56 base32 chars + `.onion`); Telegram handles are `@` + lowercase handle.
- `evidence_doc_ids` holds `raw_documents.id` values. JSONB arrays cannot carry foreign keys; the scout validates them on insert and the review UI tolerates a dangling id (it renders "document purged").
- Rediscovery is `INSERT … ON CONFLICT (tenant_id, canonical_url_or_handle) DO UPDATE` of the score columns, `reasoning`, `evidence_doc_ids` and `llm_run_id` only, and only while `status IN ('discovered', 'pending_review')`. A reviewed candidate is never re-scored silently.
- Status changes are written with an `audit_log` row (`source_candidate.approve|reject|quarantine`) in the same transaction.

### 3.5 `sources` (revision `0004`)

```sql
CREATE TABLE sources (
  id                             uuid             NOT NULL DEFAULT gen_random_uuid(),
  tenant_id                      uuid             NOT NULL,
  candidate_id                   uuid,
  name                           text             NOT NULL,
  source_type                    varchar(32)      NOT NULL,
  network_tier                   varchar(32)      NOT NULL,
  canonical_url_or_handle        text             NOT NULL,
  politeness_delay_seconds       integer          NOT NULL DEFAULT 10,
  max_circuits_per_source        integer          NOT NULL DEFAULT 0,
  clearnet_fallback_allowed      boolean          NOT NULL DEFAULT false,
  tor_circuit_isolation_required boolean          NOT NULL DEFAULT true,
  composite_score                double precision NOT NULL,
  enabled                        boolean          NOT NULL DEFAULT false,
  last_crawled_at                timestamptz,
  approved_by                    uuid,
  approved_at                    timestamptz,
  created_at                     timestamptz      NOT NULL DEFAULT now(),
  updated_at                     timestamptz      NOT NULL DEFAULT now(),
  CONSTRAINT pk_sources PRIMARY KEY (id),
  CONSTRAINT uq_sources_tenant_id_id UNIQUE (tenant_id, id),
  CONSTRAINT uq_sources_tenant_id_canonical_url_or_handle UNIQUE (tenant_id, canonical_url_or_handle),
  CONSTRAINT uq_sources_tenant_id_candidate_id UNIQUE (tenant_id, candidate_id),
  CONSTRAINT fk_sources_tenant_id_candidate_id_source_candidates FOREIGN KEY (tenant_id, candidate_id)
    REFERENCES source_candidates (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT fk_sources_tenant_id_approved_by_users FOREIGN KEY (tenant_id, approved_by)
    REFERENCES users (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT ck_sources_name_present CHECK (name ~ '\S' AND char_length(name) <= 200),
  CONSTRAINT ck_sources_source_type CHECK (source_type IN ('paste_site', 'breach_forum', 'leak_forum',
    'market_listing', 'telegram_channel', 'hibp_feed', 'local_corpus')),
  CONSTRAINT ck_sources_network_tier CHECK (network_tier IN ('clearnet', 'tor_onion', 'telegram_mtproto', 'local')),
  CONSTRAINT ck_sources_canonical_format CHECK (
    canonical_url_or_handle ~ '^\S+$' AND char_length(canonical_url_or_handle) <= 2048),
  CONSTRAINT ck_sources_composite_score CHECK (composite_score BETWEEN 0.5 AND 1),
  CONSTRAINT ck_sources_politeness_delay CHECK (politeness_delay_seconds BETWEEN 1 AND 86400),
  CONSTRAINT ck_sources_max_circuits CHECK (max_circuits_per_source BETWEEN 0 AND 8),
  CONSTRAINT ck_sources_onion_policy CHECK (network_tier <> 'tor_onion'
    OR (NOT clearnet_fallback_allowed AND tor_circuit_isolation_required AND max_circuits_per_source >= 1)),
  CONSTRAINT ck_sources_non_tor_policy CHECK (network_tier NOT IN ('telegram_mtproto', 'local')
    OR (NOT clearnet_fallback_allowed AND max_circuits_per_source = 0)),
  CONSTRAINT ck_sources_approval_pair CHECK ((approved_by IS NULL) = (approved_at IS NULL)),
  CONSTRAINT ck_sources_enabled_requires_approval CHECK (
    NOT enabled OR (approved_by IS NOT NULL AND candidate_id IS NOT NULL))
);
CREATE TRIGGER trg_sources_updated_at BEFORE UPDATE ON sources
  FOR EACH ROW EXECUTE FUNCTION sf_set_updated_at();
CREATE INDEX ix_sources_crawl_due ON sources (last_crawled_at NULLS FIRST) WHERE enabled;
```

- The row is the persisted form of `$defs.SourceRegistryEntry`; its `allOf` rules are `ck_sources_onion_policy` and `ck_sources_non_tor_policy`. A row exports as a `SourceRegistryEntry` only when `approved_by`, `approved_at` and `candidate_id` are set; `approved_by` is rendered as the user id string.
- Approval is one transaction: set the candidate's `status = 'approved'`, insert or update the source with `candidate_id`, `approved_by`, `approved_at = now()`, write `audit_log` `source.approve`. Seeds and local corpora go through a candidate with `discovered_via = 'seed'`, so every enabled source has a reviewed rationale.
- Sources are disabled, never deleted: crawl jobs and evidence reference them with `RESTRICT`.

### 3.6 `crawl_jobs` (revision `0004`)

```sql
CREATE TABLE crawl_jobs (
  id             uuid        NOT NULL DEFAULT gen_random_uuid(),
  tenant_id      uuid        NOT NULL,
  source_id      uuid        NOT NULL,
  status         varchar(16) NOT NULL DEFAULT 'queued',
  tor_circuit_id text,
  pages_fetched  integer     NOT NULL DEFAULT 0,
  bytes_archived bigint      NOT NULL DEFAULT 0,
  error_detail   text,
  started_at     timestamptz,
  finished_at    timestamptz,
  created_at     timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT pk_crawl_jobs PRIMARY KEY (id),
  CONSTRAINT uq_crawl_jobs_tenant_id_id UNIQUE (tenant_id, id),
  CONSTRAINT fk_crawl_jobs_tenant_id_source_id_sources FOREIGN KEY (tenant_id, source_id)
    REFERENCES sources (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT ck_crawl_jobs_status CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
  CONSTRAINT ck_crawl_jobs_counters CHECK (pages_fetched >= 0 AND bytes_archived >= 0),
  CONSTRAINT ck_crawl_jobs_lifecycle CHECK (CASE status
    WHEN 'queued'    THEN started_at IS NULL AND finished_at IS NULL
    WHEN 'running'   THEN started_at IS NOT NULL AND finished_at IS NULL
    WHEN 'cancelled' THEN finished_at IS NOT NULL
    ELSE started_at IS NOT NULL AND finished_at IS NOT NULL END),
  CONSTRAINT ck_crawl_jobs_time_order CHECK (started_at IS NULL OR finished_at IS NULL OR finished_at >= started_at),
  CONSTRAINT ck_crawl_jobs_error_when_failed CHECK (status <> 'failed' OR error_detail IS NOT NULL),
  CONSTRAINT ck_crawl_jobs_error_detail_length CHECK (error_detail IS NULL OR char_length(error_detail) <= 2000),
  CONSTRAINT ck_crawl_jobs_tor_circuit_id_format CHECK (tor_circuit_id IS NULL OR tor_circuit_id ~ '^[A-Za-z0-9._:-]{1,128}$')
);
CREATE UNIQUE INDEX uq_crawl_jobs_one_active_per_source ON crawl_jobs (source_id) WHERE status IN ('queued', 'running');
CREATE INDEX ix_crawl_jobs_tenant_id_source_id_created_at ON crawl_jobs (tenant_id, source_id, created_at DESC);
CREATE INDEX ix_crawl_jobs_active ON crawl_jobs (status, created_at) WHERE status IN ('queued', 'running');
```

- `uq_crawl_jobs_one_active_per_source` makes "at most one crawl of a source at a time" a database fact, which the politeness delay and the per-source circuit budget rely on. The scheduler inserts with `ON CONFLICT DO NOTHING`.
- `tor_circuit_id` is the `IsolateSOCKSAuth` username label used for the job (ADR-001 §5), never the SOCKS password and never a control-port credential.
- `error_detail` is sanitized exactly as PR-01 `DependencyCheck.detail` (section 1.1 of the PR-01 contract) and may be up to 2000 characters.

### 3.7 `raw_documents` (revision `0005`) — immutable evidence

```sql
CREATE TABLE raw_documents (
  id                     uuid        NOT NULL DEFAULT gen_random_uuid(),
  tenant_id              uuid        NOT NULL,
  source_id              uuid,
  crawl_job_id           uuid,
  content_sha256         char(64)    NOT NULL,
  content_type           text        NOT NULL,
  byte_size              bigint      NOT NULL,
  minio_bucket           text        NOT NULL,
  minio_object_key       text        NOT NULL,
  warc_object_key        text,
  screenshot_object_key  text,
  normalized_text_sha256 char(64),
  text_excerpt           text,
  metadata_json          jsonb       NOT NULL DEFAULT '{}'::jsonb,
  captured_at            timestamptz NOT NULL,
  created_at             timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT pk_raw_documents PRIMARY KEY (id),
  CONSTRAINT uq_raw_documents_tenant_id_id UNIQUE (tenant_id, id),
  CONSTRAINT uq_raw_documents_tenant_id_content_sha256 UNIQUE (tenant_id, content_sha256),
  CONSTRAINT fk_raw_documents_tenant_id_source_id_sources FOREIGN KEY (tenant_id, source_id)
    REFERENCES sources (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT fk_raw_documents_tenant_id_crawl_job_id_crawl_jobs FOREIGN KEY (tenant_id, crawl_job_id)
    REFERENCES crawl_jobs (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT ck_raw_documents_content_sha256_hex CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
  CONSTRAINT ck_raw_documents_normalized_text_sha256_hex CHECK (
    normalized_text_sha256 IS NULL OR normalized_text_sha256 ~ '^[0-9a-f]{64}$'),
  CONSTRAINT ck_raw_documents_content_type CHECK (content_type IN ('text/html', 'application/xhtml+xml',
    'text/plain', 'text/csv', 'application/json', 'image/png', 'image/jpeg', 'image/webp')),
  CONSTRAINT ck_raw_documents_byte_size CHECK (byte_size >= 0),
  CONSTRAINT ck_raw_documents_minio_bucket_format CHECK (minio_bucket ~ '^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$'),
  CONSTRAINT ck_raw_documents_object_key_layout CHECK (
    minio_object_key = 'tenants/' || tenant_id::text || '/sha256/' || content_sha256 || '/raw'),
  CONSTRAINT ck_raw_documents_warc_key_layout CHECK (warc_object_key IS NULL
    OR warc_object_key = 'tenants/' || tenant_id::text || '/sha256/' || content_sha256 || '.warc.gz'),
  CONSTRAINT ck_raw_documents_screenshot_key_layout CHECK (screenshot_object_key IS NULL
    OR screenshot_object_key = 'tenants/' || tenant_id::text || '/sha256/' || content_sha256 || '.png'),
  CONSTRAINT ck_raw_documents_text_pair CHECK ((text_excerpt IS NULL) = (normalized_text_sha256 IS NULL)),
  CONSTRAINT ck_raw_documents_text_excerpt_length CHECK (text_excerpt IS NULL OR char_length(text_excerpt) <= 4096),
  CONSTRAINT ck_raw_documents_metadata_object CHECK (jsonb_typeof(metadata_json) = 'object'),
  CONSTRAINT ck_raw_documents_crawl_has_source CHECK (crawl_job_id IS NULL OR source_id IS NOT NULL)
);
CREATE TRIGGER trg_raw_documents_frozen BEFORE UPDATE ON raw_documents
  FOR EACH ROW EXECUTE FUNCTION sf_guard_columns('frozen', 'id', 'tenant_id', 'source_id', 'crawl_job_id',
    'content_sha256', 'content_type', 'byte_size', 'minio_bucket', 'minio_object_key', 'metadata_json',
    'captured_at', 'created_at');
CREATE TRIGGER trg_raw_documents_write_once BEFORE UPDATE ON raw_documents
  FOR EACH ROW EXECUTE FUNCTION sf_guard_columns('write_once', 'warc_object_key', 'screenshot_object_key',
    'normalized_text_sha256', 'text_excerpt');
CREATE TRIGGER trg_raw_documents_no_delete BEFORE DELETE ON raw_documents
  FOR EACH ROW EXECUTE FUNCTION sf_forbid_mutation('purgeable');
CREATE TRIGGER trg_raw_documents_no_truncate BEFORE TRUNCATE ON raw_documents
  FOR EACH STATEMENT EXECUTE FUNCTION sf_forbid_mutation();
CREATE INDEX ix_raw_documents_tenant_id_source_id_captured_at ON raw_documents (tenant_id, source_id, captured_at DESC);
CREATE INDEX ix_raw_documents_tenant_id_crawl_job_id ON raw_documents (tenant_id, crawl_job_id);
CREATE INDEX ix_raw_documents_tenant_id_captured_at ON raw_documents (tenant_id, captured_at DESC);
```

- `content_sha256` is SHA-256 of the exact captured bytes (the HTTP response body after transfer decoding, the file as read for a local corpus). `byte_size` is their length.
- Every column except the four write-once ones is frozen at insert. `warc_object_key` and `screenshot_object_key` are set by the capture step if it produced them; `normalized_text_sha256` and `text_excerpt` are set together by the normalization step (`ck_raw_documents_text_pair`). After that the row never changes.
- `normalized_text_sha256` is SHA-256 of the UTF-8 bytes of the object `…/text.txt` (section 5). Non-text captures (images) keep both text columns `NULL` and therefore cannot be cited by an evidence span (`sf_check_span_documents` requires the hash).
- `text_excerpt` is the first 4096 code points of `text.txt`, which is already redacted (ADR-002 §6). It exists for previews and the Postgres full-text fallback; it is never the span target.
- `metadata_json` keys (all optional): `final_url`, `http_status`, `charset`, `fetched_via` (`tor` | `clearnet` | `local`), `collector_version`, `normalizer_version`, `redactor_version`, `language`, `title`. Unknown keys are rejected by the writer's Pydantic model, not by the database.
- `content_type` is the allowlist of ADR-001 §5 without parameters; the charset goes to `metadata_json.charset`. Archives and executables never become evidence.
- Deduplication is per tenant on `content_sha256`: a recapture of identical bytes is `INSERT … ON CONFLICT (tenant_id, content_sha256) DO NOTHING RETURNING id`, then `SELECT id` if nothing returned. The second sighting's source, job and time are not recorded in this row; a sightings table is a later PR.
- Deletion only through the purge procedure: `SET LOCAL sentinelforge.allow_purge = 'on'`, delete or rewrite every citing `findings`/`breach_accounts` row first (found through `ix_findings_evidence_spans`), delete the row, delete its objects (governance-mode bypass), write `audit_log` `evidence.purge`.

### 3.8 `entities` (revision `0006`)

```sql
CREATE TABLE entities (
  id               uuid        NOT NULL DEFAULT gen_random_uuid(),
  tenant_id        uuid        NOT NULL,
  entity_type      varchar(16) NOT NULL,
  canonical_value  text        NOT NULL,
  normalized_value text        NOT NULL,
  metadata_json    jsonb       NOT NULL DEFAULT '{}'::jsonb,
  first_seen_at    timestamptz NOT NULL DEFAULT now(),
  last_seen_at     timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT pk_entities PRIMARY KEY (id),
  CONSTRAINT uq_entities_tenant_id_id UNIQUE (tenant_id, id),
  CONSTRAINT uq_entities_tenant_id_entity_type_normalized_value UNIQUE (tenant_id, entity_type, normalized_value),
  CONSTRAINT ck_entities_entity_type CHECK (entity_type IN ('email', 'domain', 'username', 'phone', 'ip', 'hash', 'keyword')),
  CONSTRAINT ck_entities_normalized_value CHECK (sf_normalized_value_valid(entity_type, normalized_value)),
  CONSTRAINT ck_entities_canonical_value_present CHECK (canonical_value ~ '\S' AND char_length(canonical_value) <= 1024),
  CONSTRAINT ck_entities_metadata_object CHECK (jsonb_typeof(metadata_json) = 'object'),
  CONSTRAINT ck_entities_seen_order CHECK (first_seen_at <= last_seen_at)
);
```

Normalization (`normalized_value`), applied in `sentinelforge_shared.normalize` and shared with `watchlist`:

| `entity_type` | Rule |
|---|---|
| `email` | trim, casefold the whole address, IDNA-encode the domain (`xn--`), no plus-tag stripping (a tag can be what leaked) |
| `domain` | trim, casefold, strip one trailing `.`, IDNA-encode |
| `username` | trim, casefold |
| `phone` | E.164 via `phonenumbers`, rejected when unparseable |
| `ip` | `ipaddress.ip_address(v).compressed` (IPv4 dotted quad, IPv6 compressed lowercase) |
| `hash` | lowercase hex of an artifact digest (MD5/SHA-1/SHA-256/SHA-512). **Never a password hash**: those live only in `breach_accounts.password_keyed_hash` |
| `keyword` | NFKC, casefold, collapse internal whitespace to one space, trim |

`canonical_value` is the value as first observed, for display. Upsert: `ON CONFLICT (tenant_id, entity_type, normalized_value) DO UPDATE SET last_seen_at = greatest(entities.last_seen_at, excluded.last_seen_at)`.

### 3.9 `breach_events` (revision `0006`)

```sql
CREATE TABLE breach_events (
  id              uuid        NOT NULL DEFAULT gen_random_uuid(),
  tenant_id       uuid        NOT NULL,
  external_key    text        NOT NULL,
  name            text        NOT NULL,
  title           text        NOT NULL,
  domain          text,
  breach_date     date,
  added_date      timestamptz NOT NULL,
  pwn_count       bigint      NOT NULL DEFAULT 0,
  description     text        NOT NULL DEFAULT '',
  data_classes    jsonb       NOT NULL DEFAULT '[]'::jsonb,
  is_verified     boolean     NOT NULL DEFAULT false,
  is_sensitive    boolean     NOT NULL DEFAULT false,
  source_provider varchar(32) NOT NULL,
  raw_document_id uuid,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT pk_breach_events PRIMARY KEY (id),
  CONSTRAINT uq_breach_events_tenant_id_id UNIQUE (tenant_id, id),
  CONSTRAINT uq_breach_events_tenant_id_source_provider_external_key UNIQUE (tenant_id, source_provider, external_key),
  CONSTRAINT fk_breach_events_tenant_id_raw_document_id_raw_documents FOREIGN KEY (tenant_id, raw_document_id)
    REFERENCES raw_documents (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT ck_breach_events_source_provider CHECK (source_provider IN ('hibp', 'xposedornot', 'leakcheck',
    'hudsonrock', 'local_corpus', 'darkweb')),
  CONSTRAINT ck_breach_events_external_key_present CHECK (external_key ~ '\S' AND char_length(external_key) <= 256),
  CONSTRAINT ck_breach_events_name_present CHECK (name ~ '\S' AND char_length(name) <= 512),
  CONSTRAINT ck_breach_events_title_present CHECK (title ~ '\S' AND char_length(title) <= 512),
  CONSTRAINT ck_breach_events_domain_normalized CHECK (domain IS NULL OR sf_normalized_value_valid('domain', domain)),
  CONSTRAINT ck_breach_events_pwn_count CHECK (pwn_count >= 0),
  CONSTRAINT ck_breach_events_description_length CHECK (char_length(description) <= 65536),
  CONSTRAINT ck_breach_events_data_classes CHECK (sf_jsonb_is_string_set(data_classes, '^\S(.{0,126}\S)?$')),
  CONSTRAINT ck_breach_events_corpus_evidence CHECK (
    source_provider NOT IN ('local_corpus', 'darkweb') OR raw_document_id IS NOT NULL)
);
CREATE TRIGGER trg_breach_events_updated_at BEFORE UPDATE ON breach_events
  FOR EACH ROW EXECUTE FUNCTION sf_set_updated_at();
CREATE INDEX ix_breach_events_tenant_id_domain ON breach_events (tenant_id, domain);
CREATE INDEX ix_breach_events_tenant_id_breach_date ON breach_events (tenant_id, breach_date DESC NULLS LAST);
```

- `external_key`: HIBP `Name`; XposedOrNot breach id; LeakCheck source name; Hudson Rock the stealer-log record id; `local_corpus` the `content_sha256` of the imported file; `darkweb` the `content_sha256` of the post that announced it.
- Every provider API response that creates or refreshes an event is archived as a `raw_documents` row (`application/json`, normalized to pretty-printed sorted-key JSON in `text.txt`), and `raw_document_id` points at the latest one. That is what lets a `breach_exposure` finding carry a real evidence span (section 3.11).
- `description` is stored as the provider sent it (HIBP sends HTML). It is rendered only through the web app's sanitizer and is stripped to text before indexing.
- `data_classes` uses the provider's labels (`"Email addresses"`, `"Passwords"`); mapping to a closed taxonomy is a later PR.

### 3.10 `breach_accounts` (revision `0006`)

```sql
CREATE TABLE breach_accounts (
  id                    uuid        NOT NULL DEFAULT gen_random_uuid(),
  tenant_id             uuid        NOT NULL,
  breach_event_id       uuid        NOT NULL,
  entity_id             uuid        NOT NULL,
  email_or_identifier   text        NOT NULL,
  password_keyed_hash   text,
  password_hint         text,
  password_length_class varchar(8),
  data_classes          jsonb       NOT NULL DEFAULT '[]'::jsonb,
  evidence_spans        jsonb       NOT NULL DEFAULT '[]'::jsonb,
  discovered_at         timestamptz NOT NULL,
  created_at            timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT pk_breach_accounts PRIMARY KEY (id),
  CONSTRAINT uq_breach_accounts_tenant_id_breach_event_id_entity_id UNIQUE (tenant_id, breach_event_id, entity_id),
  CONSTRAINT fk_breach_accounts_tenant_id_breach_event_id_breach_events FOREIGN KEY (tenant_id, breach_event_id)
    REFERENCES breach_events (tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT fk_breach_accounts_tenant_id_entity_id_entities FOREIGN KEY (tenant_id, entity_id)
    REFERENCES entities (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT ck_breach_accounts_identifier_present CHECK (
    email_or_identifier ~ '\S' AND char_length(email_or_identifier) <= 1024),
  CONSTRAINT ck_breach_accounts_password_keyed_hash_format CHECK (
    password_keyed_hash IS NULL OR password_keyed_hash ~ '^hmac-sha256\$v[1-9][0-9]*\$[0-9a-f]{64}$'),
  CONSTRAINT ck_breach_accounts_password_hint_format CHECK (password_hint IS NULL OR password_hint ~ '^\S\*{6}\S$'),
  CONSTRAINT ck_breach_accounts_password_length_class CHECK (
    password_length_class IS NULL OR password_length_class IN ('1-7', '8-11', '12-15', '16+')),
  CONSTRAINT ck_breach_accounts_password_metadata_requires_hash CHECK (
    (password_hint IS NULL AND password_length_class IS NULL) OR password_keyed_hash IS NOT NULL),
  CONSTRAINT ck_breach_accounts_data_classes CHECK (sf_jsonb_is_string_set(data_classes, '^\S(.{0,126}\S)?$')),
  CONSTRAINT ck_breach_accounts_evidence_spans CHECK (sf_evidence_spans_valid(evidence_spans, 0))
);
CREATE TRIGGER trg_breach_accounts_frozen BEFORE UPDATE ON breach_accounts
  FOR EACH ROW EXECUTE FUNCTION sf_guard_columns('frozen', 'id', 'tenant_id', 'breach_event_id', 'entity_id',
    'password_keyed_hash', 'evidence_spans', 'created_at');
CREATE CONSTRAINT TRIGGER trg_breach_accounts_span_documents AFTER INSERT OR UPDATE ON breach_accounts
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION sf_check_span_documents();
CREATE INDEX ix_breach_accounts_tenant_id_entity_id ON breach_accounts (tenant_id, entity_id);
CREATE INDEX ix_breach_accounts_tenant_id_password_keyed_hash ON breach_accounts (tenant_id, password_keyed_hash)
  WHERE password_keyed_hash IS NOT NULL;
```

- **No cleartext password, ever.** `password_keyed_hash` is `hmac-sha256$v<key version>$<hex>`: HMAC-SHA-256 over the UTF-8 password with the key `EVIDENCE_HMAC_KEYS[v]`. The strict pattern means a cleartext value cannot be written into the column by mistake. The same HMAC tags redaction markers in `text.txt`, so "this password was reused across breaches" is an equality join on this index.
- `password_hint` is the first character, six `*`, the last character (`p******d`), only when the password is at least 3 characters and both ends are non-whitespace; otherwise `NULL`. `password_length_class` buckets the length in code points.
- `email_or_identifier` is the identifier exactly as it appeared in the source (it may differ from the entity's normalized value). It is not indexed in OpenSearch (section 7).
- `evidence_spans` may be empty only when the account came from a provider API that returns no per-account document; the provenance is then `breach_events.raw_document_id`.
- Deleting a breach event deletes its accounts (`CASCADE`), but only when no finding references the event (`findings` → `breach_events` is `RESTRICT`).

### 3.11 `findings` (revision `0006`)

```sql
CREATE TABLE findings (
  id              uuid             NOT NULL DEFAULT gen_random_uuid(),
  tenant_id       uuid             NOT NULL,
  finding_type    varchar(32)      NOT NULL,
  title           text             NOT NULL,
  summary         text             NOT NULL,
  severity        varchar(16)      NOT NULL,
  risk_score      double precision NOT NULL,
  risk_breakdown  jsonb            NOT NULL,
  confidence      double precision NOT NULL,
  entity_id       uuid,
  breach_event_id uuid,
  raw_document_id uuid,
  evidence_spans  jsonb            NOT NULL,
  llm_run_id      uuid,
  status          varchar(32)      NOT NULL DEFAULT 'open',
  fingerprint     char(64)         NOT NULL,
  discovered_at   timestamptz      NOT NULL,
  created_at      timestamptz      NOT NULL DEFAULT now(),
  updated_at      timestamptz      NOT NULL DEFAULT now(),
  CONSTRAINT pk_findings PRIMARY KEY (id),
  CONSTRAINT uq_findings_tenant_id_id UNIQUE (tenant_id, id),
  CONSTRAINT uq_findings_tenant_id_fingerprint UNIQUE (tenant_id, fingerprint),
  CONSTRAINT fk_findings_tenant_id_entity_id_entities FOREIGN KEY (tenant_id, entity_id)
    REFERENCES entities (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT fk_findings_tenant_id_breach_event_id_breach_events FOREIGN KEY (tenant_id, breach_event_id)
    REFERENCES breach_events (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT fk_findings_tenant_id_raw_document_id_raw_documents FOREIGN KEY (tenant_id, raw_document_id)
    REFERENCES raw_documents (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT fk_findings_tenant_id_llm_run_id_llm_runs FOREIGN KEY (tenant_id, llm_run_id)
    REFERENCES llm_runs (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT ck_findings_finding_type CHECK (finding_type IN ('breach_exposure', 'darkweb_mention', 'paste_leak', 'stealer_log')),
  CONSTRAINT ck_findings_severity CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
  CONSTRAINT ck_findings_status CHECK (status IN ('open', 'triaged', 'resolved', 'false_positive')),
  CONSTRAINT ck_findings_title_present CHECK (title ~ '\S' AND char_length(title) <= 512),
  CONSTRAINT ck_findings_summary_present CHECK (summary ~ '\S' AND char_length(summary) <= 16384),
  CONSTRAINT ck_findings_risk_score CHECK (risk_score BETWEEN 0 AND 100),
  CONSTRAINT ck_findings_confidence CHECK (confidence BETWEEN 0 AND 1),
  CONSTRAINT ck_findings_risk_breakdown CHECK (jsonb_typeof(risk_breakdown) = 'object' AND risk_breakdown <> '{}'::jsonb),
  CONSTRAINT ck_findings_evidence_spans CHECK (sf_evidence_spans_valid(evidence_spans, 1)),
  CONSTRAINT ck_findings_anchor CHECK (CASE finding_type
    WHEN 'breach_exposure' THEN breach_event_id IS NOT NULL
    ELSE raw_document_id IS NOT NULL END),
  CONSTRAINT ck_findings_fingerprint_hex CHECK (fingerprint ~ '^[0-9a-f]{64}$')
);
CREATE TRIGGER trg_findings_updated_at BEFORE UPDATE ON findings
  FOR EACH ROW EXECUTE FUNCTION sf_set_updated_at();
CREATE TRIGGER trg_findings_frozen BEFORE UPDATE ON findings
  FOR EACH ROW EXECUTE FUNCTION sf_guard_columns('frozen', 'id', 'tenant_id', 'finding_type', 'fingerprint',
    'entity_id', 'breach_event_id', 'raw_document_id', 'evidence_spans', 'llm_run_id', 'discovered_at', 'created_at');
CREATE CONSTRAINT TRIGGER trg_findings_span_documents AFTER INSERT OR UPDATE ON findings
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION sf_check_span_documents();
CREATE INDEX ix_findings_triage ON findings (tenant_id, status, severity, discovered_at DESC);
CREATE INDEX ix_findings_open_by_risk ON findings (tenant_id, risk_score DESC) WHERE status IN ('open', 'triaged');
CREATE INDEX ix_findings_tenant_id_entity_id ON findings (tenant_id, entity_id);
CREATE INDEX ix_findings_tenant_id_breach_event_id ON findings (tenant_id, breach_event_id);
CREATE INDEX ix_findings_tenant_id_raw_document_id ON findings (tenant_id, raw_document_id);
```

- A finding exists only with at least one **verified** span (ADR-001 §6.3): the worker verifies `excerpt_sha256 == sha256(text[start_char:end_char].encode())` against the `text.txt` whose SHA-256 equals `normalized_text_sha256`, before the insert. The database checks the shape (`ck_findings_evidence_spans`) and that each cited document exists, belongs to the tenant and carries text (`trg_findings_span_documents`, checked at commit); it cannot reach MinIO, so the byte check stays in code. Unverified claims are not stored in this table.
- `fingerprint` = SHA-256 hex of the UTF-8 string `finding_type|entity_id|breach_event_id|raw_document_id`, each id in canonical lowercase form or the empty string when `NULL`. Insert is `ON CONFLICT (tenant_id, fingerprint) DO NOTHING`; a Celery retry is therefore a no-op.
- `risk_score` is computed by the deterministic scorer (ADR-001 §6.7) and `risk_breakdown` is its full input → contribution map, including `scorer_version`. `severity` is derived from `risk_score` by the scorer: `critical` ≥ 90, `high` ≥ 70, `medium` ≥ 40, `low` ≥ 10, else `info`. Re-scoring is an explicit `UPDATE` of `risk_score`, `risk_breakdown`, `severity`, `confidence`; everything that names the evidence is frozen.
- `title` and `summary` may be model-written (`llm_run_id` set); they are never the source of a fact and are displayed beside the cited spans.
- Status changes write `audit_log` `finding.status_change` with `{from, to}` in `details_json`.

### 3.12 `watchlist` (revision `0007`)

```sql
CREATE TABLE watchlist (
  id               uuid        NOT NULL DEFAULT gen_random_uuid(),
  tenant_id        uuid        NOT NULL,
  watch_type       varchar(16) NOT NULL,
  value            text        NOT NULL,
  normalized_value text        NOT NULL,
  description      text,
  enabled          boolean     NOT NULL DEFAULT true,
  created_by       uuid,
  created_at       timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT pk_watchlist PRIMARY KEY (id),
  CONSTRAINT uq_watchlist_tenant_id_id UNIQUE (tenant_id, id),
  CONSTRAINT uq_watchlist_tenant_id_watch_type_normalized_value UNIQUE (tenant_id, watch_type, normalized_value),
  CONSTRAINT fk_watchlist_tenant_id_created_by_users FOREIGN KEY (tenant_id, created_by)
    REFERENCES users (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT ck_watchlist_watch_type CHECK (watch_type IN ('domain', 'email', 'keyword', 'ip')),
  CONSTRAINT ck_watchlist_normalized_value CHECK (sf_normalized_value_valid(watch_type, normalized_value)),
  CONSTRAINT ck_watchlist_value_present CHECK (value ~ '\S' AND char_length(value) <= 1024),
  CONSTRAINT ck_watchlist_description_length CHECK (description IS NULL OR char_length(description) <= 2000)
);
CREATE INDEX ix_watchlist_enabled ON watchlist (tenant_id, watch_type) WHERE enabled;
```

The watchlist is the authorization boundary of ADR-001 §1: it lists only the organization's own domains, addresses, brands and IP space. Normalization is the `entities` table's, so a watch term and a matching entity compare equal by `(watch_type, normalized_value)` = `(entity_type, normalized_value)`.

### 3.13 `alert_rules` (revision `0007`)

```sql
CREATE TABLE alert_rules (
  id               uuid        NOT NULL DEFAULT gen_random_uuid(),
  tenant_id        uuid        NOT NULL,
  name             text        NOT NULL,
  rule_type        varchar(32) NOT NULL,
  conditions_json  jsonb       NOT NULL DEFAULT '{}'::jsonb,
  cooldown_seconds integer     NOT NULL DEFAULT 300,
  channels_json    jsonb       NOT NULL,
  enabled          boolean     NOT NULL DEFAULT true,
  created_by       uuid,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT pk_alert_rules PRIMARY KEY (id),
  CONSTRAINT uq_alert_rules_tenant_id_id UNIQUE (tenant_id, id),
  CONSTRAINT uq_alert_rules_tenant_id_name UNIQUE (tenant_id, name),
  CONSTRAINT fk_alert_rules_tenant_id_created_by_users FOREIGN KEY (tenant_id, created_by)
    REFERENCES users (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT ck_alert_rules_rule_type CHECK (rule_type IN ('keyword', 'source', 'risk_threshold', 'new_finding')),
  CONSTRAINT ck_alert_rules_name_present CHECK (name ~ '\S' AND char_length(name) <= 200),
  CONSTRAINT ck_alert_rules_conditions_object CHECK (jsonb_typeof(conditions_json) = 'object'),
  CONSTRAINT ck_alert_rules_cooldown CHECK (cooldown_seconds BETWEEN 0 AND 604800),
  CONSTRAINT ck_alert_rules_channels CHECK (sf_alert_channels_valid(channels_json))
);
CREATE TRIGGER trg_alert_rules_updated_at BEFORE UPDATE ON alert_rules
  FOR EACH ROW EXECUTE FUNCTION sf_set_updated_at();
CREATE INDEX ix_alert_rules_enabled ON alert_rules (tenant_id, rule_type) WHERE enabled;
```

- `channels_json` is `[{"channel": "slack", "destination_ref": "secops"}, …]`. A `destination_ref` names a destination configured in the environment (`ALERT_<CHANNEL>_<REF>`, e.g. `ALERT_SLACK_SECOPS`, a `SecretStr`). Webhook URLs and tokens are credentials and never enter the database; the check makes an inline URL unrepresentable.
- `conditions_json` per `rule_type` (validated by a Pydantic discriminated union in `packages/shared`, not by the database): `keyword` → `{"watchlist_ids": [uuid…]}` or `{"terms": [str…]}`; `source` → `{"source_ids": [uuid…]}`; `risk_threshold` → `{"min_risk_score": 0..100, "finding_types": [...]?}`; `new_finding` → `{"finding_types": [...]?, "min_severity": "..."?}`.

### 3.14 `notifications` (revision `0007`)

```sql
CREATE TABLE notifications (
  id            uuid        NOT NULL DEFAULT gen_random_uuid(),
  tenant_id     uuid        NOT NULL,
  alert_rule_id uuid,
  finding_id    uuid,
  channel       varchar(16) NOT NULL,
  dedupe_key    text        NOT NULL,
  status        varchar(16) NOT NULL DEFAULT 'pending',
  error_detail  text,
  sent_at       timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT pk_notifications PRIMARY KEY (id),
  CONSTRAINT uq_notifications_tenant_id_dedupe_key UNIQUE (tenant_id, dedupe_key),
  CONSTRAINT fk_notifications_tenant_id_alert_rule_id_alert_rules FOREIGN KEY (tenant_id, alert_rule_id)
    REFERENCES alert_rules (tenant_id, id) ON DELETE SET NULL (alert_rule_id),
  CONSTRAINT fk_notifications_tenant_id_finding_id_findings FOREIGN KEY (tenant_id, finding_id)
    REFERENCES findings (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT ck_notifications_channel CHECK (channel IN ('email', 'webhook', 'slack', 'teams')),
  CONSTRAINT ck_notifications_status CHECK (status IN ('pending', 'sent', 'failed', 'suppressed')),
  CONSTRAINT ck_notifications_dedupe_key_hex CHECK (dedupe_key ~ '^[0-9a-f]{64}$'),
  CONSTRAINT ck_notifications_status_consistent CHECK (CASE status
    WHEN 'sent'   THEN sent_at IS NOT NULL AND error_detail IS NULL
    WHEN 'failed' THEN sent_at IS NULL AND error_detail IS NOT NULL
    ELSE sent_at IS NULL END),
  CONSTRAINT ck_notifications_error_detail_length CHECK (error_detail IS NULL OR char_length(error_detail) <= 2000)
);
CREATE INDEX ix_notifications_tenant_id_finding_id ON notifications (tenant_id, finding_id);
CREATE INDEX ix_notifications_cooldown ON notifications (tenant_id, alert_rule_id, channel, created_at DESC)
  WHERE status = 'sent';
CREATE INDEX ix_notifications_pending ON notifications (created_at) WHERE status = 'pending';
```

- `dedupe_key` = SHA-256 hex of `tenant_id|alert_rule_id|finding_id|channel|destination_ref`. One (rule, finding, destination) pair notifies at most once, ever; the insert is `ON CONFLICT DO NOTHING`.
- Cooldown: before insert, the dispatcher looks for a `sent` row of the same rule and channel newer than `now() - cooldown_seconds` (`ix_notifications_cooldown`). If one exists the new row is inserted with `status = 'suppressed'` and the finding is batched into the next digest.
- `ON DELETE SET NULL (alert_rule_id)` (PostgreSQL 15+ column list) keeps the history when a rule is deleted without nulling `tenant_id`, which a plain `SET NULL` on a composite key would do.
- `error_detail` is sanitized as in `crawl_jobs` and never contains the destination URL.

## 4. Foreign-key matrix

| Child → parent | On delete | Why |
|---|---|---|
| `audit_log.actor_user_id` → `users` | RESTRICT | users are deactivated, never deleted |
| `sources.approved_by`, `watchlist.created_by`, `alert_rules.created_by` → `users` | RESTRICT | same |
| `source_candidates.llm_run_id`, `findings.llm_run_id` → `llm_runs` | RESTRICT | provenance must outlive what it explains |
| `sources.candidate_id` → `source_candidates` | RESTRICT | the reviewed rationale of an enabled source |
| `crawl_jobs.source_id`, `raw_documents.source_id` → `sources` | RESTRICT | sources are disabled, never deleted |
| `raw_documents.crawl_job_id` → `crawl_jobs` | RESTRICT | chain of custody |
| `breach_events.raw_document_id`, `findings.raw_document_id` → `raw_documents` | RESTRICT | evidence leaves only through the purge procedure |
| `breach_accounts.breach_event_id` → `breach_events` | CASCADE | accounts have no meaning without their event |
| `breach_accounts.entity_id`, `findings.entity_id` → `entities` | RESTRICT | |
| `findings.breach_event_id` → `breach_events` | RESTRICT | a finding pins its event |
| `notifications.alert_rule_id` → `alert_rules` | SET NULL (`alert_rule_id`) | delivery history survives rule deletion |
| `notifications.finding_id` → `findings` | RESTRICT | findings are closed by status, never deleted |

Every foreign key is composite on `(tenant_id, <column>)` and uses the default `MATCH SIMPLE`, so a `NULL` reference is not checked. `ON UPDATE` is the default `NO ACTION`; ids are never updated.

## 5. MinIO object storage

### 5.1 Buckets

| Bucket (default name) | Env var | Object lock | Versioning | Written by | Read by |
|---|---|---|---|---|---|
| `sentinelforge-evidence` | `MINIO_BUCKET_EVIDENCE` (exists) | enabled at creation, no default retention in PR-02 | on (implied by lock) | worker | api (presigned), worker |
| `sentinelforge-warc` | `MINIO_BUCKET_WARC` | enabled at creation | on | worker | api (presigned, admin) |
| `sentinelforge-screenshots` | `MINIO_BUCKET_SCREENSHOTS` | enabled at creation | on | worker | api (presigned) |
| `sentinelforge-reports` | `MINIO_BUCKET_REPORTS` | off | on | worker | api (presigned) |

The api lifespan creates all four idempotently, the first three with `ObjectLockEnabledForBucket=true`, because MinIO cannot turn object lock on for an existing bucket. Readiness (`checks.minio`) reports `error` when any bucket is missing or when one of the three evidence buckets has no object-lock configuration, with `detail` naming the bucket. No bucket has an anonymous policy; every read the web app makes is a presigned `GET` with a 300-second expiry, generated by the api after an authorization check and, for `raw` objects, an `audit_log` `evidence.raw_download` entry.

A PR-01 deployment already has `sentinelforge-evidence` without object lock. PR-01 wrote nothing into it, so the runbook step is: stop the stack, remove the empty bucket, start the api, which recreates it with lock.

### 5.2 Object keys

All keys start with `tenants/<tenant_id>/`; `<sha>` is the document's `content_sha256`.

| Bucket | Key | Content-Type | Content |
|---|---|---|---|
| evidence | `tenants/<tenant_id>/sha256/<sha>/raw` | `raw_documents.content_type` | the captured bytes, unchanged |
| evidence | `tenants/<tenant_id>/sha256/<sha>/text.txt` | `text/plain; charset=utf-8` | normalized and redacted text (5.3); the only span target |
| warc | `tenants/<tenant_id>/sha256/<sha>.warc.gz` | `application/warc` | WARC/1.1, gzip per record: `request`, `response`, `metadata` (collector version, Tor/clearnet, circuit label), `WARC-Payload-Digest: sha256:<base32>` |
| screenshots | `tenants/<tenant_id>/sha256/<sha>.png` | `image/png` | full-page render of the captured HTML |
| reports | `tenants/<tenant_id>/reports/<report_id>/<YYYYMMDDTHHMMSSZ>.pdf` | `application/pdf` | rendered report |
| reports | `tenants/<tenant_id>/reports/<report_id>/<YYYYMMDDTHHMMSSZ>.manifest.json` | `application/json` | finding ids, evidence `content_sha256`/`normalized_text_sha256` values and the PDF's SHA-256 |

The `raw_documents` check constraints pin the evidence, WARC and screenshot keys to `content_sha256` and `tenant_id`, so a row cannot point at another document's object. `report_id` belongs to the reports table of a later PR.

Every PUT carries `x-amz-checksum-sha256` (base64 of the SHA-256) so MinIO rejects a corrupted upload, plus user metadata `x-amz-meta-sf-tenant-id` and `x-amz-meta-sf-sha256` (hex of the object's own bytes).

### 5.3 `text.txt` normalization

Produced once per document by the worker's normalizer and never rewritten:

1. Decode with `metadata_json.charset` (fallback: detection, then UTF-8 with replacement); HTML/XHTML → visible text in document order, block elements separated by `\n`; JSON → `json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False)`; CSV and text as decoded.
2. Unicode NFC, line endings `\n`, no BOM, trailing whitespace stripped per line.
3. Redaction: every credential value the extractor recognizes (password field of a combo line, session token, API key, private key block) is replaced by `[REDACTED:<kind>:<first 8 hex of its HMAC>]`, `<kind>` ∈ `password|token|apikey|privkey`. Redaction happens before any offset is computed, so spans, excerpts, search and LLM prompts all see the same redacted text.
4. `normalized_text_sha256` = SHA-256 of the resulting UTF-8 bytes; `text_excerpt` = its first 4096 code points.

`normalizer_version` and `redactor_version` go into `metadata_json`. A later redactor does not rewrite old text; re-processing a document means purge and re-ingest.

### 5.4 Write order

1. HEAD each target key. If it exists with the same `sf-sha256`, skip the PUT (content addressing makes a recapture idempotent). If it exists with a different `sf-sha256`, fail the task and log an integrity alarm.
2. PUT `raw`, then `text.txt`, WARC and screenshot when produced.
3. Insert the `raw_documents` row (with the text columns if normalization ran in the same task, otherwise set later through the write-once columns).

An object without a row is harmless and is reaped by a reconciler (later PR); a row without its object is never written.

## 6. PostgreSQL search indexes (revision `0008`)

Used by the api when `OPENSEARCH_URL` is unset, and for exact and fuzzy lookups in any case. Text search uses the `simple` configuration: the corpus is multilingual and full of handles, hashes and domains that an English stemmer would mangle.

```sql
CREATE INDEX ix_raw_documents_text_tsv ON raw_documents
  USING gin (to_tsvector('simple'::regconfig, coalesce(text_excerpt, '')));
CREATE INDEX ix_raw_documents_metadata_json ON raw_documents USING gin (metadata_json jsonb_path_ops);

CREATE INDEX ix_entities_normalized_value_trgm ON entities USING gin (normalized_value gin_trgm_ops);

CREATE INDEX ix_breach_events_text_tsv ON breach_events
  USING gin (to_tsvector('simple'::regconfig, name || ' ' || title || ' ' || description));
CREATE INDEX ix_breach_events_name_trgm ON breach_events USING gin (name gin_trgm_ops);
CREATE INDEX ix_breach_events_domain_trgm ON breach_events USING gin (domain gin_trgm_ops);
CREATE INDEX ix_breach_events_data_classes ON breach_events USING gin (data_classes jsonb_path_ops);

CREATE INDEX ix_findings_text_tsv ON findings
  USING gin (to_tsvector('simple'::regconfig, title || ' ' || summary));
CREATE INDEX ix_findings_title_trgm ON findings USING gin (title gin_trgm_ops);
CREATE INDEX ix_findings_evidence_spans ON findings USING gin (evidence_spans jsonb_path_ops);
```

A query uses an expression index only when its expression is textually identical. The query builder in `sentinelforge_shared.db.search` owns these expressions and is the only code that emits them:

| Need | Predicate |
|---|---|
| full text in documents | `to_tsvector('simple'::regconfig, coalesce(text_excerpt, '')) @@ websearch_to_tsquery('simple', :q)` |
| full text in findings | `to_tsvector('simple'::regconfig, title || ' ' || summary) @@ websearch_to_tsquery('simple', :q)` |
| full text in breaches | `to_tsvector('simple'::regconfig, name || ' ' || title || ' ' || description) @@ websearch_to_tsquery('simple', :q)` |
| fuzzy / substring entity | `normalized_value ILIKE '%' || :q || '%'` or `normalized_value % :q` (trigram) |
| findings citing a document | `evidence_spans @> jsonb_build_array(jsonb_build_object('document_id', :doc_id))` |
| breaches exposing a class | `data_classes @> jsonb_build_array(:class)` |

Every predicate is combined with `tenant_id = :tenant_id`. The GIN indexes do not lead with `tenant_id` (that needs `btree_gin`, a second extension); PostgreSQL combines them with the btree tenant indexes through a bitmap AND. The Postgres fallback searches only the 4096-character excerpt of a document; full-document search needs OpenSearch.

## 7. OpenSearch index contract

OpenSearch is optional and derived: Postgres is the source of truth and every index can be rebuilt from it. PR-02 fixes the mappings; the PR that deploys the service adds the idempotent bootstrap that sends them.

The canonical mappings are the four files in [`infra/opensearch/mappings/`](../../infra/opensearch/mappings/). Each is a complete create-index body (`settings` + `mappings`) that is sent unchanged with `PUT /<index>`; this section does not repeat them, and when it and a file disagree the file wins. [`infra/opensearch/README.md`](../../infra/opensearch/README.md) documents the analyzers, the mapping rules, the index lifecycle and the Postgres full-text mirror used when OpenSearch is not deployed.

| File | Alias | Concrete index | Source table |
|---|---|---|---|
| [`raw_documents.json`](../../infra/opensearch/mappings/raw_documents.json) | `sf-raw-documents` | `sf-raw-documents-v<N>` | `raw_documents` (redacted `text.txt`, never the `raw` object) |
| [`findings.json`](../../infra/opensearch/mappings/findings.json) | `sf-findings` | `sf-findings-v<N>` | `findings` |
| [`breach_events.json`](../../infra/opensearch/mappings/breach_events.json) | `sf-breach-events` | `sf-breach-events-v<N>` | `breach_events` |
| [`source_candidates.json`](../../infra/opensearch/mappings/source_candidates.json) | `sf-source-candidates` | `sf-source-candidates-v<N>` | `source_candidates` |

- **Versioning:** application code reads and writes only through the alias. A mapping change bumps `_meta.schema_version` in the file, creates `v<N+1>`, reindexes from Postgres and swaps the alias in one `_aliases` call.
- **Tenancy:** one index per kind for all tenants. Every file carries the tenant as the `organization_id` keyword, populated from the row's `tenant_id`, and every query is wrapped in `bool.filter: [{term: {organization_id}}]` by the single query builder. Per-tenant indices are rejected (ADR-002 §9).
- **Ids:** `_id` = the Postgres `id`; indexing is a PUT by id and therefore idempotent.
- **Sync:** Postgres is written first; a failed index call retries and never rolls back Postgres. Any index can be rebuilt from Postgres in `id` order.
- **Never indexed:** `breach_accounts` (identifiers and password hashes), `users`, `audit_log`, `llm_runs`, any `raw` object, any unredacted text. A leaked secret is referenced only by `findings.secret.fingerprint_sha256`.
- **Mapping is `dynamic: strict`** at the root and on every object, so an unknown field fails the index call instead of silently growing the mapping.
- **Single node:** the files default to one shard and one replica; a single-node deployment creates each index with `number_of_replicas: 0`, otherwise the cluster stays yellow.

## 8. Alembic revision strategy

### 8.1 Layout

- ORM models: `packages/shared/sentinelforge_shared/db/` — `base.py` (`Base`, `NAMING_CONVENTION`), `enums.py` (Python `StrEnum`s mirroring every closed set above), `models.py`. Both api and worker import them; neither app defines tables.
- Migrations: `apps/api/alembic/versions/`, owned by the api (ADR-001 §3). `env.py` sets `target_metadata = Base.metadata`, `compare_type=True`, and an `include_object` hook that skips the expression indexes of section 6 and the partial unique index `uq_crawl_jobs_one_active_per_source` (autogenerate cannot compare them).
- `alembic.ini`: `file_template = %%(rev)s_%%(slug)s`. Revision ids are four-digit sequence numbers passed with `--rev-id`; the chain is linear. CI fails when `alembic heads` prints more than one head, so two PRs that both add `0009` conflict visibly and one renumbers.
- Revisions are hand-written. Autogenerate is used only as a diff check (`alembic check`), never committed unreviewed.
- Enum columns in the ORM: `sa.Enum(<StrEnum>, native_enum=False, create_constraint=False, length=<n>, values_callable=lambda e: [m.value for m in e], validate_strings=True)`; the `CHECK` is declared explicitly as `sa.CheckConstraint(..., name="<suffix>")` so its name follows the convention.

### 8.2 The chain

| Rev | Slug | Upgrade creates | Downgrade drops |
|---|---|---|---|
| `0001` | `extensions_and_functions` | `CREATE EXTENSION IF NOT EXISTS pg_trgm`; the 8 functions of section 2 | the 8 functions (`DROP FUNCTION … RESTRICT`); the extension stays |
| `0002` | `identity_and_audit` | `users`, `audit_log`, their triggers and indexes | `audit_log`, `users` |
| `0003` | `llm_runs` | `llm_runs` | `llm_runs` |
| `0004` | `sources` | `source_candidates`, `sources`, `crawl_jobs` | `crawl_jobs`, `sources`, `source_candidates` |
| `0005` | `evidence` | `raw_documents` | `raw_documents` |
| `0006` | `intelligence` | `entities`, `breach_events`, `breach_accounts`, `findings` | `findings`, `breach_accounts`, `breach_events`, `entities` |
| `0007` | `alerting` | `watchlist`, `alert_rules`, `notifications` | `notifications`, `alert_rules`, `watchlist` |
| `0008` | `search_indexes` | the indexes of section 6 | the indexes of section 6 |

Each revision runs in one transaction (PostgreSQL DDL is transactional) and begins with `SET LOCAL lock_timeout = '5s'` so a migration against a busy database fails fast instead of queueing every query behind its lock. Downgrades drop tables with `op.drop_table` (which drops their triggers, constraints and indexes) in reverse dependency order; no `CASCADE` anywhere, so an unexpected dependent object fails the downgrade instead of disappearing.

`pg_trgm` is not dropped on downgrade: an extension is database-scoped and may predate SENTINELFORGE or serve other schemas. It is the one object a full downgrade leaves behind, and the reversibility test excludes it by name.

### 8.3 Destructive-downgrade guard

Every downgrade of `0002`–`0007` first checks its tables with `SELECT EXISTS (SELECT 1 FROM <table>)` and raises unless Alembic was invoked with `-x allow_data_loss=true`. Downgrading an evidence or audit table of a live deployment therefore needs a deliberate flag; the CI reversibility job passes it. `0001` and `0008` hold no data and need no flag.

### 8.4 Worker readiness

The worker is built with the head revision id (`ALEMBIC_HEAD` baked at build time from `alembic heads`). Its readiness fails with `schema revision <db> behind <head>` when `alembic_version.version_num` differs, as ADR-001 §3 requires.

### 8.5 Evolving a closed set or a check

Widening an enum-like column (a new `Role`, a new `source_provider`) is one revision:

```sql
ALTER TABLE llm_runs DROP CONSTRAINT ck_llm_runs_role;
ALTER TABLE llm_runs ADD CONSTRAINT ck_llm_runs_role CHECK (role IN (..., 'new_role')) NOT VALID;
ALTER TABLE llm_runs VALIDATE CONSTRAINT ck_llm_runs_role;
```

Its downgrade restores the narrower list and fails if a row already uses the new value, which is the correct outcome. Indexes added to populated tables in later revisions use `CREATE INDEX CONCURRENTLY` inside `op.get_context().autocommit_block()`.

## 9. Mapping to the wire models

| Wire model (`sentinelforge_shared.schemas`, `source_registry.schema.json`) | Storage |
|---|---|
| `EvidenceSpan` | one element of `findings.evidence_spans` / `breach_accounts.evidence_spans`, exactly `model_dump(mode="json")`; `document_id` = `raw_documents.id` (the database narrows the wire's free string to a UUID) |
| `BreachFindingRecord` | `findings` row: `finding_id` = `id`; `source_type` = `breach_events.source_provider` for `breach_exposure`, else `sources.source_type` of the cited document; `affected_email_or_domain` = `entities.normalized_value` (entity type `email` or `domain`); `data_classes` = the `breach_accounts` row's classes, else the event's; `confidence`, `evidence_spans`, `discovered_at` as stored |
| `LLMResponse` | `llm_runs` row; `content` and `parsed_json` are not stored, `response_sha256` = SHA-256 of `content` |
| `SourceCandidate` | `source_candidates` row (+ `tenant_id`, `llm_run_id`) |
| `SourceRegistryEntry` | `sources` row with approval columns set (section 3.5) |

## 10. Acceptance checks for PR-02

Run against a throwaway PostgreSQL 16 (`postgres:16.4-alpine`, as in compose). Tests always build the schema through `alembic upgrade head`, never `Base.metadata.create_all()`, which would omit every function, trigger and expression index.

1. **Round trip.** Empty database → `upgrade head` → dump A (`pg_dump --schema-only --no-owner --no-privileges`) → `alembic check` reports no difference → `-x allow_data_loss=true downgrade base` → no table but `alembic_version` and no `sf_*` function remain → `upgrade head` → dump B; A == B.
2. **Step-wise.** For every revision r: `upgrade r`, `downgrade -1`, `upgrade r` succeeds.
3. **Guard.** With one row in `users`, `downgrade 0001` without the flag fails and leaves the schema at head.
4. **Checks.** One table-driven negative test per `ck_*` constraint (a minimal row violating only that constraint is rejected with the expected constraint name), and the source-registry golden fixtures from PR-01 load into `source_candidates`/`sources` unchanged.
5. **Immutability.** `UPDATE raw_documents SET content_sha256 = …` → `SF001`; setting `text_excerpt` + `normalized_text_sha256` from `NULL` succeeds once and the second change → `SF001`; `UPDATE`/`DELETE`/`TRUNCATE audit_log` → `SF001`; `DELETE FROM raw_documents` → `SF001` without and succeeds with `SET LOCAL sentinelforge.allow_purge = 'on'`; the same setting does not unlock `audit_log`; `UPDATE findings SET evidence_spans = …` → `SF001`, `UPDATE findings SET status = 'triaged'` succeeds and moves `updated_at`.
6. **Tenancy.** A finding of tenant A referencing an entity, document or breach event of tenant B fails with a foreign-key violation; a span citing tenant B's document fails with `SF002` at commit.
7. **Spans.** Inserting a finding and then the document it cites in one transaction commits; citing a document without text, a malformed span, an empty span list, or a span with `end_char <= start_char` fails.
8. **Secrets.** `password_keyed_hash = 'hunter2'` fails; `alert_rules.channels_json` with an `https://` destination fails; a grep of the migrations and models finds no column named `password` other than `users.password_hash` and `breach_accounts.password_*`.
9. **Idempotency.** Re-inserting a finding with the same fingerprint, a notification with the same dedupe key, and a document with the same `content_sha256` are no-ops; a second `queued` crawl job for a source is rejected.
10. **Buckets.** On a fresh MinIO the api creates the four buckets, the three evidence buckets report an object-lock configuration, and readiness is `ok`; deleting one turns `checks.minio` to `error` naming it. The implementer confirms object lock on the pinned `bitnamilegacy/minio` image; if that image cannot lock a single-drive bucket, the PR stops and the image choice goes back to review.

## 11. Follow-ups for other owners

Each item belongs to the owner of the file or system it names:

- `.env.example` and `Settings`: `MINIO_BUCKET_WARC`, `MINIO_BUCKET_SCREENSHOTS`, `MINIO_BUCKET_REPORTS` (defaults as in 5.1); `EVIDENCE_HMAC_KEYS` and `TOTP_ENCRYPTION_KEYS` (`v<n>:<base64url of ≥ 32 random bytes>`, comma-separated, the highest version is active, `SecretStr`; production startup fails if either is empty); `OPENSEARCH_URL` (optional, empty = Postgres search); `ALERT_<CHANNEL>_<REF>` destinations.
- `make.ps1`/`Makefile`: `migrate-check` target running checks 1–2 of section 10.
- Runbook: recreate the PR-01 evidence bucket with object lock (5.1); the purge procedure (3.7); HMAC/TOTP key rotation.
- Deployment: separate database roles — an owner that runs migrations and an application role with DML only and no `UPDATE`/`DELETE`/`TRUNCATE` on `audit_log`, `llm_runs`, `raw_documents` — and separate MinIO access keys for worker (write) and api (read). PR-02 enforces immutability with triggers, which the table owner can still disable; the role split closes that gap.
