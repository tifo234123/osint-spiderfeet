"""extensions and functions

Revision ID: 0001
Revises:
Create Date: 2026-11-27
"""

from collections.abc import Sequence

from sentinelforge_api.db.migration_helpers import run_statements, set_lock_timeout

revision: str = "0001"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UPGRADE = [
    "CREATE EXTENSION IF NOT EXISTS pg_trgm",
    r"""
CREATE FUNCTION sf_set_updated_at() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END $$
""",
    r"""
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
END $$
""",
    r"""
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
END $$
""",
    r"""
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
$$
""",
    r"""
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
END $$
""",
    r"""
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
END $$
""",
    r"""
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
END $$
""",
    r"""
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
END $$
""",
]

# pg_trgm stays: an extension is database-scoped and may serve other schemas.
DOWNGRADE = [
    "DROP FUNCTION sf_check_span_documents() RESTRICT",
    "DROP FUNCTION sf_alert_channels_valid(jsonb) RESTRICT",
    "DROP FUNCTION sf_evidence_spans_valid(jsonb, integer) RESTRICT",
    "DROP FUNCTION sf_jsonb_is_string_set(jsonb, text) RESTRICT",
    "DROP FUNCTION sf_normalized_value_valid(text, text) RESTRICT",
    "DROP FUNCTION sf_guard_columns() RESTRICT",
    "DROP FUNCTION sf_forbid_mutation() RESTRICT",
    "DROP FUNCTION sf_set_updated_at() RESTRICT",
]


def upgrade() -> None:
    set_lock_timeout()
    run_statements(UPGRADE)


def downgrade() -> None:
    set_lock_timeout()
    run_statements(DOWNGRADE)
