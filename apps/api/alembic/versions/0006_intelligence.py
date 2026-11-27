"""intelligence

Revision ID: 0006
Revises: 0005
Create Date: 2026-11-27
"""

from collections.abc import Sequence

from alembic import op

from sentinelforge_api.db.migration_helpers import guard_data_loss, run_statements, set_lock_timeout

revision: str = "0006"
down_revision: str | Sequence[str] | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UPGRADE = [
    r"""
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
)
""",
    r"""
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
)
""",
    """
CREATE TRIGGER trg_breach_events_updated_at BEFORE UPDATE ON breach_events
  FOR EACH ROW EXECUTE FUNCTION sf_set_updated_at()
""",
    "CREATE INDEX ix_breach_events_tenant_id_domain ON breach_events (tenant_id, domain)",
    """
CREATE INDEX ix_breach_events_tenant_id_breach_date
  ON breach_events (tenant_id, breach_date DESC NULLS LAST)
""",
    r"""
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
)
""",
    """
CREATE TRIGGER trg_breach_accounts_frozen BEFORE UPDATE ON breach_accounts
  FOR EACH ROW EXECUTE FUNCTION sf_guard_columns('frozen', 'id', 'tenant_id', 'breach_event_id', 'entity_id',
    'password_keyed_hash', 'evidence_spans', 'created_at')
""",
    """
CREATE CONSTRAINT TRIGGER trg_breach_accounts_span_documents AFTER INSERT OR UPDATE ON breach_accounts
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION sf_check_span_documents()
""",
    "CREATE INDEX ix_breach_accounts_tenant_id_entity_id ON breach_accounts (tenant_id, entity_id)",
    """
CREATE INDEX ix_breach_accounts_tenant_id_password_keyed_hash
  ON breach_accounts (tenant_id, password_keyed_hash)
  WHERE password_keyed_hash IS NOT NULL
""",
    r"""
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
)
""",
    """
CREATE TRIGGER trg_findings_updated_at BEFORE UPDATE ON findings
  FOR EACH ROW EXECUTE FUNCTION sf_set_updated_at()
""",
    """
CREATE TRIGGER trg_findings_frozen BEFORE UPDATE ON findings
  FOR EACH ROW EXECUTE FUNCTION sf_guard_columns('frozen', 'id', 'tenant_id', 'finding_type', 'fingerprint',
    'entity_id', 'breach_event_id', 'raw_document_id', 'evidence_spans', 'llm_run_id', 'discovered_at', 'created_at')
""",
    """
CREATE CONSTRAINT TRIGGER trg_findings_span_documents AFTER INSERT OR UPDATE ON findings
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION sf_check_span_documents()
""",
    "CREATE INDEX ix_findings_triage ON findings (tenant_id, status, severity, discovered_at DESC)",
    """
CREATE INDEX ix_findings_open_by_risk ON findings (tenant_id, risk_score DESC)
  WHERE status IN ('open', 'triaged')
""",
    "CREATE INDEX ix_findings_tenant_id_entity_id ON findings (tenant_id, entity_id)",
    "CREATE INDEX ix_findings_tenant_id_breach_event_id ON findings (tenant_id, breach_event_id)",
    "CREATE INDEX ix_findings_tenant_id_raw_document_id ON findings (tenant_id, raw_document_id)",
]


def upgrade() -> None:
    set_lock_timeout()
    run_statements(UPGRADE)


def downgrade() -> None:
    set_lock_timeout()
    guard_data_loss(["findings", "breach_accounts", "breach_events", "entities"])
    op.drop_table("findings")
    op.drop_table("breach_accounts")
    op.drop_table("breach_events")
    op.drop_table("entities")
