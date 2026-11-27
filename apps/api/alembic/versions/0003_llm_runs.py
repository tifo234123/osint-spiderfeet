"""llm runs

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-27
"""

from collections.abc import Sequence

from alembic import op

from sentinelforge_api.db.migration_helpers import guard_data_loss, run_statements, set_lock_timeout

revision: str = "0003"
down_revision: str | Sequence[str] | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UPGRADE = [
    r"""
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
)
""",
    """
CREATE TRIGGER trg_llm_runs_append_only BEFORE UPDATE OR DELETE ON llm_runs
  FOR EACH ROW EXECUTE FUNCTION sf_forbid_mutation('purgeable')
""",
    """
CREATE TRIGGER trg_llm_runs_no_truncate BEFORE TRUNCATE ON llm_runs
  FOR EACH STATEMENT EXECUTE FUNCTION sf_forbid_mutation()
""",
    "CREATE INDEX ix_llm_runs_tenant_id_created_at ON llm_runs (tenant_id, created_at DESC)",
    "CREATE INDEX ix_llm_runs_created_at_cost ON llm_runs (created_at) INCLUDE (estimated_cost_usd)",
    "CREATE INDEX ix_llm_runs_tenant_id_prompt_sha256 ON llm_runs (tenant_id, prompt_sha256)",
]


def upgrade() -> None:
    set_lock_timeout()
    run_statements(UPGRADE)


def downgrade() -> None:
    set_lock_timeout()
    guard_data_loss(["llm_runs"])
    op.drop_table("llm_runs")
