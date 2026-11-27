"""alerting

Revision ID: 0007
Revises: 0006
Create Date: 2026-11-27
"""

from collections.abc import Sequence

from alembic import op

from sentinelforge_api.db.migration_helpers import guard_data_loss, run_statements, set_lock_timeout

revision: str = "0007"
down_revision: str | Sequence[str] | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UPGRADE = [
    r"""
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
)
""",
    "CREATE INDEX ix_watchlist_enabled ON watchlist (tenant_id, watch_type) WHERE enabled",
    r"""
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
)
""",
    """
CREATE TRIGGER trg_alert_rules_updated_at BEFORE UPDATE ON alert_rules
  FOR EACH ROW EXECUTE FUNCTION sf_set_updated_at()
""",
    "CREATE INDEX ix_alert_rules_enabled ON alert_rules (tenant_id, rule_type) WHERE enabled",
    """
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
)
""",
    "CREATE INDEX ix_notifications_tenant_id_finding_id ON notifications (tenant_id, finding_id)",
    """
CREATE INDEX ix_notifications_cooldown
  ON notifications (tenant_id, alert_rule_id, channel, created_at DESC)
  WHERE status = 'sent'
""",
    "CREATE INDEX ix_notifications_pending ON notifications (created_at) WHERE status = 'pending'",
]


def upgrade() -> None:
    set_lock_timeout()
    run_statements(UPGRADE)


def downgrade() -> None:
    set_lock_timeout()
    guard_data_loss(["notifications", "alert_rules", "watchlist"])
    op.drop_table("notifications")
    op.drop_table("alert_rules")
    op.drop_table("watchlist")
