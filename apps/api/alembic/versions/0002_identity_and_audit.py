"""identity and audit

Revision ID: 0002
Revises: 0001
Create Date: 2026-11-27
"""

from collections.abc import Sequence

from alembic import op

from sentinelforge_api.db.migration_helpers import guard_data_loss, run_statements, set_lock_timeout

revision: str = "0002"
down_revision: str | Sequence[str] | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UPGRADE = [
    r"""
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
)
""",
    """
CREATE TRIGGER trg_users_updated_at BEFORE UPDATE ON users
  FOR EACH ROW EXECUTE FUNCTION sf_set_updated_at()
""",
    r"""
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
)
""",
    """
CREATE TRIGGER trg_audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION sf_forbid_mutation()
""",
    """
CREATE TRIGGER trg_audit_log_no_truncate BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION sf_forbid_mutation()
""",
    "CREATE INDEX ix_audit_log_tenant_id_created_at ON audit_log (tenant_id, created_at DESC)",
    """
CREATE INDEX ix_audit_log_tenant_id_resource
  ON audit_log (tenant_id, resource_type, resource_id, created_at DESC)
""",
    """
CREATE INDEX ix_audit_log_tenant_id_actor_user_id ON audit_log (tenant_id, actor_user_id, created_at DESC)
  WHERE actor_user_id IS NOT NULL
""",
]


def upgrade() -> None:
    set_lock_timeout()
    run_statements(UPGRADE)


def downgrade() -> None:
    set_lock_timeout()
    guard_data_loss(["audit_log", "users"])
    op.drop_table("audit_log")
    op.drop_table("users")
