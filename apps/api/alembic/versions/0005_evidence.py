"""evidence

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-27
"""

from collections.abc import Sequence

from alembic import op

from sentinelforge_api.db.migration_helpers import guard_data_loss, run_statements, set_lock_timeout

revision: str = "0005"
down_revision: str | Sequence[str] | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UPGRADE = [
    """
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
)
""",
    """
CREATE TRIGGER trg_raw_documents_frozen BEFORE UPDATE ON raw_documents
  FOR EACH ROW EXECUTE FUNCTION sf_guard_columns('frozen', 'id', 'tenant_id', 'source_id', 'crawl_job_id',
    'content_sha256', 'content_type', 'byte_size', 'minio_bucket', 'minio_object_key', 'metadata_json',
    'captured_at', 'created_at')
""",
    """
CREATE TRIGGER trg_raw_documents_write_once BEFORE UPDATE ON raw_documents
  FOR EACH ROW EXECUTE FUNCTION sf_guard_columns('write_once', 'warc_object_key', 'screenshot_object_key',
    'normalized_text_sha256', 'text_excerpt')
""",
    """
CREATE TRIGGER trg_raw_documents_no_delete BEFORE DELETE ON raw_documents
  FOR EACH ROW EXECUTE FUNCTION sf_forbid_mutation('purgeable')
""",
    """
CREATE TRIGGER trg_raw_documents_no_truncate BEFORE TRUNCATE ON raw_documents
  FOR EACH STATEMENT EXECUTE FUNCTION sf_forbid_mutation()
""",
    """
CREATE INDEX ix_raw_documents_tenant_id_source_id_captured_at
  ON raw_documents (tenant_id, source_id, captured_at DESC)
""",
    "CREATE INDEX ix_raw_documents_tenant_id_crawl_job_id ON raw_documents (tenant_id, crawl_job_id)",
    """
CREATE INDEX ix_raw_documents_tenant_id_captured_at ON raw_documents (tenant_id, captured_at DESC)
""",
]


def upgrade() -> None:
    set_lock_timeout()
    run_statements(UPGRADE)


def downgrade() -> None:
    set_lock_timeout()
    guard_data_loss(["raw_documents"])
    op.drop_table("raw_documents")
