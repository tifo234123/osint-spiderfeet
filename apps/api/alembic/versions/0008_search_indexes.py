"""search indexes

Revision ID: 0008
Revises: 0007
Create Date: 2026-11-27
"""

from collections.abc import Sequence

from sentinelforge_api.db.migration_helpers import run_statements, set_lock_timeout

revision: str = "0008"
down_revision: str | Sequence[str] | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# A query uses an expression index only when its expression is textually identical,
# so these expressions are the contract the search query builder emits.
UPGRADE = [
    """
CREATE INDEX ix_raw_documents_text_tsv ON raw_documents
  USING gin (to_tsvector('simple'::regconfig, coalesce(text_excerpt, '')))
""",
    "CREATE INDEX ix_raw_documents_metadata_json ON raw_documents USING gin (metadata_json jsonb_path_ops)",
    "CREATE INDEX ix_entities_normalized_value_trgm ON entities USING gin (normalized_value gin_trgm_ops)",
    """
CREATE INDEX ix_breach_events_text_tsv ON breach_events
  USING gin (to_tsvector('simple'::regconfig, name || ' ' || title || ' ' || description))
""",
    "CREATE INDEX ix_breach_events_name_trgm ON breach_events USING gin (name gin_trgm_ops)",
    "CREATE INDEX ix_breach_events_domain_trgm ON breach_events USING gin (domain gin_trgm_ops)",
    "CREATE INDEX ix_breach_events_data_classes ON breach_events USING gin (data_classes jsonb_path_ops)",
    """
CREATE INDEX ix_findings_text_tsv ON findings
  USING gin (to_tsvector('simple'::regconfig, title || ' ' || summary))
""",
    "CREATE INDEX ix_findings_title_trgm ON findings USING gin (title gin_trgm_ops)",
    "CREATE INDEX ix_findings_evidence_spans ON findings USING gin (evidence_spans jsonb_path_ops)",
]

SEARCH_INDEXES = (
    "ix_raw_documents_text_tsv",
    "ix_raw_documents_metadata_json",
    "ix_entities_normalized_value_trgm",
    "ix_breach_events_text_tsv",
    "ix_breach_events_name_trgm",
    "ix_breach_events_domain_trgm",
    "ix_breach_events_data_classes",
    "ix_findings_text_tsv",
    "ix_findings_title_trgm",
    "ix_findings_evidence_spans",
)


def upgrade() -> None:
    set_lock_timeout()
    run_statements(UPGRADE)


def downgrade() -> None:
    set_lock_timeout()
    run_statements(f"DROP INDEX {name}" for name in reversed(SEARCH_INDEXES))
