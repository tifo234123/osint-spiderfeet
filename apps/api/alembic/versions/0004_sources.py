"""sources

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-27
"""

from collections.abc import Sequence

from alembic import op

from sentinelforge_api.db.migration_helpers import guard_data_loss, run_statements, set_lock_timeout

revision: str = "0004"
down_revision: str | Sequence[str] | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UPGRADE = [
    r"""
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
)
""",
    """
CREATE INDEX ix_source_candidates_review_queue
  ON source_candidates (tenant_id, status, composite_score DESC)
""",
    r"""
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
)
""",
    """
CREATE TRIGGER trg_sources_updated_at BEFORE UPDATE ON sources
  FOR EACH ROW EXECUTE FUNCTION sf_set_updated_at()
""",
    "CREATE INDEX ix_sources_crawl_due ON sources (last_crawled_at NULLS FIRST) WHERE enabled",
    """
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
)
""",
    """
CREATE UNIQUE INDEX uq_crawl_jobs_one_active_per_source ON crawl_jobs (source_id)
  WHERE status IN ('queued', 'running')
""",
    """
CREATE INDEX ix_crawl_jobs_tenant_id_source_id_created_at
  ON crawl_jobs (tenant_id, source_id, created_at DESC)
""",
    """
CREATE INDEX ix_crawl_jobs_active ON crawl_jobs (status, created_at)
  WHERE status IN ('queued', 'running')
""",
]


def upgrade() -> None:
    set_lock_timeout()
    run_statements(UPGRADE)


def downgrade() -> None:
    set_lock_timeout()
    guard_data_loss(["crawl_jobs", "sources", "source_candidates"])
    op.drop_table("crawl_jobs")
    op.drop_table("sources")
    op.drop_table("source_candidates")
