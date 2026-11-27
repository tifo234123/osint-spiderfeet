"""ORM mapping of the 14 PR-02 tables.

The schema is built only by the Alembic revisions: functions, triggers and expression
indexes exist there and nowhere here. These classes mirror the columns, keys and checks
so that ``alembic check`` reports no drift and queries are typed.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from decimal import Decimal
from typing import Any, Final

import sqlalchemy as sa
from sentinelforge_shared.schemas import (
    AlertRuleType,
    CandidateStatus,
    CrawlJobStatus,
    Effort,
    EntityType,
    FindingStatus,
    FindingType,
    LLMProvider,
    LLMTaskType,
    NetworkTier,
    NotificationChannel,
    NotificationStatus,
    Role,
    Severity,
    SourceType,
    UserRole,
    WatchType,
)
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Mapped, mapped_column

from .base import JSONB, Base, closed_set, in_check

ACTOR_TYPES: Final = ("user", "system", "agent")
DISCOVERED_VIA: Final = ("query", "link_graph", "seed")
LLM_RUN_STATUSES: Final = ("succeeded", "failed", "budget_exceeded")
BREACH_PROVIDERS: Final = (
    "hibp",
    "xposedornot",
    "leakcheck",
    "hudsonrock",
    "local_corpus",
    "darkweb",
)
EVIDENCE_CONTENT_TYPES: Final = (
    "text/html",
    "application/xhtml+xml",
    "text/plain",
    "text/csv",
    "application/json",
    "image/png",
    "image/jpeg",
    "image/webp",
)
PASSWORD_LENGTH_CLASSES: Final = ("1-7", "8-11", "12-15", "16+")
UUID_PATTERN: Final = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
DATA_CLASS_PATTERN: Final = r"^\S(.{0,126}\S)?$"

NOW: Final = sa.text("now()")
GEN_UUID: Final = sa.text("gen_random_uuid()")
EMPTY_OBJECT: Final = sa.text("'{}'::jsonb")
EMPTY_ARRAY: Final = sa.text("'[]'::jsonb")
FALSE: Final = sa.text("false")
TRUE: Final = sa.text("true")

Double: Final[sa.types.TypeEngine[float]] = postgresql.DOUBLE_PRECISION().with_variant(
    sa.Double(), "sqlite"
)


def _pk() -> Mapped[uuid.UUID]:
    return mapped_column(sa.Uuid, primary_key=True, server_default=GEN_UUID)


def _tenant() -> Mapped[uuid.UUID]:
    return mapped_column(sa.Uuid, nullable=False)


def _created_at() -> Mapped[datetime]:
    return mapped_column(sa.DateTime(timezone=True), nullable=False, server_default=NOW)


def _updated_at() -> Mapped[datetime]:
    # Maintained by the sf_set_updated_at trigger, never by the ORM.
    return mapped_column(sa.DateTime(timezone=True), nullable=False, server_default=NOW)


def _tenant_fk(column: str, parent: str, ondelete: str = "RESTRICT") -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["tenant_id", column], [f"{parent}.tenant_id", f"{parent}.id"], ondelete=ondelete
    )


def _tenant_id_unique() -> sa.UniqueConstraint:
    return sa.UniqueConstraint("tenant_id", "id")


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = _pk()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    email: Mapped[str] = mapped_column(sa.Text, nullable=False)
    password_hash: Mapped[str] = mapped_column(sa.Text, nullable=False)
    role: Mapped[UserRole] = mapped_column(
        closed_set(UserRole, 16), nullable=False, server_default=sa.text("'viewer'")
    )
    totp_secret_encrypted: Mapped[str | None] = mapped_column(sa.Text)
    is_active: Mapped[bool] = mapped_column(sa.Boolean, nullable=False, server_default=TRUE)
    created_at: Mapped[datetime] = _created_at()
    updated_at: Mapped[datetime] = _updated_at()

    __table_args__ = (
        sa.UniqueConstraint("email"),
        _tenant_id_unique(),
        sa.CheckConstraint(in_check("role", UserRole), name="role"),
        sa.CheckConstraint("sf_normalized_value_valid('email', email)", name="email_normalized"),
        sa.CheckConstraint(
            r"password_hash ~ '^\$argon2id\$v=19\$m=[0-9]+,t=[0-9]+,p=[0-9]+"
            r"\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$'",
            name="password_hash_argon2id",
        ),
        sa.CheckConstraint(
            "totp_secret_encrypted IS NULL OR totp_secret_encrypted ~ "
            r"'^aesgcm\$v[1-9][0-9]*\$[A-Za-z0-9_-]{16}\$[A-Za-z0-9_-]+$'",
            name="totp_secret_format",
        ),
    )


class AuditLog(Base):
    """Append-only: ``sf_forbid_mutation`` rejects every UPDATE, DELETE and TRUNCATE."""

    __tablename__ = "audit_log"

    id: Mapped[uuid.UUID] = _pk()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(sa.Uuid)
    actor_type: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    action: Mapped[str] = mapped_column(sa.Text, nullable=False)
    resource_type: Mapped[str] = mapped_column(sa.Text, nullable=False)
    resource_id: Mapped[str] = mapped_column(sa.Text, nullable=False)
    details_json: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=EMPTY_OBJECT
    )
    request_id: Mapped[str | None] = mapped_column(sa.Text)
    created_at: Mapped[datetime] = _created_at()

    __table_args__ = (
        _tenant_fk("actor_user_id", "users"),
        sa.CheckConstraint(in_check("actor_type", ACTOR_TYPES), name="actor_type"),
        sa.CheckConstraint(
            "(actor_type = 'user') = (actor_user_id IS NOT NULL)", name="actor_consistent"
        ),
        sa.CheckConstraint(
            r"action ~ '^[a-z][a-z_]*(\.[a-z][a-z_]*)+$' AND char_length(action) <= 128",
            name="action_format",
        ),
        sa.CheckConstraint(
            "resource_type ~ '^[a-z][a-z_]*$' AND char_length(resource_type) <= 64",
            name="resource_type_format",
        ),
        sa.CheckConstraint(
            r"resource_id ~ '\S' AND char_length(resource_id) <= 256", name="resource_id_present"
        ),
        sa.CheckConstraint("jsonb_typeof(details_json) = 'object'", name="details_object"),
        sa.CheckConstraint(
            "request_id IS NULL OR request_id ~ '^[A-Za-z0-9._-]{1,128}$'",
            name="request_id_format",
        ),
    )


class LLMRun(Base):
    """Append-only; DELETE passes only under ``sentinelforge.allow_purge = 'on'``."""

    __tablename__ = "llm_runs"

    id: Mapped[uuid.UUID] = _pk()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    role: Mapped[Role] = mapped_column(closed_set(Role, 32), nullable=False)
    task_type: Mapped[LLMTaskType] = mapped_column(closed_set(LLMTaskType, 32), nullable=False)
    provider: Mapped[LLMProvider] = mapped_column(closed_set(LLMProvider, 32), nullable=False)
    model: Mapped[str] = mapped_column(sa.Text, nullable=False)
    effort: Mapped[Effort] = mapped_column(closed_set(Effort, 16), nullable=False)
    prompt_sha256: Mapped[str] = mapped_column(sa.CHAR(64), nullable=False)
    response_sha256: Mapped[str | None] = mapped_column(sa.CHAR(64))
    prompt_tokens: Mapped[int] = mapped_column(
        sa.Integer, nullable=False, server_default=sa.text("0")
    )
    completion_tokens: Mapped[int] = mapped_column(
        sa.Integer, nullable=False, server_default=sa.text("0")
    )
    estimated_cost_usd: Mapped[Decimal] = mapped_column(
        sa.Numeric(12, 6), nullable=False, server_default=sa.text("0")
    )
    latency_ms: Mapped[float] = mapped_column(Double, nullable=False, server_default=sa.text("0"))
    attempts: Mapped[int] = mapped_column(sa.Integer, nullable=False, server_default=sa.text("1"))
    fallback_depth: Mapped[int] = mapped_column(
        sa.Integer, nullable=False, server_default=sa.text("0")
    )
    status: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    error_detail: Mapped[str | None] = mapped_column(sa.Text)
    created_at: Mapped[datetime] = _created_at()

    __table_args__ = (
        _tenant_id_unique(),
        sa.CheckConstraint(in_check("role", Role), name="role"),
        sa.CheckConstraint(in_check("task_type", LLMTaskType), name="task_type"),
        sa.CheckConstraint(in_check("provider", LLMProvider), name="provider"),
        sa.CheckConstraint(in_check("effort", Effort), name="effort"),
        sa.CheckConstraint(r"model ~ '\S' AND char_length(model) <= 256", name="model_present"),
        sa.CheckConstraint("prompt_sha256 ~ '^[0-9a-f]{64}$'", name="prompt_sha256_hex"),
        sa.CheckConstraint(
            "response_sha256 IS NULL OR response_sha256 ~ '^[0-9a-f]{64}$'",
            name="response_sha256_hex",
        ),
        sa.CheckConstraint(
            "prompt_tokens >= 0 AND completion_tokens >= 0 AND estimated_cost_usd >= 0 "
            "AND latency_ms >= 0 AND attempts >= 0 AND fallback_depth >= 0",
            name="counters",
        ),
        sa.CheckConstraint(in_check("status", LLM_RUN_STATUSES), name="status"),
        sa.CheckConstraint(
            "CASE status WHEN 'succeeded' THEN response_sha256 IS NOT NULL "
            "AND error_detail IS NULL AND attempts >= 1 ELSE error_detail IS NOT NULL END",
            name="status_consistent",
        ),
        sa.CheckConstraint(
            "error_detail IS NULL OR char_length(error_detail) <= 2000",
            name="error_detail_length",
        ),
    )


class SourceCandidate(Base):
    __tablename__ = "source_candidates"

    id: Mapped[uuid.UUID] = _pk()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    source_type: Mapped[SourceType] = mapped_column(closed_set(SourceType, 32), nullable=False)
    network_tier: Mapped[NetworkTier] = mapped_column(closed_set(NetworkTier, 32), nullable=False)
    canonical_url_or_handle: Mapped[str] = mapped_column(sa.Text, nullable=False)
    discovered_via: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    discovery_query: Mapped[str | None] = mapped_column(sa.Text)
    reasoning: Mapped[str] = mapped_column(sa.Text, nullable=False)
    watch_term_hit_rate: Mapped[float] = mapped_column(Double, nullable=False)
    freshness_score: Mapped[float] = mapped_column(Double, nullable=False)
    link_centrality_score: Mapped[float] = mapped_column(Double, nullable=False)
    composite_score: Mapped[float] = mapped_column(Double, nullable=False)
    admission_threshold: Mapped[float] = mapped_column(
        Double, nullable=False, server_default=sa.text("0.5")
    )
    auto_scrape_eligible: Mapped[bool] = mapped_column(
        sa.Boolean, nullable=False, server_default=FALSE
    )
    status: Mapped[CandidateStatus] = mapped_column(
        closed_set(CandidateStatus, 32), nullable=False, server_default=sa.text("'discovered'")
    )
    tor_circuit_isolation_required: Mapped[bool] = mapped_column(sa.Boolean, nullable=False)
    evidence_doc_ids: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=EMPTY_ARRAY
    )
    llm_run_id: Mapped[uuid.UUID | None] = mapped_column(sa.Uuid)
    discovered_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False, server_default=NOW
    )

    __table_args__ = (
        _tenant_id_unique(),
        sa.UniqueConstraint("tenant_id", "canonical_url_or_handle"),
        _tenant_fk("llm_run_id", "llm_runs"),
        sa.CheckConstraint(in_check("source_type", SourceType), name="source_type"),
        sa.CheckConstraint(in_check("network_tier", NetworkTier), name="network_tier"),
        sa.CheckConstraint(in_check("discovered_via", DISCOVERED_VIA), name="discovered_via"),
        sa.CheckConstraint(in_check("status", CandidateStatus), name="status"),
        sa.CheckConstraint(
            r"canonical_url_or_handle ~ '^\S+$' AND char_length(canonical_url_or_handle) <= 2048",
            name="canonical_format",
        ),
        sa.CheckConstraint(
            "discovery_query IS NULL OR char_length(discovery_query) <= 1024",
            name="discovery_query_length",
        ),
        sa.CheckConstraint(
            "discovered_via <> 'query' "
            r"OR (discovery_query IS NOT NULL AND discovery_query ~ '\S')",
            name="query_when_query_discovered",
        ),
        sa.CheckConstraint(
            r"reasoning ~ '\S' AND char_length(reasoning) <= 8000", name="reasoning_present"
        ),
        sa.CheckConstraint(
            "watch_term_hit_rate BETWEEN 0 AND 1 AND freshness_score BETWEEN 0 AND 1 "
            "AND link_centrality_score BETWEEN 0 AND 1 AND composite_score BETWEEN 0 AND 1",
            name="unit_scores",
        ),
        sa.CheckConstraint("admission_threshold = 0.5", name="admission_threshold"),
        sa.CheckConstraint(
            "NOT auto_scrape_eligible OR (composite_score >= 0.5 AND status = 'approved')",
            name="auto_scrape_requires_approval",
        ),
        sa.CheckConstraint(
            "status <> 'approved' OR composite_score >= 0.5", name="approval_requires_threshold"
        ),
        sa.CheckConstraint(
            "network_tier <> 'tor_onion' OR tor_circuit_isolation_required",
            name="onion_isolation",
        ),
        sa.CheckConstraint(
            f"sf_jsonb_is_string_set(evidence_doc_ids, '{UUID_PATTERN}')",
            name="evidence_doc_ids",
        ),
    )


class Source(Base):
    __tablename__ = "sources"

    id: Mapped[uuid.UUID] = _pk()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    candidate_id: Mapped[uuid.UUID | None] = mapped_column(sa.Uuid)
    name: Mapped[str] = mapped_column(sa.Text, nullable=False)
    source_type: Mapped[SourceType] = mapped_column(closed_set(SourceType, 32), nullable=False)
    network_tier: Mapped[NetworkTier] = mapped_column(closed_set(NetworkTier, 32), nullable=False)
    canonical_url_or_handle: Mapped[str] = mapped_column(sa.Text, nullable=False)
    politeness_delay_seconds: Mapped[int] = mapped_column(
        sa.Integer, nullable=False, server_default=sa.text("10")
    )
    max_circuits_per_source: Mapped[int] = mapped_column(
        sa.Integer, nullable=False, server_default=sa.text("0")
    )
    clearnet_fallback_allowed: Mapped[bool] = mapped_column(
        sa.Boolean, nullable=False, server_default=FALSE
    )
    tor_circuit_isolation_required: Mapped[bool] = mapped_column(
        sa.Boolean, nullable=False, server_default=TRUE
    )
    composite_score: Mapped[float] = mapped_column(Double, nullable=False)
    enabled: Mapped[bool] = mapped_column(sa.Boolean, nullable=False, server_default=FALSE)
    last_crawled_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    approved_by: Mapped[uuid.UUID | None] = mapped_column(sa.Uuid)
    approved_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    created_at: Mapped[datetime] = _created_at()
    updated_at: Mapped[datetime] = _updated_at()

    __table_args__ = (
        _tenant_id_unique(),
        sa.UniqueConstraint("tenant_id", "canonical_url_or_handle"),
        sa.UniqueConstraint("tenant_id", "candidate_id"),
        _tenant_fk("candidate_id", "source_candidates"),
        _tenant_fk("approved_by", "users"),
        sa.CheckConstraint(r"name ~ '\S' AND char_length(name) <= 200", name="name_present"),
        sa.CheckConstraint(in_check("source_type", SourceType), name="source_type"),
        sa.CheckConstraint(in_check("network_tier", NetworkTier), name="network_tier"),
        sa.CheckConstraint(
            r"canonical_url_or_handle ~ '^\S+$' AND char_length(canonical_url_or_handle) <= 2048",
            name="canonical_format",
        ),
        sa.CheckConstraint("composite_score BETWEEN 0.5 AND 1", name="composite_score"),
        sa.CheckConstraint("politeness_delay_seconds BETWEEN 1 AND 86400", name="politeness_delay"),
        sa.CheckConstraint("max_circuits_per_source BETWEEN 0 AND 8", name="max_circuits"),
        sa.CheckConstraint(
            "network_tier <> 'tor_onion' OR (NOT clearnet_fallback_allowed "
            "AND tor_circuit_isolation_required AND max_circuits_per_source >= 1)",
            name="onion_policy",
        ),
        sa.CheckConstraint(
            "network_tier NOT IN ('telegram_mtproto', 'local') "
            "OR (NOT clearnet_fallback_allowed AND max_circuits_per_source = 0)",
            name="non_tor_policy",
        ),
        sa.CheckConstraint("(approved_by IS NULL) = (approved_at IS NULL)", name="approval_pair"),
        sa.CheckConstraint(
            "NOT enabled OR (approved_by IS NOT NULL AND candidate_id IS NOT NULL)",
            name="enabled_requires_approval",
        ),
    )


class CrawlJob(Base):
    __tablename__ = "crawl_jobs"

    id: Mapped[uuid.UUID] = _pk()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    source_id: Mapped[uuid.UUID] = mapped_column(sa.Uuid, nullable=False)
    status: Mapped[CrawlJobStatus] = mapped_column(
        closed_set(CrawlJobStatus, 16), nullable=False, server_default=sa.text("'queued'")
    )
    tor_circuit_id: Mapped[str | None] = mapped_column(sa.Text)
    pages_fetched: Mapped[int] = mapped_column(
        sa.Integer, nullable=False, server_default=sa.text("0")
    )
    bytes_archived: Mapped[int] = mapped_column(
        sa.BigInteger, nullable=False, server_default=sa.text("0")
    )
    error_detail: Mapped[str | None] = mapped_column(sa.Text)
    started_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    created_at: Mapped[datetime] = _created_at()

    __table_args__ = (
        _tenant_id_unique(),
        _tenant_fk("source_id", "sources"),
        sa.CheckConstraint(in_check("status", CrawlJobStatus), name="status"),
        sa.CheckConstraint("pages_fetched >= 0 AND bytes_archived >= 0", name="counters"),
        sa.CheckConstraint(
            "CASE status "
            "WHEN 'queued' THEN started_at IS NULL AND finished_at IS NULL "
            "WHEN 'running' THEN started_at IS NOT NULL AND finished_at IS NULL "
            "WHEN 'cancelled' THEN finished_at IS NOT NULL "
            "ELSE started_at IS NOT NULL AND finished_at IS NOT NULL END",
            name="lifecycle",
        ),
        sa.CheckConstraint(
            "started_at IS NULL OR finished_at IS NULL OR finished_at >= started_at",
            name="time_order",
        ),
        sa.CheckConstraint(
            "status <> 'failed' OR error_detail IS NOT NULL", name="error_when_failed"
        ),
        sa.CheckConstraint(
            "error_detail IS NULL OR char_length(error_detail) <= 2000",
            name="error_detail_length",
        ),
        sa.CheckConstraint(
            "tor_circuit_id IS NULL OR tor_circuit_id ~ '^[A-Za-z0-9._:-]{1,128}$'",
            name="tor_circuit_id_format",
        ),
    )


class RawDocument(Base):
    """Immutable evidence: every column but four write-once ones is frozen at insert."""

    __tablename__ = "raw_documents"

    id: Mapped[uuid.UUID] = _pk()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    source_id: Mapped[uuid.UUID | None] = mapped_column(sa.Uuid)
    crawl_job_id: Mapped[uuid.UUID | None] = mapped_column(sa.Uuid)
    content_sha256: Mapped[str] = mapped_column(sa.CHAR(64), nullable=False)
    content_type: Mapped[str] = mapped_column(sa.Text, nullable=False)
    byte_size: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)
    minio_bucket: Mapped[str] = mapped_column(sa.Text, nullable=False)
    minio_object_key: Mapped[str] = mapped_column(sa.Text, nullable=False)
    warc_object_key: Mapped[str | None] = mapped_column(sa.Text)
    screenshot_object_key: Mapped[str | None] = mapped_column(sa.Text)
    normalized_text_sha256: Mapped[str | None] = mapped_column(sa.CHAR(64))
    text_excerpt: Mapped[str | None] = mapped_column(sa.Text)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=EMPTY_OBJECT
    )
    captured_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = _created_at()

    __table_args__ = (
        _tenant_id_unique(),
        sa.UniqueConstraint("tenant_id", "content_sha256"),
        _tenant_fk("source_id", "sources"),
        _tenant_fk("crawl_job_id", "crawl_jobs"),
        sa.CheckConstraint("content_sha256 ~ '^[0-9a-f]{64}$'", name="content_sha256_hex"),
        sa.CheckConstraint(
            "normalized_text_sha256 IS NULL OR normalized_text_sha256 ~ '^[0-9a-f]{64}$'",
            name="normalized_text_sha256_hex",
        ),
        sa.CheckConstraint(in_check("content_type", EVIDENCE_CONTENT_TYPES), name="content_type"),
        sa.CheckConstraint("byte_size >= 0", name="byte_size"),
        sa.CheckConstraint(
            "minio_bucket ~ '^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$'", name="minio_bucket_format"
        ),
        sa.CheckConstraint(
            "minio_object_key = 'tenants/' || tenant_id::text || '/sha256/' "
            "|| content_sha256 || '/raw'",
            name="object_key_layout",
        ),
        sa.CheckConstraint(
            "warc_object_key IS NULL OR warc_object_key = 'tenants/' || tenant_id::text "
            "|| '/sha256/' || content_sha256 || '.warc.gz'",
            name="warc_key_layout",
        ),
        sa.CheckConstraint(
            "screenshot_object_key IS NULL OR screenshot_object_key = 'tenants/' "
            "|| tenant_id::text || '/sha256/' || content_sha256 || '.png'",
            name="screenshot_key_layout",
        ),
        sa.CheckConstraint(
            "(text_excerpt IS NULL) = (normalized_text_sha256 IS NULL)", name="text_pair"
        ),
        sa.CheckConstraint(
            "text_excerpt IS NULL OR char_length(text_excerpt) <= 4096",
            name="text_excerpt_length",
        ),
        sa.CheckConstraint("jsonb_typeof(metadata_json) = 'object'", name="metadata_object"),
        sa.CheckConstraint(
            "crawl_job_id IS NULL OR source_id IS NOT NULL", name="crawl_has_source"
        ),
    )


class Entity(Base):
    __tablename__ = "entities"

    id: Mapped[uuid.UUID] = _pk()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    entity_type: Mapped[EntityType] = mapped_column(closed_set(EntityType, 16), nullable=False)
    canonical_value: Mapped[str] = mapped_column(sa.Text, nullable=False)
    normalized_value: Mapped[str] = mapped_column(sa.Text, nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=EMPTY_OBJECT
    )
    first_seen_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False, server_default=NOW
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False, server_default=NOW
    )

    __table_args__ = (
        _tenant_id_unique(),
        sa.UniqueConstraint("tenant_id", "entity_type", "normalized_value"),
        sa.CheckConstraint(in_check("entity_type", EntityType), name="entity_type"),
        sa.CheckConstraint(
            "sf_normalized_value_valid(entity_type, normalized_value)", name="normalized_value"
        ),
        sa.CheckConstraint(
            r"canonical_value ~ '\S' AND char_length(canonical_value) <= 1024",
            name="canonical_value_present",
        ),
        sa.CheckConstraint("jsonb_typeof(metadata_json) = 'object'", name="metadata_object"),
        sa.CheckConstraint("first_seen_at <= last_seen_at", name="seen_order"),
    )


class BreachEvent(Base):
    __tablename__ = "breach_events"

    id: Mapped[uuid.UUID] = _pk()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    external_key: Mapped[str] = mapped_column(sa.Text, nullable=False)
    name: Mapped[str] = mapped_column(sa.Text, nullable=False)
    title: Mapped[str] = mapped_column(sa.Text, nullable=False)
    domain: Mapped[str | None] = mapped_column(sa.Text)
    breach_date: Mapped[date | None] = mapped_column(sa.Date)
    added_date: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    pwn_count: Mapped[int] = mapped_column(
        sa.BigInteger, nullable=False, server_default=sa.text("0")
    )
    description: Mapped[str] = mapped_column(sa.Text, nullable=False, server_default=sa.text("''"))
    data_classes: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=EMPTY_ARRAY
    )
    is_verified: Mapped[bool] = mapped_column(sa.Boolean, nullable=False, server_default=FALSE)
    is_sensitive: Mapped[bool] = mapped_column(sa.Boolean, nullable=False, server_default=FALSE)
    source_provider: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    raw_document_id: Mapped[uuid.UUID | None] = mapped_column(sa.Uuid)
    created_at: Mapped[datetime] = _created_at()
    updated_at: Mapped[datetime] = _updated_at()

    __table_args__ = (
        _tenant_id_unique(),
        sa.UniqueConstraint("tenant_id", "source_provider", "external_key"),
        _tenant_fk("raw_document_id", "raw_documents"),
        sa.CheckConstraint(in_check("source_provider", BREACH_PROVIDERS), name="source_provider"),
        sa.CheckConstraint(
            r"external_key ~ '\S' AND char_length(external_key) <= 256",
            name="external_key_present",
        ),
        sa.CheckConstraint(r"name ~ '\S' AND char_length(name) <= 512", name="name_present"),
        sa.CheckConstraint(r"title ~ '\S' AND char_length(title) <= 512", name="title_present"),
        sa.CheckConstraint(
            "domain IS NULL OR sf_normalized_value_valid('domain', domain)",
            name="domain_normalized",
        ),
        sa.CheckConstraint("pwn_count >= 0", name="pwn_count"),
        sa.CheckConstraint("char_length(description) <= 65536", name="description_length"),
        sa.CheckConstraint(
            f"sf_jsonb_is_string_set(data_classes, '{DATA_CLASS_PATTERN}')", name="data_classes"
        ),
        sa.CheckConstraint(
            "source_provider NOT IN ('local_corpus', 'darkweb') OR raw_document_id IS NOT NULL",
            name="corpus_evidence",
        ),
    )


class BreachAccount(Base):
    """No cleartext password column exists; ``password_keyed_hash`` is an HMAC."""

    __tablename__ = "breach_accounts"

    id: Mapped[uuid.UUID] = _pk()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    breach_event_id: Mapped[uuid.UUID] = mapped_column(sa.Uuid, nullable=False)
    entity_id: Mapped[uuid.UUID] = mapped_column(sa.Uuid, nullable=False)
    email_or_identifier: Mapped[str] = mapped_column(sa.Text, nullable=False)
    password_keyed_hash: Mapped[str | None] = mapped_column(sa.Text)
    password_hint: Mapped[str | None] = mapped_column(sa.Text)
    password_length_class: Mapped[str | None] = mapped_column(sa.String(8))
    data_classes: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=EMPTY_ARRAY
    )
    evidence_spans: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, server_default=EMPTY_ARRAY
    )
    discovered_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = _created_at()

    __table_args__ = (
        sa.UniqueConstraint("tenant_id", "breach_event_id", "entity_id"),
        _tenant_fk("breach_event_id", "breach_events", ondelete="CASCADE"),
        _tenant_fk("entity_id", "entities"),
        sa.CheckConstraint(
            r"email_or_identifier ~ '\S' AND char_length(email_or_identifier) <= 1024",
            name="identifier_present",
        ),
        sa.CheckConstraint(
            "password_keyed_hash IS NULL OR password_keyed_hash ~ "
            r"'^hmac-sha256\$v[1-9][0-9]*\$[0-9a-f]{64}$'",
            name="password_keyed_hash_format",
        ),
        sa.CheckConstraint(
            r"password_hint IS NULL OR password_hint ~ '^\S\*{6}\S$'",
            name="password_hint_format",
        ),
        sa.CheckConstraint(
            "password_length_class IS NULL OR "
            + in_check("password_length_class", PASSWORD_LENGTH_CLASSES),
            name="password_length_class",
        ),
        sa.CheckConstraint(
            "(password_hint IS NULL AND password_length_class IS NULL) "
            "OR password_keyed_hash IS NOT NULL",
            name="password_metadata_requires_hash",
        ),
        sa.CheckConstraint(
            f"sf_jsonb_is_string_set(data_classes, '{DATA_CLASS_PATTERN}')", name="data_classes"
        ),
        sa.CheckConstraint("sf_evidence_spans_valid(evidence_spans, 0)", name="evidence_spans"),
    )


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = _pk()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    finding_type: Mapped[FindingType] = mapped_column(closed_set(FindingType, 32), nullable=False)
    title: Mapped[str] = mapped_column(sa.Text, nullable=False)
    summary: Mapped[str] = mapped_column(sa.Text, nullable=False)
    severity: Mapped[Severity] = mapped_column(closed_set(Severity, 16), nullable=False)
    risk_score: Mapped[float] = mapped_column(Double, nullable=False)
    risk_breakdown: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    confidence: Mapped[float] = mapped_column(Double, nullable=False)
    entity_id: Mapped[uuid.UUID | None] = mapped_column(sa.Uuid)
    breach_event_id: Mapped[uuid.UUID | None] = mapped_column(sa.Uuid)
    raw_document_id: Mapped[uuid.UUID | None] = mapped_column(sa.Uuid)
    evidence_spans: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)
    llm_run_id: Mapped[uuid.UUID | None] = mapped_column(sa.Uuid)
    status: Mapped[FindingStatus] = mapped_column(
        closed_set(FindingStatus, 32), nullable=False, server_default=sa.text("'open'")
    )
    fingerprint: Mapped[str] = mapped_column(sa.CHAR(64), nullable=False)
    discovered_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = _created_at()
    updated_at: Mapped[datetime] = _updated_at()

    __table_args__ = (
        _tenant_id_unique(),
        sa.UniqueConstraint("tenant_id", "fingerprint"),
        _tenant_fk("entity_id", "entities"),
        _tenant_fk("breach_event_id", "breach_events"),
        _tenant_fk("raw_document_id", "raw_documents"),
        _tenant_fk("llm_run_id", "llm_runs"),
        sa.CheckConstraint(in_check("finding_type", FindingType), name="finding_type"),
        sa.CheckConstraint(in_check("severity", Severity), name="severity"),
        sa.CheckConstraint(in_check("status", FindingStatus), name="status"),
        sa.CheckConstraint(r"title ~ '\S' AND char_length(title) <= 512", name="title_present"),
        sa.CheckConstraint(
            r"summary ~ '\S' AND char_length(summary) <= 16384", name="summary_present"
        ),
        sa.CheckConstraint("risk_score BETWEEN 0 AND 100", name="risk_score"),
        sa.CheckConstraint("confidence BETWEEN 0 AND 1", name="confidence"),
        sa.CheckConstraint(
            "jsonb_typeof(risk_breakdown) = 'object' AND risk_breakdown <> '{}'::jsonb",
            name="risk_breakdown",
        ),
        sa.CheckConstraint("sf_evidence_spans_valid(evidence_spans, 1)", name="evidence_spans"),
        sa.CheckConstraint(
            "CASE finding_type WHEN 'breach_exposure' THEN breach_event_id IS NOT NULL "
            "ELSE raw_document_id IS NOT NULL END",
            name="anchor",
        ),
        sa.CheckConstraint("fingerprint ~ '^[0-9a-f]{64}$'", name="fingerprint_hex"),
    )


class WatchlistItem(Base):
    __tablename__ = "watchlist"

    id: Mapped[uuid.UUID] = _pk()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    watch_type: Mapped[WatchType] = mapped_column(closed_set(WatchType, 16), nullable=False)
    value: Mapped[str] = mapped_column(sa.Text, nullable=False)
    normalized_value: Mapped[str] = mapped_column(sa.Text, nullable=False)
    description: Mapped[str | None] = mapped_column(sa.Text)
    enabled: Mapped[bool] = mapped_column(sa.Boolean, nullable=False, server_default=TRUE)
    created_by: Mapped[uuid.UUID | None] = mapped_column(sa.Uuid)
    created_at: Mapped[datetime] = _created_at()

    __table_args__ = (
        _tenant_id_unique(),
        sa.UniqueConstraint("tenant_id", "watch_type", "normalized_value"),
        _tenant_fk("created_by", "users"),
        sa.CheckConstraint(in_check("watch_type", WatchType), name="watch_type"),
        sa.CheckConstraint(
            "sf_normalized_value_valid(watch_type, normalized_value)", name="normalized_value"
        ),
        sa.CheckConstraint(r"value ~ '\S' AND char_length(value) <= 1024", name="value_present"),
        sa.CheckConstraint(
            "description IS NULL OR char_length(description) <= 2000", name="description_length"
        ),
    )


class AlertRule(Base):
    __tablename__ = "alert_rules"

    id: Mapped[uuid.UUID] = _pk()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    name: Mapped[str] = mapped_column(sa.Text, nullable=False)
    rule_type: Mapped[AlertRuleType] = mapped_column(closed_set(AlertRuleType, 32), nullable=False)
    conditions_json: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=EMPTY_OBJECT
    )
    cooldown_seconds: Mapped[int] = mapped_column(
        sa.Integer, nullable=False, server_default=sa.text("300")
    )
    channels_json: Mapped[list[dict[str, str]]] = mapped_column(JSONB, nullable=False)
    enabled: Mapped[bool] = mapped_column(sa.Boolean, nullable=False, server_default=TRUE)
    created_by: Mapped[uuid.UUID | None] = mapped_column(sa.Uuid)
    created_at: Mapped[datetime] = _created_at()
    updated_at: Mapped[datetime] = _updated_at()

    __table_args__ = (
        _tenant_id_unique(),
        sa.UniqueConstraint("tenant_id", "name"),
        _tenant_fk("created_by", "users"),
        sa.CheckConstraint(in_check("rule_type", AlertRuleType), name="rule_type"),
        sa.CheckConstraint(r"name ~ '\S' AND char_length(name) <= 200", name="name_present"),
        sa.CheckConstraint("jsonb_typeof(conditions_json) = 'object'", name="conditions_object"),
        sa.CheckConstraint("cooldown_seconds BETWEEN 0 AND 604800", name="cooldown"),
        sa.CheckConstraint("sf_alert_channels_valid(channels_json)", name="channels"),
    )


class Notification(Base):
    __tablename__ = "notifications"

    id: Mapped[uuid.UUID] = _pk()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    alert_rule_id: Mapped[uuid.UUID | None] = mapped_column(sa.Uuid)
    finding_id: Mapped[uuid.UUID | None] = mapped_column(sa.Uuid)
    channel: Mapped[NotificationChannel] = mapped_column(
        closed_set(NotificationChannel, 16), nullable=False
    )
    dedupe_key: Mapped[str] = mapped_column(sa.Text, nullable=False)
    status: Mapped[NotificationStatus] = mapped_column(
        closed_set(NotificationStatus, 16), nullable=False, server_default=sa.text("'pending'")
    )
    error_detail: Mapped[str | None] = mapped_column(sa.Text)
    sent_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    created_at: Mapped[datetime] = _created_at()

    __table_args__ = (
        sa.UniqueConstraint("tenant_id", "dedupe_key"),
        # PostgreSQL 15+ column list: a plain SET NULL would also null tenant_id.
        _tenant_fk("alert_rule_id", "alert_rules", ondelete="SET NULL (alert_rule_id)"),
        _tenant_fk("finding_id", "findings"),
        sa.CheckConstraint(in_check("channel", NotificationChannel), name="channel"),
        sa.CheckConstraint(in_check("status", NotificationStatus), name="status"),
        sa.CheckConstraint("dedupe_key ~ '^[0-9a-f]{64}$'", name="dedupe_key_hex"),
        sa.CheckConstraint(
            "CASE status WHEN 'sent' THEN sent_at IS NOT NULL AND error_detail IS NULL "
            "WHEN 'failed' THEN sent_at IS NULL AND error_detail IS NOT NULL "
            "ELSE sent_at IS NULL END",
            name="status_consistent",
        ),
        sa.CheckConstraint(
            "error_detail IS NULL OR char_length(error_detail) <= 2000",
            name="error_detail_length",
        ),
    )


# ---------------------------------------------------------------- column indexes
# Partial, DESC and INCLUDE indexes are declared so that ``alembic check`` sees them;
# the expression and trigram indexes of revision 0008 are not representable here.

sa.Index("ix_audit_log_tenant_id_created_at", AuditLog.tenant_id, AuditLog.created_at.desc())
sa.Index(
    "ix_audit_log_tenant_id_resource",
    AuditLog.tenant_id,
    AuditLog.resource_type,
    AuditLog.resource_id,
    AuditLog.created_at.desc(),
)
sa.Index(
    "ix_audit_log_tenant_id_actor_user_id",
    AuditLog.tenant_id,
    AuditLog.actor_user_id,
    AuditLog.created_at.desc(),
    postgresql_where=AuditLog.actor_user_id.is_not(None),
)
sa.Index("ix_llm_runs_tenant_id_created_at", LLMRun.tenant_id, LLMRun.created_at.desc())
sa.Index(
    "ix_llm_runs_created_at_cost",
    LLMRun.created_at,
    postgresql_include=["estimated_cost_usd"],
)
sa.Index("ix_llm_runs_tenant_id_prompt_sha256", LLMRun.tenant_id, LLMRun.prompt_sha256)
sa.Index(
    "ix_source_candidates_review_queue",
    SourceCandidate.tenant_id,
    SourceCandidate.status,
    SourceCandidate.composite_score.desc(),
)
sa.Index(
    "ix_sources_crawl_due",
    Source.last_crawled_at.asc().nulls_first(),
    postgresql_where=Source.enabled,
)
sa.Index(
    "uq_crawl_jobs_one_active_per_source",
    CrawlJob.source_id,
    unique=True,
    postgresql_where=CrawlJob.status.in_(["queued", "running"]),
)
sa.Index(
    "ix_crawl_jobs_tenant_id_source_id_created_at",
    CrawlJob.tenant_id,
    CrawlJob.source_id,
    CrawlJob.created_at.desc(),
)
sa.Index(
    "ix_crawl_jobs_active",
    CrawlJob.status,
    CrawlJob.created_at,
    postgresql_where=CrawlJob.status.in_(["queued", "running"]),
)
sa.Index(
    "ix_raw_documents_tenant_id_source_id_captured_at",
    RawDocument.tenant_id,
    RawDocument.source_id,
    RawDocument.captured_at.desc(),
)
sa.Index("ix_raw_documents_tenant_id_crawl_job_id", RawDocument.tenant_id, RawDocument.crawl_job_id)
sa.Index(
    "ix_raw_documents_tenant_id_captured_at", RawDocument.tenant_id, RawDocument.captured_at.desc()
)
sa.Index("ix_breach_events_tenant_id_domain", BreachEvent.tenant_id, BreachEvent.domain)
sa.Index(
    "ix_breach_events_tenant_id_breach_date",
    BreachEvent.tenant_id,
    BreachEvent.breach_date.desc().nulls_last(),
)
sa.Index("ix_breach_accounts_tenant_id_entity_id", BreachAccount.tenant_id, BreachAccount.entity_id)
sa.Index(
    "ix_breach_accounts_tenant_id_password_keyed_hash",
    BreachAccount.tenant_id,
    BreachAccount.password_keyed_hash,
    postgresql_where=BreachAccount.password_keyed_hash.is_not(None),
)
sa.Index(
    "ix_findings_triage",
    Finding.tenant_id,
    Finding.status,
    Finding.severity,
    Finding.discovered_at.desc(),
)
sa.Index(
    "ix_findings_open_by_risk",
    Finding.tenant_id,
    Finding.risk_score.desc(),
    postgresql_where=Finding.status.in_(["open", "triaged"]),
)
sa.Index("ix_findings_tenant_id_entity_id", Finding.tenant_id, Finding.entity_id)
sa.Index("ix_findings_tenant_id_breach_event_id", Finding.tenant_id, Finding.breach_event_id)
sa.Index("ix_findings_tenant_id_raw_document_id", Finding.tenant_id, Finding.raw_document_id)
sa.Index(
    "ix_watchlist_enabled",
    WatchlistItem.tenant_id,
    WatchlistItem.watch_type,
    postgresql_where=WatchlistItem.enabled,
)
sa.Index(
    "ix_alert_rules_enabled",
    AlertRule.tenant_id,
    AlertRule.rule_type,
    postgresql_where=AlertRule.enabled,
)
sa.Index("ix_notifications_tenant_id_finding_id", Notification.tenant_id, Notification.finding_id)
sa.Index(
    "ix_notifications_cooldown",
    Notification.tenant_id,
    Notification.alert_rule_id,
    Notification.channel,
    Notification.created_at.desc(),
    postgresql_where=Notification.status == "sent",
)
sa.Index(
    "ix_notifications_pending",
    Notification.created_at,
    postgresql_where=Notification.status == "pending",
)

TABLE_NAMES: Final = (
    "users",
    "audit_log",
    "llm_runs",
    "source_candidates",
    "sources",
    "crawl_jobs",
    "raw_documents",
    "entities",
    "breach_events",
    "breach_accounts",
    "findings",
    "watchlist",
    "alert_rules",
    "notifications",
)

# Indexes in the migrations that the ORM cannot express; ``alembic check`` skips them.
UNMODELLED_INDEXES: Final = frozenset(
    {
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
    }
)

__all__ = [
    "TABLE_NAMES",
    "UNMODELLED_INDEXES",
    "AlertRule",
    "AuditLog",
    "BreachAccount",
    "BreachEvent",
    "CrawlJob",
    "Entity",
    "Finding",
    "LLMRun",
    "Notification",
    "RawDocument",
    "Source",
    "SourceCandidate",
    "User",
    "WatchlistItem",
]
