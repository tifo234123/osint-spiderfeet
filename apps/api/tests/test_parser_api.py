"""Unit tests for the PR-07 AI Parser & Entity Extraction API surface."""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import pytest
import sqlalchemy as sa
from conftest import FakeProbes, build_settings
from fastapi.testclient import TestClient
from sentinelforge_shared.schemas import (
    Effort,
    EntityType,
    EvidenceSpan,
    FindingStatus,
    FindingType,
    LLMProvider,
    LLMTaskType,
    Role,
    Severity,
)
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from sentinelforge_api.db.models import AuditLog, Entity, Finding, LLMRun, RawDocument
from sentinelforge_api.main import create_app
from sentinelforge_api.parser.schemas import (
    ExtractedFindingListResponse,
    ParserRunListResponse,
    ParseTriggerResponse,
    RawDocumentDetailResponse,
    RawDocumentListResponse,
)
from sentinelforge_api.parser.service import (
    PARSE_TASK_NAME,
    TEXT_EXCERPT_PREVIEW_CHARS,
    CeleryParserTaskDispatcher,
    ParserService,
)
from sentinelforge_api.seed import DEV_TENANT_ID

HEX_64_A = "a" * 64
HEX_64_B = "b" * 64


# ---------------------------------------------------------------- SQLite DDL mirroring PostgreSQL


_SQLITE_DDL = (
    """
    CREATE TABLE raw_documents (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        source_id TEXT,
        crawl_job_id TEXT,
        content_sha256 CHAR(64) NOT NULL,
        content_type TEXT NOT NULL,
        byte_size BIGINT NOT NULL,
        minio_bucket TEXT NOT NULL,
        minio_object_key TEXT NOT NULL,
        warc_object_key TEXT,
        screenshot_object_key TEXT,
        normalized_text_sha256 CHAR(64),
        text_excerpt TEXT,
        metadata_json JSON NOT NULL DEFAULT '{}',
        captured_at DATETIME NOT NULL,
        created_at DATETIME NOT NULL,
        UNIQUE (tenant_id, id),
        UNIQUE (tenant_id, content_sha256),
        CONSTRAINT ck_raw_documents_content_sha256_hex
            CHECK (length(content_sha256) = 64),
        CONSTRAINT ck_raw_documents_normalized_text_sha256_hex
            CHECK (normalized_text_sha256 IS NULL OR length(normalized_text_sha256) = 64),
        CONSTRAINT ck_raw_documents_content_type
            CHECK (
                content_type IN (
                    'text/html', 'application/xhtml+xml', 'text/plain', 'text/csv',
                    'application/json', 'image/png', 'image/jpeg', 'image/webp'
                )
            ),
        CONSTRAINT ck_raw_documents_byte_size
            CHECK (byte_size >= 0),
        CONSTRAINT ck_raw_documents_minio_bucket_format
            CHECK (length(minio_bucket) BETWEEN 3 AND 63),
        CONSTRAINT ck_raw_documents_object_key_layout
            CHECK (minio_object_key LIKE 'tenants/%/sha256/' || content_sha256 || '/raw'),
        CONSTRAINT ck_raw_documents_text_pair
            CHECK ((text_excerpt IS NULL) = (normalized_text_sha256 IS NULL)),
        CONSTRAINT ck_raw_documents_text_excerpt_length
            CHECK (text_excerpt IS NULL OR length(text_excerpt) <= 4096),
        CONSTRAINT ck_raw_documents_metadata_object
            CHECK (json_type(metadata_json) = 'object'),
        CONSTRAINT ck_raw_documents_crawl_has_source
            CHECK (crawl_job_id IS NULL OR source_id IS NOT NULL)
    )
    """,
    """
    CREATE TABLE entities (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        entity_type VARCHAR(16) NOT NULL,
        canonical_value TEXT NOT NULL,
        normalized_value TEXT NOT NULL,
        metadata_json JSON NOT NULL DEFAULT '{}',
        first_seen_at DATETIME NOT NULL,
        last_seen_at DATETIME NOT NULL,
        UNIQUE (tenant_id, id),
        UNIQUE (tenant_id, entity_type, normalized_value),
        CONSTRAINT ck_entities_entity_type
            CHECK (
                entity_type IN ('email', 'domain', 'username', 'phone', 'ip', 'hash', 'keyword')
            ),
        CONSTRAINT ck_entities_canonical_value_present
            CHECK (length(trim(canonical_value)) > 0 AND length(canonical_value) <= 1024),
        CONSTRAINT ck_entities_normalized_value_present
            CHECK (length(trim(normalized_value)) > 0),
        CONSTRAINT ck_entities_metadata_object
            CHECK (json_type(metadata_json) = 'object'),
        CONSTRAINT ck_entities_seen_order
            CHECK (first_seen_at <= last_seen_at)
    )
    """,
    """
    CREATE TABLE llm_runs (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        role VARCHAR(32) NOT NULL,
        task_type VARCHAR(32) NOT NULL,
        provider VARCHAR(32) NOT NULL,
        model TEXT NOT NULL,
        effort VARCHAR(16) NOT NULL,
        prompt_sha256 CHAR(64) NOT NULL,
        response_sha256 CHAR(64),
        prompt_tokens INTEGER NOT NULL DEFAULT 0,
        completion_tokens INTEGER NOT NULL DEFAULT 0,
        estimated_cost_usd NUMERIC(12, 6) NOT NULL DEFAULT 0,
        latency_ms REAL NOT NULL DEFAULT 0,
        attempts INTEGER NOT NULL DEFAULT 1,
        fallback_depth INTEGER NOT NULL DEFAULT 0,
        status VARCHAR(32) NOT NULL,
        error_detail TEXT,
        created_at DATETIME NOT NULL,
        UNIQUE (tenant_id, id),
        CONSTRAINT ck_llm_runs_role
            CHECK (
                role IN (
                    'architect', 'scout', 'implementer_core', 'implementer_surface',
                    'corpus_analyst', 'verifier', 'reviewer', 'redteamer'
                )
            ),
        CONSTRAINT ck_llm_runs_task_type
            CHECK (
                task_type IN (
                    'architecture', 'discovery', 'extraction', 'triage',
                    'narrative', 'review', 'health_probe'
                )
            ),
        CONSTRAINT ck_llm_runs_provider
            CHECK (provider IN ('anthropic', 'nvidia', 'gemini')),
        CONSTRAINT ck_llm_runs_effort
            CHECK (effort IN ('low', 'medium', 'high')),
        CONSTRAINT ck_llm_runs_model_present
            CHECK (length(trim(model)) > 0 AND length(model) <= 256),
        CONSTRAINT ck_llm_runs_counters
            CHECK (
                prompt_tokens >= 0 AND completion_tokens >= 0 AND estimated_cost_usd >= 0
                AND latency_ms >= 0 AND attempts >= 0 AND fallback_depth >= 0
            ),
        CONSTRAINT ck_llm_runs_status
            CHECK (status IN ('succeeded', 'failed', 'budget_exceeded')),
        CONSTRAINT ck_llm_runs_status_consistent
            CHECK (
                CASE status
                WHEN 'succeeded' THEN response_sha256 IS NOT NULL
                    AND error_detail IS NULL AND attempts >= 1
                ELSE error_detail IS NOT NULL END
            ),
        CONSTRAINT ck_llm_runs_error_detail_length
            CHECK (error_detail IS NULL OR length(error_detail) <= 2000)
    )
    """,
    """
    CREATE TABLE findings (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        finding_type VARCHAR(32) NOT NULL,
        title TEXT NOT NULL,
        summary TEXT NOT NULL,
        severity VARCHAR(16) NOT NULL,
        risk_score REAL NOT NULL,
        risk_breakdown JSON NOT NULL,
        confidence REAL NOT NULL,
        entity_id TEXT,
        breach_event_id TEXT,
        raw_document_id TEXT,
        evidence_spans JSON NOT NULL,
        llm_run_id TEXT,
        status VARCHAR(32) NOT NULL DEFAULT 'open',
        fingerprint CHAR(64) NOT NULL,
        discovered_at DATETIME NOT NULL,
        created_at DATETIME NOT NULL,
        updated_at DATETIME NOT NULL,
        UNIQUE (tenant_id, id),
        UNIQUE (tenant_id, fingerprint),
        CONSTRAINT ck_findings_finding_type
            CHECK (
                finding_type IN ('breach_exposure', 'darkweb_mention', 'paste_leak', 'stealer_log')
            ),
        CONSTRAINT ck_findings_severity
            CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
        CONSTRAINT ck_findings_status
            CHECK (status IN ('open', 'triaged', 'resolved', 'false_positive')),
        CONSTRAINT ck_findings_title_present
            CHECK (length(trim(title)) > 0 AND length(title) <= 512),
        CONSTRAINT ck_findings_summary_present
            CHECK (length(trim(summary)) > 0 AND length(summary) <= 16384),
        CONSTRAINT ck_findings_risk_score
            CHECK (risk_score BETWEEN 0 AND 100),
        CONSTRAINT ck_findings_confidence
            CHECK (confidence BETWEEN 0 AND 1),
        CONSTRAINT ck_findings_risk_breakdown
            CHECK (json_type(risk_breakdown) = 'object' AND risk_breakdown <> '{}'),
        CONSTRAINT ck_findings_evidence_spans
            CHECK (
                json_type(evidence_spans) = 'array'
                AND json_array_length(evidence_spans) >= 1
            ),
        CONSTRAINT ck_findings_anchor
            CHECK (
                CASE finding_type
                WHEN 'breach_exposure' THEN breach_event_id IS NOT NULL
                ELSE raw_document_id IS NOT NULL END
            ),
        CONSTRAINT ck_findings_fingerprint_hex
            CHECK (length(fingerprint) = 64)
    )
    """,
    """
    CREATE TABLE audit_log (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        actor_user_id TEXT,
        actor_type VARCHAR(16) NOT NULL,
        action TEXT NOT NULL,
        resource_type TEXT NOT NULL,
        resource_id TEXT NOT NULL,
        details_json JSON NOT NULL DEFAULT '{}',
        request_id TEXT,
        created_at DATETIME NOT NULL,
        CONSTRAINT ck_audit_log_actor_type
            CHECK (actor_type IN ('user', 'system', 'agent')),
        CONSTRAINT ck_audit_log_actor_consistent
            CHECK ((actor_type = 'user') = (actor_user_id IS NOT NULL)),
        CONSTRAINT ck_audit_log_action_present
            CHECK (length(trim(action)) > 0 AND length(action) <= 128),
        CONSTRAINT ck_audit_log_resource_type_present
            CHECK (length(trim(resource_type)) > 0 AND length(resource_type) <= 64),
        CONSTRAINT ck_audit_log_resource_id_present
            CHECK (length(trim(resource_id)) > 0 AND length(resource_id) <= 256)
    )
    """,
)


class _AsyncSessionAdapter:
    """AsyncSession-compatible wrapper around a real in-memory SQLite SQLAlchemy Session."""

    def __init__(self, sync_session: Session) -> None:
        self._sync = sync_session

    async def __aenter__(self) -> _AsyncSessionAdapter:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._sync.close()

    @asynccontextmanager
    async def begin(self) -> Any:
        try:
            yield self
            self._sync.commit()
        except Exception:
            self._sync.rollback()
            raise

    def add(self, instance: Any) -> None:
        self._sync.add(instance)

    async def flush(self) -> None:
        self._sync.flush()

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
        return self._sync.execute(statement, *args, **kwargs)

    async def scalar(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
        return self._sync.scalar(statement, *args, **kwargs)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _make_span(doc_id: uuid.UUID, text: str, start: int, end: int) -> dict[str, Any]:
    return {
        "document_id": str(doc_id),
        "start_char": start,
        "end_char": end,
        "excerpt_sha256": _sha256(text[start:end]),
    }


class _SqliteHarness:
    def __init__(self) -> None:
        self.engine = sa.create_engine(
            "sqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        with self.engine.begin() as conn:
            for ddl in _SQLITE_DDL:
                conn.execute(sa.text(ddl))
        self.sync_factory = sessionmaker(self.engine, expire_on_commit=False)

    def session_factory(self) -> Any:
        return _AsyncSessionAdapter(self.sync_factory())

    def audit_entries(self) -> list[AuditLog]:
        with self.sync_factory() as session:
            return list(
                session.execute(sa.select(AuditLog).order_by(AuditLog.created_at.asc()))
                .scalars()
                .all()
            )

    def add_document(
        self,
        *,
        tenant_id: uuid.UUID = DEV_TENANT_ID,
        source_id: uuid.UUID | None = None,
        crawl_job_id: uuid.UUID | None = None,
        content_type: str = "text/plain",
        text_excerpt: str | None = "Leaked dump mentioning alice@example.com from paste site.",
        byte_size: int | None = None,
        metadata_json: dict[str, Any] | None = None,
        captured_at: datetime | None = None,
        created_at: datetime | None = None,
        unique_seed: str | None = None,
    ) -> RawDocument:
        doc_id = uuid.uuid4()
        seed = unique_seed or str(doc_id)
        content_sha = _sha256(f"raw:{seed}")
        norm_sha = _sha256(text_excerpt) if text_excerpt is not None else None
        now = datetime.now(UTC)
        size = byte_size if byte_size is not None else len((text_excerpt or "bin").encode("utf-8"))
        row = RawDocument(
            id=doc_id,
            tenant_id=tenant_id,
            source_id=source_id,
            crawl_job_id=crawl_job_id,
            content_sha256=content_sha,
            content_type=content_type,
            byte_size=size,
            minio_bucket="sentinelforge-evidence",
            minio_object_key=f"tenants/{tenant_id}/sha256/{content_sha}/raw",
            warc_object_key=None,
            screenshot_object_key=None,
            normalized_text_sha256=norm_sha,
            text_excerpt=text_excerpt,
            metadata_json=dict(metadata_json or {"url": "http://example.onion/post/1"}),
            captured_at=captured_at or now,
            created_at=created_at or now,
        )
        with self.sync_factory() as session:
            session.add(row)
            session.commit()
        return row

    def add_entity(
        self,
        *,
        tenant_id: uuid.UUID = DEV_TENANT_ID,
        entity_type: EntityType = EntityType.EMAIL,
        canonical_value: str = "Alice@Example.com",
        normalized_value: str | None = None,
    ) -> Entity:
        now = datetime.now(UTC)
        row = Entity(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            entity_type=entity_type,
            canonical_value=canonical_value,
            normalized_value=normalized_value or canonical_value.strip().lower(),
            metadata_json={},
            first_seen_at=now,
            last_seen_at=now,
        )
        with self.sync_factory() as session:
            session.add(row)
            session.commit()
        return row

    def add_finding(
        self,
        *,
        tenant_id: uuid.UUID = DEV_TENANT_ID,
        finding_type: FindingType = FindingType.DARKWEB_MENTION,
        title: str = "Corporate credential mention on onion forum",
        summary: str = "Observed corporate email listed in a dark-web thread.",
        severity: Severity = Severity.HIGH,
        risk_score: float = 78.5,
        risk_breakdown: dict[str, Any] | None = None,
        confidence: float = 0.91,
        entity_id: uuid.UUID | None = None,
        breach_event_id: uuid.UUID | None = None,
        raw_document_id: uuid.UUID | None = None,
        evidence_spans: list[dict[str, Any]] | None = None,
        llm_run_id: uuid.UUID | None = None,
        status: FindingStatus = FindingStatus.OPEN,
        discovered_at: datetime | None = None,
    ) -> Finding:
        finding_id = uuid.uuid4()
        now = datetime.now(UTC)
        span_doc_id = raw_document_id or uuid.uuid4()
        spans = evidence_spans or [
            {
                "document_id": str(span_doc_id),
                "start_char": 0,
                "end_char": 12,
                "excerpt_sha256": _sha256("sample-span!"),
            }
        ]
        row = Finding(
            id=finding_id,
            tenant_id=tenant_id,
            finding_type=finding_type,
            title=title,
            summary=summary,
            severity=severity,
            risk_score=risk_score,
            risk_breakdown=dict(
                risk_breakdown or {"severity_base": 60.0, "confidence_weight": 18.5}
            ),
            confidence=confidence,
            entity_id=entity_id,
            breach_event_id=breach_event_id,
            raw_document_id=raw_document_id,
            evidence_spans=spans,
            llm_run_id=llm_run_id,
            status=status,
            fingerprint=_sha256(f"fp:{finding_id}"),
            discovered_at=discovered_at or now,
            created_at=now,
            updated_at=now,
        )
        with self.sync_factory() as session:
            session.add(row)
            session.commit()
        return row

    def add_llm_run(
        self,
        *,
        tenant_id: uuid.UUID = DEV_TENANT_ID,
        role: Role = Role.CORPUS_ANALYST,
        task_type: LLMTaskType = LLMTaskType.EXTRACTION,
        provider: LLMProvider = LLMProvider.NVIDIA,
        model: str = "parser-model-a",
        effort: Effort = Effort.MEDIUM,
        prompt_tokens: int = 1800,
        completion_tokens: int = 420,
        estimated_cost_usd: Decimal = Decimal("0.002500"),
        latency_ms: float = 350.0,
        attempts: int = 1,
        fallback_depth: int = 0,
        status: str = "succeeded",
        error_detail: str | None = None,
        created_at: datetime | None = None,
    ) -> LLMRun:
        row = LLMRun(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            role=role,
            task_type=task_type,
            provider=provider,
            model=model,
            effort=effort,
            prompt_sha256=HEX_64_A,
            response_sha256=HEX_64_B if status == "succeeded" else None,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            estimated_cost_usd=estimated_cost_usd,
            latency_ms=latency_ms,
            attempts=attempts,
            fallback_depth=fallback_depth,
            status=status,
            error_detail=error_detail,
            created_at=created_at or datetime.now(UTC),
        )
        with self.sync_factory() as session:
            session.add(row)
            session.commit()
        return row

    def close(self) -> None:
        self.engine.dispose()


@dataclass
class RecordingParserDispatcher:
    calls: list[dict[str, Any]] = field(default_factory=list)
    next_task_id: str = "task-parse-001"
    fail_with: Exception | None = None
    closed: bool = False

    async def dispatch_parse(
        self,
        *,
        tenant_id: str,
        document_id: str,
        force_deterministic: bool,
    ) -> str:
        self.calls.append(
            {
                "tenant_id": tenant_id,
                "document_id": document_id,
                "force_deterministic": force_deterministic,
            }
        )
        if self.fail_with is not None:
            raise self.fail_with
        return self.next_task_id

    async def aclose(self) -> None:
        self.closed = True


@dataclass
class ParserEnv:
    client: TestClient
    db: _SqliteHarness
    dispatcher: RecordingParserDispatcher
    service: ParserService


@pytest.fixture
def parser_env() -> Iterator[ParserEnv]:
    settings = build_settings()
    db = _SqliteHarness()
    dispatcher = RecordingParserDispatcher()
    service = ParserService(
        settings,
        session_factory=db.session_factory,  # type: ignore[arg-type]
        task_dispatcher=dispatcher,
    )
    app = create_app(settings, probes=FakeProbes(), parser_service=service)
    with TestClient(app) as client:
        yield ParserEnv(client=client, db=db, dispatcher=dispatcher, service=service)
    assert dispatcher.closed is True
    db.close()


# ---------------------------------------------------------------- GET /api/v1/parser/documents


def test_list_documents_counts_filters_paginates_and_isolates_tenant(
    parser_env: ParserEnv,
) -> None:
    now = datetime.now(UTC)
    source_a = uuid.uuid4()
    source_b = uuid.uuid4()
    other_tenant = uuid.UUID("00000000-0000-4000-8000-000000000099")

    long_excerpt = "X" * 350
    doc_newest = parser_env.db.add_document(
        source_id=source_a,
        text_excerpt=long_excerpt,
        captured_at=now - timedelta(minutes=1),
    )
    doc_middle = parser_env.db.add_document(
        source_id=source_b,
        text_excerpt="Medium paste excerpt",
        captured_at=now - timedelta(minutes=5),
    )
    doc_binary = parser_env.db.add_document(
        source_id=source_a,
        content_type="image/png",
        text_excerpt=None,
        byte_size=4096,
        captured_at=now - timedelta(minutes=10),
    )
    # Other tenant document must never appear.
    other_doc = parser_env.db.add_document(
        tenant_id=other_tenant,
        source_id=source_a,
        text_excerpt="Other tenant secret paste",
        captured_at=now,
    )

    # Findings for tenant documents (plus one in another tenant to verify count isolation).
    parser_env.db.add_finding(raw_document_id=doc_newest.id, risk_score=80.0)
    parser_env.db.add_finding(raw_document_id=doc_newest.id, risk_score=65.0)
    parser_env.db.add_finding(raw_document_id=doc_middle.id, risk_score=50.0)
    parser_env.db.add_finding(
        tenant_id=other_tenant,
        raw_document_id=other_doc.id,
        risk_score=95.0,
    )

    resp = parser_env.client.get("/api/v1/parser/documents")
    assert resp.status_code == 200
    assert resp.headers["Cache-Control"] == "no-store"
    body = RawDocumentListResponse.model_validate(resp.json())
    assert body.total == 3
    assert [item.id for item in body.items] == [
        str(doc_newest.id),
        str(doc_middle.id),
        str(doc_binary.id),
    ]
    assert body.items[0].finding_count == 2
    assert body.items[0].has_normalized_text is True
    assert body.items[0].text_excerpt_preview == "X" * TEXT_EXCERPT_PREVIEW_CHARS
    assert body.items[1].finding_count == 1
    assert body.items[2].finding_count == 0
    assert body.items[2].has_normalized_text is False
    assert body.items[2].text_excerpt_preview is None

    # Filter by source_id
    by_source = parser_env.client.get(
        "/api/v1/parser/documents", params={"source_id": str(source_a)}
    )
    assert by_source.status_code == 200
    assert by_source.headers["Cache-Control"] == "no-store"
    by_source_body = RawDocumentListResponse.model_validate(by_source.json())
    assert by_source_body.total == 2
    assert [item.id for item in by_source_body.items] == [str(doc_newest.id), str(doc_binary.id)]

    # Invalid source_id returns empty list cleanly
    invalid_source = parser_env.client.get(
        "/api/v1/parser/documents", params={"source_id": "not-a-uuid"}
    )
    assert invalid_source.status_code == 200
    assert RawDocumentListResponse.model_validate(invalid_source.json()).total == 0

    # Pagination
    paged = parser_env.client.get("/api/v1/parser/documents", params={"limit": 1, "offset": 1})
    assert paged.status_code == 200
    paged_body = RawDocumentListResponse.model_validate(paged.json())
    assert paged_body.total == 3
    assert [item.id for item in paged_body.items] == [str(doc_middle.id)]


# ---------------------------------------------------------------- GET /api/v1/parser/documents/{id}


def test_get_document_detail_returns_full_excerpt_findings_and_entity_join(
    parser_env: ParserEnv,
) -> None:
    now = datetime.now(UTC)
    excerpt = ("Prefix " * 50) + "alice@example.com leaked in stealer archive."
    assert len(excerpt) > TEXT_EXCERPT_PREVIEW_CHARS

    doc = parser_env.db.add_document(
        text_excerpt=excerpt,
        metadata_json={"onion_url": "http://example.onion/thread/42", "http_status": 200},
        captured_at=now - timedelta(minutes=2),
    )
    entity = parser_env.db.add_entity(
        entity_type=EntityType.EMAIL,
        canonical_value="Alice@Example.com",
        normalized_value="alice@example.com",
    )
    run = parser_env.db.add_llm_run(model="parser-model-a")

    start = excerpt.index("alice@example.com")
    end = start + len("alice@example.com")
    span = _make_span(doc.id, excerpt, start, end)

    high_finding = parser_env.db.add_finding(
        finding_type=FindingType.STEALER_LOG,
        title="Stealer log credential exposure",
        severity=Severity.CRITICAL,
        risk_score=92.0,
        confidence=0.95,
        entity_id=entity.id,
        raw_document_id=doc.id,
        evidence_spans=[span],
        llm_run_id=run.id,
        discovered_at=now - timedelta(minutes=1),
    )
    low_finding = parser_env.db.add_finding(
        finding_type=FindingType.DARKWEB_MENTION,
        title="General brand mention without entity",
        severity=Severity.LOW,
        risk_score=25.0,
        confidence=0.62,
        entity_id=None,
        raw_document_id=doc.id,
        evidence_spans=[_make_span(doc.id, excerpt, 0, 6)],
        discovered_at=now,
    )

    resp = parser_env.client.get(f"/api/v1/parser/documents/{doc.id}")
    assert resp.status_code == 200
    assert resp.headers["Cache-Control"] == "no-store"
    body = RawDocumentDetailResponse.model_validate(resp.json())
    assert body.id == str(doc.id)
    assert body.text_excerpt == excerpt
    assert body.normalized_text_sha256 == doc.normalized_text_sha256
    assert body.metadata_json == {"onion_url": "http://example.onion/thread/42", "http_status": 200}
    assert [f.id for f in body.findings] == [str(high_finding.id), str(low_finding.id)]

    first = body.findings[0]
    assert first.entity_id == str(entity.id)
    assert first.entity_type is EntityType.EMAIL
    assert first.entity_value == "Alice@Example.com"
    assert first.llm_run_id == str(run.id)
    assert first.evidence_spans == [EvidenceSpan.model_validate(span)]

    second = body.findings[1]
    assert second.entity_id is None
    assert second.entity_type is None
    assert second.entity_value is None


def test_get_document_detail_returns_404_for_missing_other_tenant_or_invalid_uuid(
    parser_env: ParserEnv,
) -> None:
    other_tenant = uuid.UUID("00000000-0000-4000-8000-000000000088")
    other_doc = parser_env.db.add_document(tenant_id=other_tenant)

    for target in (str(uuid.uuid4()), "not-a-uuid", str(other_doc.id)):
        resp = parser_env.client.get(f"/api/v1/parser/documents/{target}")
        assert resp.status_code == 404
        assert resp.headers["Cache-Control"] == "no-store"
        assert resp.json()["error"]["code"] == "not_found"


# ---------------------------------------------------------------- GET /api/v1/parser/findings


def test_list_findings_filters_orders_and_isolates_tenant(parser_env: ParserEnv) -> None:
    now = datetime.now(UTC)
    other_tenant = uuid.UUID("00000000-0000-4000-8000-000000000077")

    doc_a = parser_env.db.add_document(text_excerpt="Paste leak for corp.example")
    doc_b = parser_env.db.add_document(text_excerpt="Stealer dump for bob@corp.example")
    other_doc = parser_env.db.add_document(tenant_id=other_tenant, text_excerpt="Other tenant text")

    ent_domain = parser_env.db.add_entity(
        entity_type=EntityType.DOMAIN,
        canonical_value="corp.example",
    )

    f_stealer = parser_env.db.add_finding(
        finding_type=FindingType.STEALER_LOG,
        severity=Severity.CRITICAL,
        status=FindingStatus.OPEN,
        risk_score=94.0,
        confidence=0.96,
        entity_id=ent_domain.id,
        raw_document_id=doc_b.id,
        discovered_at=now - timedelta(minutes=3),
    )
    f_paste = parser_env.db.add_finding(
        finding_type=FindingType.PASTE_LEAK,
        severity=Severity.HIGH,
        status=FindingStatus.TRIAGED,
        risk_score=72.0,
        confidence=0.81,
        raw_document_id=doc_a.id,
        discovered_at=now - timedelta(minutes=2),
    )
    f_mention = parser_env.db.add_finding(
        finding_type=FindingType.DARKWEB_MENTION,
        severity=Severity.MEDIUM,
        status=FindingStatus.OPEN,
        risk_score=44.0,
        confidence=0.55,
        raw_document_id=doc_a.id,
        discovered_at=now - timedelta(minutes=1),
    )
    # Non-document breach_exposure should be excluded when finding_type is omitted,
    # and included only when explicitly requested via finding_type=breach_exposure.
    f_breach = parser_env.db.add_finding(
        finding_type=FindingType.BREACH_EXPOSURE,
        severity=Severity.HIGH,
        status=FindingStatus.OPEN,
        risk_score=88.0,
        confidence=0.99,
        breach_event_id=uuid.uuid4(),
        raw_document_id=None,
        discovered_at=now,
    )
    # Other-tenant finding must never appear.
    parser_env.db.add_finding(
        tenant_id=other_tenant,
        finding_type=FindingType.STEALER_LOG,
        severity=Severity.CRITICAL,
        risk_score=99.0,
        confidence=0.99,
        raw_document_id=other_doc.id,
        discovered_at=now,
    )

    # Default listing: only evidence-backed parsed findings (raw_document_id IS NOT NULL)
    resp = parser_env.client.get("/api/v1/parser/findings")
    assert resp.status_code == 200
    assert resp.headers["Cache-Control"] == "no-store"
    body = ExtractedFindingListResponse.model_validate(resp.json())
    assert body.total == 3
    assert [item.id for item in body.items] == [
        str(f_stealer.id),
        str(f_paste.id),
        str(f_mention.id),
    ]
    assert body.items[0].entity_type is EntityType.DOMAIN
    assert body.items[0].entity_value == "corp.example"

    # Explicit finding_type filter (including breach_exposure)
    by_type = parser_env.client.get(
        "/api/v1/parser/findings", params={"finding_type": "breach_exposure"}
    )
    assert by_type.status_code == 200
    assert [i.id for i in ExtractedFindingListResponse.model_validate(by_type.json()).items] == [
        str(f_breach.id)
    ]

    # Severity + status filter
    by_sev_status = parser_env.client.get(
        "/api/v1/parser/findings", params={"severity": "high", "status": "triaged"}
    )
    assert by_sev_status.status_code == 200
    sev_body = ExtractedFindingListResponse.model_validate(by_sev_status.json())
    assert sev_body.total == 1
    assert sev_body.items[0].id == str(f_paste.id)

    # document_id + min_confidence filter
    by_doc_conf = parser_env.client.get(
        "/api/v1/parser/findings",
        params={"document_id": str(doc_a.id), "min_confidence": 0.75},
    )
    assert by_doc_conf.status_code == 200
    doc_conf_body = ExtractedFindingListResponse.model_validate(by_doc_conf.json())
    assert doc_conf_body.total == 1
    assert doc_conf_body.items[0].id == str(f_paste.id)

    # Invalid document_id returns empty list cleanly
    invalid_doc = parser_env.client.get(
        "/api/v1/parser/findings", params={"document_id": "not-a-uuid"}
    )
    assert invalid_doc.status_code == 200
    assert ExtractedFindingListResponse.model_validate(invalid_doc.json()).total == 0


# ---------------------------------------------------------------- POST /api/v1/parser/parse


def test_trigger_parse_queues_task_dispatches_exact_kwargs_and_audits(
    parser_env: ParserEnv,
) -> None:
    doc = parser_env.db.add_document(text_excerpt="Dark-web post mentioning alice@example.com")

    resp = parser_env.client.post(
        "/api/v1/parser/parse",
        json={"document_id": str(doc.id), "force_deterministic": True},
        headers={"X-Request-ID": "req-parse-1"},
    )
    assert resp.status_code == 202
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.headers["X-Request-ID"] == "req-parse-1"
    body = ParseTriggerResponse.model_validate(resp.json())
    assert body.status == "queued"
    assert body.task_id == "task-parse-001"
    assert body.document_id == str(doc.id)
    assert body.tenant_id == str(DEV_TENANT_ID)
    assert body.detail is None

    assert parser_env.dispatcher.calls == [
        {
            "tenant_id": str(DEV_TENANT_ID),
            "document_id": str(doc.id),
            "force_deterministic": True,
        }
    ]

    audits = parser_env.db.audit_entries()
    assert len(audits) == 1
    assert audits[0].actor_user_id is None
    assert audits[0].actor_type == "system"
    assert audits[0].action == "parser.parse_triggered"
    assert audits[0].resource_type == "raw_document"
    assert audits[0].resource_id == str(doc.id)
    assert audits[0].details_json == {"force_deterministic": True, "status": "queued"}
    assert audits[0].request_id == "req-parse-1"


def test_trigger_parse_returns_404_on_missing_other_tenant_or_invalid_uuid(
    parser_env: ParserEnv,
) -> None:
    other_tenant = uuid.UUID("00000000-0000-4000-8000-000000000066")
    other_doc = parser_env.db.add_document(tenant_id=other_tenant)

    for target in (str(uuid.uuid4()), "not-a-uuid", str(other_doc.id)):
        resp = parser_env.client.post("/api/v1/parser/parse", json={"document_id": target})
        assert resp.status_code == 404
        assert resp.headers["Cache-Control"] == "no-store"
        assert resp.json()["error"]["code"] == "not_found"

    assert parser_env.dispatcher.calls == []
    assert parser_env.db.audit_entries() == []


def test_trigger_parse_returns_422_on_document_without_normalized_text(
    parser_env: ParserEnv,
) -> None:
    binary_doc = parser_env.db.add_document(
        content_type="image/png",
        text_excerpt=None,
        byte_size=2048,
    )

    resp = parser_env.client.post(
        "/api/v1/parser/parse",
        json={"document_id": str(binary_doc.id)},
    )
    assert resp.status_code == 422
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.json()["error"]["code"] == "validation_error"
    assert "normalized text" in resp.json()["error"]["message"]
    assert parser_env.dispatcher.calls == []
    assert parser_env.db.audit_entries() == []


def test_trigger_parse_handles_broker_failure_without_leaking_credentials() -> None:
    secret_pw = "DO-NOT-LEAK-parser-broker-pw"
    broker_url = f"redis://:{secret_pw}@secret-redis.internal:6379/1"
    settings = build_settings(celery_broker_url=broker_url)
    db = _SqliteHarness()
    try:
        doc = db.add_document(text_excerpt="Leaked corpus sample")

        failing = RecordingParserDispatcher(
            fail_with=ConnectionError(f"{broker_url} connection refused")
        )
        service_failing = ParserService(
            settings,
            session_factory=db.session_factory,  # type: ignore[arg-type]
            task_dispatcher=failing,
        )
        with TestClient(
            create_app(settings, probes=FakeProbes(), parser_service=service_failing)
        ) as client:
            resp = client.post(
                "/api/v1/parser/parse",
                json={"document_id": str(doc.id), "force_deterministic": False},
                headers={"X-Request-ID": "req-parse-fail"},
            )
            assert resp.status_code == 202
            assert resp.headers["Cache-Control"] == "no-store"
            body = ParseTriggerResponse.model_validate(resp.json())
            assert body.status == "unavailable"
            assert body.task_id is None
            assert body.document_id == str(doc.id)
            assert body.detail is not None
            assert secret_pw not in resp.text
            assert "secret-redis.internal" not in resp.text

        audits = db.audit_entries()
        assert len(audits) == 1
        assert audits[0].action == "parser.parse_triggered"
        assert audits[0].details_json == {"force_deterministic": False, "status": "unavailable"}
        assert audits[0].request_id == "req-parse-fail"

        # Unconfigured dispatcher also degrades gracefully to status="unavailable".
        service_unconfigured = ParserService(
            settings,
            session_factory=db.session_factory,  # type: ignore[arg-type]
            task_dispatcher=None,
        )
        with TestClient(
            create_app(settings, probes=FakeProbes(), parser_service=service_unconfigured)
        ) as client:
            resp2 = client.post("/api/v1/parser/parse", json={"document_id": str(doc.id)})
            assert resp2.status_code == 202
            assert resp2.headers["Cache-Control"] == "no-store"
            body2 = ParseTriggerResponse.model_validate(resp2.json())
            assert body2.status == "unavailable"
            assert body2.task_id is None
    finally:
        db.close()


async def test_celery_parser_dispatcher_sends_exact_task_name_and_kwargs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[tuple[str, dict[str, Any]]] = []

    class _FakeResult:
        id = "celery-parse-uuid-456"

    class _FakeCelery:
        def send_task(self, name: str, *, kwargs: dict[str, Any]) -> _FakeResult:
            sent.append((name, kwargs))
            return _FakeResult()

        def close(self) -> None:
            pass

    dispatcher = CeleryParserTaskDispatcher(build_settings())
    monkeypatch.setattr(dispatcher, "_celery_app", lambda: _FakeCelery())

    doc_id = str(uuid.uuid4())
    task_id = await dispatcher.dispatch_parse(
        tenant_id=str(DEV_TENANT_ID),
        document_id=doc_id,
        force_deterministic=True,
    )
    assert task_id == "celery-parse-uuid-456"
    assert sent == [
        (
            PARSE_TASK_NAME,
            {
                "tenant_id": str(DEV_TENANT_ID),
                "document_id": doc_id,
                "force_deterministic": True,
            },
        )
    ]
    await dispatcher.aclose()


# ---------------------------------------------------------------- GET /api/v1/parser/runs


def test_list_parser_runs_scopes_to_extraction_task_type_and_tenant(
    parser_env: ParserEnv,
) -> None:
    now = datetime.now(UTC)
    other_tenant = uuid.UUID("00000000-0000-4000-8000-000000000055")

    older = parser_env.db.add_llm_run(
        role=Role.CORPUS_ANALYST,
        task_type=LLMTaskType.EXTRACTION,
        provider=LLMProvider.NVIDIA,
        model="parser-model-b",
        created_at=now - timedelta(minutes=15),
    )
    newer = parser_env.db.add_llm_run(
        role=Role.CORPUS_ANALYST,
        task_type=LLMTaskType.EXTRACTION,
        provider=LLMProvider.ANTHROPIC,
        model="parser-model-a",
        status="failed",
        error_detail="upstream timeout",
        created_at=now - timedelta(minutes=2),
    )
    # Non-extraction task_type in same tenant must be excluded.
    parser_env.db.add_llm_run(
        role=Role.SCOUT,
        task_type=LLMTaskType.DISCOVERY,
        provider=LLMProvider.GEMINI,
        model="scout-model-a",
        created_at=now,
    )
    # Extraction task_type in another tenant must be excluded.
    parser_env.db.add_llm_run(
        tenant_id=other_tenant,
        role=Role.CORPUS_ANALYST,
        task_type=LLMTaskType.EXTRACTION,
        provider=LLMProvider.NVIDIA,
        model="parser-model-a",
        created_at=now,
    )

    resp = parser_env.client.get("/api/v1/parser/runs")
    assert resp.status_code == 200
    assert resp.headers["Cache-Control"] == "no-store"
    body = ParserRunListResponse.model_validate(resp.json())
    assert body.total == 2
    assert [r.id for r in body.items] == [str(newer.id), str(older.id)]
    assert body.items[0].role is Role.CORPUS_ANALYST
    assert body.items[0].task_type is LLMTaskType.EXTRACTION
    assert body.items[0].status == "failed"
    assert body.items[0].error_detail == "upstream timeout"
    assert body.items[1].status == "succeeded"
    assert body.items[1].estimated_cost_usd == pytest.approx(0.0025)


# ---------------------------------------------------------------- database unavailable


def test_parser_endpoints_return_503_when_database_not_configured() -> None:
    settings = build_settings(database_url="")
    service = ParserService(settings, session_factory=None, task_dispatcher=None)
    with TestClient(create_app(settings, probes=FakeProbes(), parser_service=service)) as client:
        for method, path, body in (
            ("GET", "/api/v1/parser/documents", None),
            ("GET", f"/api/v1/parser/documents/{uuid.uuid4()}", None),
            ("GET", "/api/v1/parser/findings", None),
            ("POST", "/api/v1/parser/parse", {"document_id": str(uuid.uuid4())}),
            ("GET", "/api/v1/parser/runs", None),
        ):
            response = client.request(method, path, json=body)
            assert response.status_code == 503
            assert response.json()["error"]["message"] == "database unavailable"
            assert response.headers["Cache-Control"] == "no-store"
