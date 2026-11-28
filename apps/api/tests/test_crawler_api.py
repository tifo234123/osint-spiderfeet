"""Unit tests for the PR-05 Sources & Crawl Jobs FastAPI surface."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import pytest
import sqlalchemy as sa
from conftest import FakeProbes, build_settings
from fastapi.testclient import TestClient
from sentinelforge_shared.schemas import (
    CandidateStatus,
    CrawlJobStatus,
    NetworkTier,
    SourceType,
    UserRole,
)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from sentinelforge_api.crawler.schemas import (
    CrawlJobCreateRequest,
    CrawlJobListResponse,
    CrawlJobResponse,
    SourceCreateRequest,
    SourceListResponse,
    SourceResponse,
)
from sentinelforge_api.crawler.service import (
    ActiveCrawlJobConflictError,
    CrawlerService,
    SourceValidationError,
)
from sentinelforge_api.db.models import AuditLog, CrawlJob, Source, SourceCandidate, User
from sentinelforge_api.main import create_app
from sentinelforge_api.seed import DEV_TENANT_ID, SEED_NAMESPACE

ONION_URL = "http://abcdefghijklmnop234567234567234567234567234567234567ad.onion"
CLEARNET_URL = "https://paste.example.com"


# ---------------------------------------------------------------- SQLite async session harness


_SQLITE_DDL = (
    """
    CREATE TABLE users (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role VARCHAR(16) NOT NULL DEFAULT 'viewer',
        totp_secret_encrypted TEXT,
        is_active BOOLEAN NOT NULL DEFAULT 1,
        created_at DATETIME NOT NULL,
        updated_at DATETIME NOT NULL,
        UNIQUE (tenant_id, id)
    )
    """,
    """
    CREATE TABLE source_candidates (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        source_type VARCHAR(32) NOT NULL,
        network_tier VARCHAR(32) NOT NULL,
        canonical_url_or_handle TEXT NOT NULL,
        discovered_via VARCHAR(16) NOT NULL,
        discovery_query TEXT,
        reasoning TEXT NOT NULL,
        watch_term_hit_rate REAL NOT NULL,
        freshness_score REAL NOT NULL,
        link_centrality_score REAL NOT NULL,
        composite_score REAL NOT NULL,
        admission_threshold REAL NOT NULL DEFAULT 0.5,
        auto_scrape_eligible BOOLEAN NOT NULL DEFAULT 0,
        status VARCHAR(32) NOT NULL DEFAULT 'discovered',
        tor_circuit_isolation_required BOOLEAN NOT NULL,
        evidence_doc_ids JSON NOT NULL DEFAULT '[]',
        llm_run_id TEXT,
        discovered_at DATETIME NOT NULL,
        UNIQUE (tenant_id, id),
        UNIQUE (tenant_id, canonical_url_or_handle)
    )
    """,
    """
    CREATE TABLE sources (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        candidate_id TEXT,
        name TEXT NOT NULL,
        source_type VARCHAR(32) NOT NULL,
        network_tier VARCHAR(32) NOT NULL,
        canonical_url_or_handle TEXT NOT NULL,
        politeness_delay_seconds INTEGER NOT NULL DEFAULT 10,
        max_circuits_per_source INTEGER NOT NULL DEFAULT 0,
        clearnet_fallback_allowed BOOLEAN NOT NULL DEFAULT 0,
        tor_circuit_isolation_required BOOLEAN NOT NULL DEFAULT 1,
        composite_score REAL NOT NULL,
        enabled BOOLEAN NOT NULL DEFAULT 0,
        last_crawled_at DATETIME,
        approved_by TEXT,
        approved_at DATETIME,
        created_at DATETIME NOT NULL,
        updated_at DATETIME NOT NULL,
        UNIQUE (tenant_id, id),
        UNIQUE (tenant_id, canonical_url_or_handle),
        UNIQUE (tenant_id, candidate_id),
        CONSTRAINT ck_sources_composite_score
            CHECK (composite_score BETWEEN 0.5 AND 1.0),
        CONSTRAINT ck_sources_politeness_delay
            CHECK (politeness_delay_seconds BETWEEN 1 AND 86400),
        CONSTRAINT ck_sources_max_circuits
            CHECK (max_circuits_per_source BETWEEN 0 AND 8),
        CONSTRAINT ck_sources_onion_policy
            CHECK (
                network_tier <> 'tor_onion'
                OR (
                    NOT clearnet_fallback_allowed
                    AND tor_circuit_isolation_required
                    AND max_circuits_per_source >= 1
                )
            ),
        CONSTRAINT ck_sources_non_tor_policy
            CHECK (
                network_tier NOT IN ('telegram_mtproto', 'local')
                OR (NOT clearnet_fallback_allowed AND max_circuits_per_source = 0)
            ),
        CONSTRAINT ck_sources_approval_pair
            CHECK ((approved_by IS NULL) = (approved_at IS NULL)),
        CONSTRAINT ck_sources_enabled_requires_approval
            CHECK (NOT enabled OR (approved_by IS NOT NULL AND candidate_id IS NOT NULL))
    )
    """,
    """
    CREATE TABLE crawl_jobs (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        source_id TEXT NOT NULL,
        status VARCHAR(16) NOT NULL DEFAULT 'queued',
        tor_circuit_id TEXT,
        pages_fetched INTEGER NOT NULL DEFAULT 0,
        bytes_archived INTEGER NOT NULL DEFAULT 0,
        error_detail TEXT,
        started_at DATETIME,
        finished_at DATETIME,
        created_at DATETIME NOT NULL,
        CONSTRAINT ck_crawl_jobs_counters
            CHECK (pages_fetched >= 0 AND bytes_archived >= 0),
        CONSTRAINT ck_crawl_jobs_lifecycle
            CHECK (
                CASE status
                WHEN 'queued' THEN started_at IS NULL AND finished_at IS NULL
                WHEN 'running' THEN started_at IS NOT NULL AND finished_at IS NULL
                WHEN 'cancelled' THEN finished_at IS NOT NULL
                ELSE started_at IS NOT NULL AND finished_at IS NOT NULL END
            ),
        CONSTRAINT ck_crawl_jobs_time_order
            CHECK (started_at IS NULL OR finished_at IS NULL OR finished_at >= started_at),
        CONSTRAINT ck_crawl_jobs_error_when_failed
            CHECK (status <> 'failed' OR error_detail IS NOT NULL)
    )
    """,
    """
    CREATE UNIQUE INDEX uq_crawl_jobs_one_active_per_source
        ON crawl_jobs (source_id)
        WHERE status IN ('queued', 'running')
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
        created_at DATETIME NOT NULL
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

    def close(self) -> None:
        self.engine.dispose()


@dataclass
class RecordingDispatcher:
    calls: list[dict[str, Any]] = field(default_factory=list)
    fail_with: Exception | None = None
    closed: bool = False

    async def dispatch_crawl(
        self,
        *,
        job_id: str,
        source_id: str,
        tenant_id: str,
        seed_urls: list[str],
        network_tier: str,
        politeness_delay_seconds: float,
        max_pages: int,
        max_bytes: int,
        max_depth: int,
    ) -> None:
        self.calls.append(
            {
                "job_id": job_id,
                "source_id": source_id,
                "tenant_id": tenant_id,
                "seed_urls": seed_urls,
                "network_tier": network_tier,
                "politeness_delay_seconds": politeness_delay_seconds,
                "max_pages": max_pages,
                "max_bytes": max_bytes,
                "max_depth": max_depth,
            }
        )
        if self.fail_with is not None:
            raise self.fail_with

    async def aclose(self) -> None:
        self.closed = True


@dataclass
class CrawlerEnv:
    client: TestClient
    db: _SqliteHarness
    dispatcher: RecordingDispatcher
    service: CrawlerService


@pytest.fixture
def crawler_env() -> Iterator[CrawlerEnv]:
    settings = build_settings()
    db = _SqliteHarness()
    dispatcher = RecordingDispatcher()
    service = CrawlerService(
        settings,
        session_factory=db.session_factory,  # type: ignore[arg-type]
        task_dispatcher=dispatcher,
    )
    app = create_app(settings, probes=FakeProbes(), crawler_service=service)
    with TestClient(app) as client:
        yield CrawlerEnv(client=client, db=db, dispatcher=dispatcher, service=service)
    db.close()


def _create_source(
    client: TestClient,
    *,
    name: str = "Onion Paste Board",
    source_type: str = "paste_site",
    network_tier: str = "tor_onion",
    canonical_url_or_handle: str = ONION_URL,
    enabled: bool = True,
    headers: dict[str, str] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "name": name,
        "source_type": source_type,
        "network_tier": network_tier,
        "canonical_url_or_handle": canonical_url_or_handle,
        "enabled": enabled,
        **extra,
    }
    response = client.post("/api/v1/sources", json=payload, headers=headers or {})
    assert response.status_code == 201, response.text
    result: dict[str, Any] = response.json()
    return result


# ---------------------------------------------------------------- schema validation


@pytest.mark.parametrize(
    "payload",
    [
        # tor_onion MUST NOT allow clearnet fallback
        {
            "name": "Bad Onion Fallback",
            "source_type": "breach_forum",
            "network_tier": "tor_onion",
            "canonical_url_or_handle": ONION_URL,
            "clearnet_fallback_allowed": True,
        },
        # tor_onion MUST require tor_circuit_isolation_required=True
        {
            "name": "Bad Onion Isolation",
            "source_type": "breach_forum",
            "network_tier": "tor_onion",
            "canonical_url_or_handle": ONION_URL,
            "tor_circuit_isolation_required": False,
        },
        # tor_onion MUST have max_circuits_per_source >= 1
        {
            "name": "Bad Onion Zero Circuits",
            "source_type": "breach_forum",
            "network_tier": "tor_onion",
            "canonical_url_or_handle": ONION_URL,
            "max_circuits_per_source": 0,
        },
        # composite_score < 0.5 rejected
        {
            "name": "Low Score",
            "source_type": "paste_site",
            "network_tier": "clearnet",
            "canonical_url_or_handle": CLEARNET_URL,
            "composite_score": 0.49,
        },
        # composite_score > 1.0 rejected
        {
            "name": "High Score",
            "source_type": "paste_site",
            "network_tier": "clearnet",
            "canonical_url_or_handle": CLEARNET_URL,
            "composite_score": 1.01,
        },
        # politeness_delay_seconds out of bounds
        {
            "name": "Zero Delay",
            "source_type": "paste_site",
            "network_tier": "clearnet",
            "canonical_url_or_handle": CLEARNET_URL,
            "politeness_delay_seconds": 0,
        },
        # max_circuits_per_source > 8 rejected
        {
            "name": "Too Many Circuits",
            "source_type": "paste_site",
            "network_tier": "tor_onion",
            "canonical_url_or_handle": ONION_URL,
            "max_circuits_per_source": 9,
        },
        # blank name rejected
        {
            "name": "   ",
            "source_type": "paste_site",
            "network_tier": "clearnet",
            "canonical_url_or_handle": CLEARNET_URL,
        },
        # whitespace in canonical_url_or_handle rejected
        {
            "name": "Space URL",
            "source_type": "paste_site",
            "network_tier": "clearnet",
            "canonical_url_or_handle": "https://paste.example.com/has space",
        },
        # extra unknown fields forbidden
        {
            "name": "Extra Field",
            "source_type": "paste_site",
            "network_tier": "clearnet",
            "canonical_url_or_handle": CLEARNET_URL,
            "unexpected_key": True,
        },
        # non-tor tier with explicit circuits > 0 rejected
        {
            "name": "Local With Circuits",
            "source_type": "local_corpus",
            "network_tier": "local",
            "canonical_url_or_handle": "local://fixtures/dump",
            "max_circuits_per_source": 2,
        },
        # non-tor tier with clearnet_fallback_allowed=True rejected
        {
            "name": "Telegram Fallback",
            "source_type": "telegram_channel",
            "network_tier": "telegram_mtproto",
            "canonical_url_or_handle": "t.me/example_channel",
            "clearnet_fallback_allowed": True,
        },
        # tor_onion with clearnet URL rejected
        {
            "name": "Onion Tier Clearnet URL",
            "source_type": "paste_site",
            "network_tier": "tor_onion",
            "canonical_url_or_handle": CLEARNET_URL,
        },
        # clearnet with .onion URL rejected
        {
            "name": "Clearnet Tier Onion URL",
            "source_type": "paste_site",
            "network_tier": "clearnet",
            "canonical_url_or_handle": ONION_URL,
        },
        # tor_onion with non-http scheme rejected
        {
            "name": "Onion FTP URL",
            "source_type": "paste_site",
            "network_tier": "tor_onion",
            "canonical_url_or_handle": "ftp://example.onion/path",
        },
        # clearnet with non-http scheme rejected
        {
            "name": "Clearnet Local Handle",
            "source_type": "paste_site",
            "network_tier": "clearnet",
            "canonical_url_or_handle": "local://fixtures/dump",
        },
    ],
)
def test_create_source_rejects_invalid_payloads_with_422(
    crawler_env: CrawlerEnv, payload: dict[str, Any]
) -> None:
    response = crawler_env.client.post("/api/v1/sources", json=payload)

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"
    assert response.headers["Cache-Control"] == "no-store"


def test_source_create_request_defaults_non_tor_circuits_to_zero() -> None:
    model = SourceCreateRequest(
        name="Local Dump",
        source_type=SourceType.LOCAL_CORPUS,
        network_tier=NetworkTier.LOCAL,
        canonical_url_or_handle="local://fixtures/dump",
    )
    assert model.max_circuits_per_source == 0
    assert model.clearnet_fallback_allowed is False


@pytest.mark.parametrize(
    "payload",
    [
        {"source_id": str(uuid.uuid4()), "max_pages": 0},
        {"source_id": str(uuid.uuid4()), "max_pages": 501},
        {"source_id": str(uuid.uuid4()), "max_bytes": 512},
        {"source_id": str(uuid.uuid4()), "max_depth": 6},
        {"source_id": str(uuid.uuid4()), "extra_field": 1},
    ],
)
def test_create_crawl_job_rejects_invalid_budget_with_422(
    crawler_env: CrawlerEnv, payload: dict[str, Any]
) -> None:
    response = crawler_env.client.post("/api/v1/crawl-jobs", json=payload)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


# ---------------------------------------------------------------- sources endpoints


def test_create_and_list_sources_persists_and_audits(crawler_env: CrawlerEnv) -> None:
    resp_onion = crawler_env.client.post(
        "/api/v1/sources",
        json={
            "name": "  Onion Paste Board  ",
            "source_type": "paste_site",
            "network_tier": "tor_onion",
            "canonical_url_or_handle": ONION_URL,
            "politeness_delay_seconds": 10,
            "max_circuits_per_source": 4,
            "composite_score": 0.85,
            "enabled": True,
        },
        headers={"X-Request-ID": "req-src-1"},
    )
    assert resp_onion.status_code == 201
    assert resp_onion.headers["Cache-Control"] == "no-store"
    assert resp_onion.headers["X-Request-ID"] == "req-src-1"
    onion = SourceResponse.model_validate(resp_onion.json())
    assert onion.name == "Onion Paste Board"
    assert onion.network_tier is NetworkTier.TOR_ONION
    assert onion.clearnet_fallback_allowed is False
    assert onion.tor_circuit_isolation_required is True
    assert onion.max_circuits_per_source == 4
    assert onion.composite_score == 0.85
    assert onion.enabled is True
    assert onion.last_crawled_at is None

    _create_source(
        crawler_env.client,
        name="Clearnet Paste",
        source_type="paste_site",
        network_tier="clearnet",
        canonical_url_or_handle=CLEARNET_URL,
        enabled=False,
    )

    listed = crawler_env.client.get("/api/v1/sources")
    assert listed.status_code == 200
    assert listed.headers["Cache-Control"] == "no-store"
    body = SourceListResponse.model_validate(listed.json())
    assert body.total == 2
    assert {item.canonical_url_or_handle for item in body.items} == {ONION_URL, CLEARNET_URL}

    filtered = crawler_env.client.get(
        "/api/v1/sources", params={"enabled": "true", "network_tier": "tor_onion"}
    )
    assert filtered.status_code == 200
    filtered_body = SourceListResponse.model_validate(filtered.json())
    assert filtered_body.total == 1
    assert filtered_body.items[0].id == onion.id

    audits = crawler_env.db.audit_entries()
    assert [a.action for a in audits] == ["source.create", "source.create"]
    assert audits[0].resource_type == "source"
    assert audits[0].resource_id == onion.id
    assert audits[0].request_id == "req-src-1"
    assert audits[0].tenant_id == DEV_TENANT_ID


def test_create_duplicate_source_returns_409(crawler_env: CrawlerEnv) -> None:
    _create_source(crawler_env.client)
    duplicate = crawler_env.client.post(
        "/api/v1/sources",
        json={
            "name": "Duplicate Onion",
            "source_type": "paste_site",
            "network_tier": "tor_onion",
            "canonical_url_or_handle": ONION_URL,
        },
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "conflict"
    assert duplicate.headers["Cache-Control"] == "no-store"


# ---------------------------------------------------------------- crawl jobs endpoints


def test_enqueue_crawl_job_dispatches_and_lists(crawler_env: CrawlerEnv) -> None:
    source = _create_source(crawler_env.client)
    source_id = source["id"]

    response = crawler_env.client.post(
        "/api/v1/crawl-jobs",
        json={
            "source_id": source_id,
            "max_pages": 50,
            "max_bytes": 10_485_760,
            "max_depth": 3,
        },
        headers={"X-Request-ID": "req-job-1"},
    )
    assert response.status_code == 201
    assert response.headers["Cache-Control"] == "no-store"
    job = CrawlJobResponse.model_validate(response.json())
    assert job.source_id == source_id
    assert job.status is CrawlJobStatus.QUEUED
    assert job.pages_fetched == 0
    assert job.bytes_archived == 0
    assert job.started_at is None
    assert job.finished_at is None

    assert crawler_env.dispatcher.calls == [
        {
            "job_id": job.id,
            "source_id": source_id,
            "tenant_id": str(DEV_TENANT_ID),
            "seed_urls": [ONION_URL],
            "network_tier": "tor_onion",
            "politeness_delay_seconds": 5.0,
            "max_pages": 50,
            "max_bytes": 10_485_760,
            "max_depth": 3,
        }
    ]

    listed = crawler_env.client.get(
        "/api/v1/crawl-jobs", params={"source_id": source_id, "status": "queued"}
    )
    assert listed.status_code == 200
    assert listed.headers["Cache-Control"] == "no-store"
    list_body = CrawlJobListResponse.model_validate(listed.json())
    assert list_body.total == 1
    assert list_body.items[0].id == job.id

    empty = crawler_env.client.get("/api/v1/crawl-jobs", params={"status": "succeeded"})
    assert empty.status_code == 200
    assert CrawlJobListResponse.model_validate(empty.json()).total == 0

    audits = crawler_env.db.audit_entries()
    enqueue_audit = next(a for a in audits if a.action == "crawl_job.enqueue")
    assert enqueue_audit.resource_type == "crawl_job"
    assert enqueue_audit.resource_id == job.id
    assert enqueue_audit.request_id == "req-job-1"
    assert enqueue_audit.details_json["max_pages"] == 50


def test_enqueue_crawl_job_404_when_source_missing(crawler_env: CrawlerEnv) -> None:
    missing_id = str(uuid.uuid4())
    response = crawler_env.client.post("/api/v1/crawl-jobs", json={"source_id": missing_id})
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"
    assert response.headers["Cache-Control"] == "no-store"

    bad_uuid = crawler_env.client.post("/api/v1/crawl-jobs", json={"source_id": "not-a-uuid"})
    assert bad_uuid.status_code == 404


def test_enqueue_crawl_job_409_when_source_disabled(crawler_env: CrawlerEnv) -> None:
    source = _create_source(crawler_env.client, enabled=False)
    response = crawler_env.client.post("/api/v1/crawl-jobs", json={"source_id": source["id"]})
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "conflict"
    assert "disabled" in response.json()["error"]["message"]
    assert crawler_env.dispatcher.calls == []


def test_enqueue_crawl_job_409_on_active_job_conflict(crawler_env: CrawlerEnv) -> None:
    source = _create_source(crawler_env.client)
    first = crawler_env.client.post("/api/v1/crawl-jobs", json={"source_id": source["id"]})
    assert first.status_code == 201

    second = crawler_env.client.post("/api/v1/crawl-jobs", json={"source_id": source["id"]})
    assert second.status_code == 409
    assert second.json()["error"]["code"] == "conflict"
    assert "active crawl job" in second.json()["error"]["message"]
    assert second.headers["Cache-Control"] == "no-store"
    assert len(crawler_env.dispatcher.calls) == 1


async def test_unique_partial_index_race_maps_integrity_error_to_conflict(
    crawler_env: CrawlerEnv,
) -> None:
    """Proves DB partial unique index ``uq_crawl_jobs_one_active_per_source`` also yields 409."""
    source = _create_source(crawler_env.client)
    source_uuid = uuid.UUID(source["id"])

    # Insert an active job owned by another tenant for the same source_id so the
    # tenant-scoped pre-check doesn't see it, forcing the SQLite partial unique index to fire.
    other_tenant = uuid.UUID("00000000-0000-4000-8000-000000000099")
    with crawler_env.db.sync_factory() as session:
        session.add(
            CrawlJob(
                id=uuid.uuid4(),
                tenant_id=other_tenant,
                source_id=source_uuid,
                status=CrawlJobStatus.RUNNING,
                pages_fetched=0,
                bytes_archived=0,
                started_at=datetime.now(UTC),
                created_at=datetime.now(UTC),
            )
        )
        session.commit()

    with pytest.raises(ActiveCrawlJobConflictError):
        await crawler_env.service.create_crawl_job(CrawlJobCreateRequest(source_id=source["id"]))


def test_dispatch_failure_marks_job_failed_and_frees_source_for_retry() -> None:
    settings = build_settings(celery_broker_url="redis://:DO-NOT-LEAK-broker-pw@redis:6379/1")
    db = _SqliteHarness()
    failing = RecordingDispatcher(
        fail_with=ConnectionError("redis://:DO-NOT-LEAK-broker-pw@redis:6379/1 refused")
    )
    service = CrawlerService(
        settings,
        session_factory=db.session_factory,  # type: ignore[arg-type]
        task_dispatcher=failing,
    )
    try:
        with TestClient(
            create_app(settings, probes=FakeProbes(), crawler_service=service)
        ) as client:
            source = _create_source(client)
            response = client.post(
                "/api/v1/crawl-jobs",
                json={"source_id": source["id"]},
                headers={"X-Request-ID": "req-dispatch-fail"},
            )
            assert response.status_code == 201
            failed_job = CrawlJobResponse.model_validate(response.json())
            assert failed_job.status is CrawlJobStatus.FAILED
            assert failed_job.started_at is not None
            assert failed_job.finished_at is not None
            assert failed_job.finished_at >= failed_job.started_at
            assert failed_job.error_detail is not None
            assert failed_job.error_detail.startswith("dispatch failed:")
            assert "DO-NOT-LEAK-broker-pw" not in response.text
            assert len(failing.calls) == 1

            audits = db.audit_entries()
            fail_audit = next(a for a in audits if a.action == "crawl_job.dispatch_failed")
            assert fail_audit.resource_type == "crawl_job"
            assert fail_audit.resource_id == failed_job.id
            assert fail_audit.request_id == "req-dispatch-fail"

            # Because the failed job is terminal, uq_crawl_jobs_one_active_per_source is freed.
            failing.fail_with = None
            retry = client.post("/api/v1/crawl-jobs", json={"source_id": source["id"]})
            assert retry.status_code == 201
            retry_job = CrawlJobResponse.model_validate(retry.json())
            assert retry_job.id != failed_job.id
            assert retry_job.status is CrawlJobStatus.QUEUED
            assert len(failing.calls) == 2
    finally:
        db.close()

    # Also verify dispatcher=None works cleanly and leaves job queued.
    db2 = _SqliteHarness()
    service_no_broker = CrawlerService(
        settings,
        session_factory=db2.session_factory,  # type: ignore[arg-type]
        task_dispatcher=None,
    )
    try:
        with TestClient(
            create_app(settings, probes=FakeProbes(), crawler_service=service_no_broker)
        ) as client:
            source = _create_source(client)
            response = client.post("/api/v1/crawl-jobs", json={"source_id": source["id"]})
            assert response.status_code == 201
            assert response.json()["status"] == "queued"
    finally:
        db2.close()


def test_enabled_source_populates_approval_and_disabled_leaves_approval_null(
    crawler_env: CrawlerEnv,
) -> None:
    enabled_resp = _create_source(
        crawler_env.client,
        name="Approved Onion",
        network_tier="tor_onion",
        canonical_url_or_handle=ONION_URL,
        enabled=True,
    )
    disabled_resp = _create_source(
        crawler_env.client,
        name="Disabled Clearnet",
        network_tier="clearnet",
        canonical_url_or_handle=CLEARNET_URL,
        enabled=False,
    )

    expected_operator_id = uuid.uuid5(SEED_NAMESPACE, f"{DEV_TENANT_ID}|user|system-operator")
    with crawler_env.db.sync_factory() as session:
        enabled_row = session.get(Source, uuid.UUID(enabled_resp["id"]))
        assert enabled_row is not None
        assert enabled_row.candidate_id is not None
        assert enabled_row.approved_by == expected_operator_id
        assert enabled_row.approved_at is not None

        operator = session.get(User, expected_operator_id)
        assert operator is not None
        assert operator.tenant_id == DEV_TENANT_ID
        assert operator.role is UserRole.ADMIN
        assert operator.is_active is True

        candidate = session.get(SourceCandidate, enabled_row.candidate_id)
        assert candidate is not None
        assert candidate.status is CandidateStatus.APPROVED
        assert candidate.canonical_url_or_handle == ONION_URL

        disabled_row = session.get(Source, uuid.UUID(disabled_resp["id"]))
        assert disabled_row is not None
        assert disabled_row.candidate_id is None
        assert disabled_row.approved_by is None
        assert disabled_row.approved_at is None

    # Immediate crawl job creation succeeds for the enabled source.
    job_resp = crawler_env.client.post("/api/v1/crawl-jobs", json={"source_id": enabled_resp["id"]})
    assert job_resp.status_code == 201


@pytest.mark.parametrize(
    ("source_type", "network_tier", "handle"),
    [
        ("local_corpus", "local", "local://fixtures/dump"),
        ("telegram_channel", "telegram_mtproto", "t.me/example_channel"),
    ],
)
def test_enqueue_crawl_job_422_for_non_http_network_tiers(
    crawler_env: CrawlerEnv,
    source_type: str,
    network_tier: str,
    handle: str,
) -> None:
    source = _create_source(
        crawler_env.client,
        name=f"Non-HTTP {network_tier}",
        source_type=source_type,
        network_tier=network_tier,
        canonical_url_or_handle=handle,
        enabled=True,
    )
    response = crawler_env.client.post("/api/v1/crawl-jobs", json={"source_id": source["id"]})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"
    assert crawler_env.dispatcher.calls == []


def test_check_constraint_integrity_error_maps_to_422_not_409(
    crawler_env: CrawlerEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _CheckOrig(Exception):
        pgcode = "23514"

    async def _raise_check_error(*args: Any, **kwargs: Any) -> Any:
        raise IntegrityError(
            "INSERT INTO sources ...",
            {},
            _CheckOrig('new row for relation "sources" violates check constraint "ck_sources_foo"'),
        )

    monkeypatch.setattr(_AsyncSessionAdapter, "flush", _raise_check_error)

    response = crawler_env.client.post(
        "/api/v1/sources",
        json={
            "name": "Check Violation Source",
            "source_type": "paste_site",
            "network_tier": "clearnet",
            "canonical_url_or_handle": CLEARNET_URL,
            "enabled": False,
        },
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


async def test_service_check_integrity_error_raises_source_validation_error(
    crawler_env: CrawlerEnv,
) -> None:
    """Direct DB CHECK violation in SQLite raises SourceValidationError rather than 409."""
    payload = SourceCreateRequest.model_construct(
        name="Out Of Bounds Score",
        source_type=SourceType.PASTE_SITE,
        network_tier=NetworkTier.CLEARNET,
        canonical_url_or_handle=CLEARNET_URL,
        politeness_delay_seconds=5,
        max_circuits_per_source=0,
        clearnet_fallback_allowed=False,
        tor_circuit_isolation_required=False,
        composite_score=0.1,
        enabled=False,
    )
    with pytest.raises(SourceValidationError):
        await crawler_env.service.create_source(payload)


# ---------------------------------------------------------------- cancellation


def test_cancel_crawl_job_transitions_to_cancelled_and_allows_reenqueue(
    crawler_env: CrawlerEnv,
) -> None:
    source = _create_source(crawler_env.client)
    created = crawler_env.client.post("/api/v1/crawl-jobs", json={"source_id": source["id"]}).json()
    job_id = created["id"]

    cancelled = crawler_env.client.post(
        f"/api/v1/crawl-jobs/{job_id}/cancel",
        headers={"X-Request-ID": "req-cancel-1"},
    )
    assert cancelled.status_code == 200
    assert cancelled.headers["Cache-Control"] == "no-store"
    body = CrawlJobResponse.model_validate(cancelled.json())
    assert body.status is CrawlJobStatus.CANCELLED
    assert body.finished_at is not None

    # Cancelling an already cancelled job returns 409.
    second_cancel = crawler_env.client.post(f"/api/v1/crawl-jobs/{job_id}/cancel")
    assert second_cancel.status_code == 409
    assert second_cancel.json()["error"]["code"] == "conflict"
    assert second_cancel.headers["Cache-Control"] == "no-store"

    # With the previous job cancelled, a new crawl job can now be enqueued for the source.
    reenqueued = crawler_env.client.post("/api/v1/crawl-jobs", json={"source_id": source["id"]})
    assert reenqueued.status_code == 201
    assert reenqueued.json()["id"] != job_id

    audits = crawler_env.db.audit_entries()
    cancel_audit = next(a for a in audits if a.action == "crawl_job.cancel")
    assert cancel_audit.resource_type == "crawl_job"
    assert cancel_audit.resource_id == job_id
    assert cancel_audit.request_id == "req-cancel-1"
    assert cancel_audit.details_json == {"source_id": source["id"], "previous_status": "queued"}


def test_cancel_missing_crawl_job_returns_404(crawler_env: CrawlerEnv) -> None:
    response = crawler_env.client.post(f"/api/v1/crawl-jobs/{uuid.uuid4()}/cancel")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"
    assert response.headers["Cache-Control"] == "no-store"

    bad = crawler_env.client.post("/api/v1/crawl-jobs/not-a-uuid/cancel")
    assert bad.status_code == 404


def test_crawler_endpoints_return_503_when_database_not_configured() -> None:
    settings = build_settings(database_url="")
    service = CrawlerService(settings, session_factory=None, task_dispatcher=None)
    with TestClient(create_app(settings, probes=FakeProbes(), crawler_service=service)) as client:
        for method, path, body in (
            ("GET", "/api/v1/sources", None),
            (
                "POST",
                "/api/v1/sources",
                {
                    "name": "S",
                    "source_type": "paste_site",
                    "network_tier": "clearnet",
                    "canonical_url_or_handle": CLEARNET_URL,
                },
            ),
            ("GET", "/api/v1/crawl-jobs", None),
            ("POST", "/api/v1/crawl-jobs", {"source_id": str(uuid.uuid4())}),
            ("POST", f"/api/v1/crawl-jobs/{uuid.uuid4()}/cancel", None),
        ):
            response = client.request(method, path, json=body)
            assert response.status_code == 503
            assert response.json()["error"]["message"] == "database unavailable"
            assert response.headers["Cache-Control"] == "no-store"


def test_tenant_isolation_hides_other_tenant_sources_and_jobs(crawler_env: CrawlerEnv) -> None:
    other_tenant = uuid.UUID("00000000-0000-4000-8000-000000000002")
    other_user_id = uuid.uuid4()
    other_candidate_id = uuid.uuid4()
    other_source_id = uuid.uuid4()
    other_job_id = uuid.uuid4()
    now = datetime.now(UTC)
    with crawler_env.db.sync_factory() as session:
        session.add(
            User(
                id=other_user_id,
                tenant_id=other_tenant,
                email="operator+00000002@sentinelforge.local",
                password_hash="$argon2id$v=19$m=65536,t=3,p=4$c2VudGluZWxmb3JnZWRldlNhbHQ$c2VudGluZWxmb3JnZWRldkhhc2hMb2NrZWRBZG1pbg",
                role=UserRole.ADMIN,
                is_active=True,
                created_at=now,
                updated_at=now,
            )
        )
        session.add(
            SourceCandidate(
                id=other_candidate_id,
                tenant_id=other_tenant,
                source_type=SourceType.PASTE_SITE,
                network_tier=NetworkTier.CLEARNET,
                canonical_url_or_handle="https://other.example.com",
                discovered_via="seed",
                reasoning="Other tenant seed",
                watch_term_hit_rate=0.8,
                freshness_score=0.8,
                link_centrality_score=0.8,
                composite_score=0.8,
                admission_threshold=0.5,
                auto_scrape_eligible=True,
                status=CandidateStatus.APPROVED,
                tor_circuit_isolation_required=False,
                evidence_doc_ids=[],
                discovered_at=now,
            )
        )
        session.add(
            Source(
                id=other_source_id,
                tenant_id=other_tenant,
                candidate_id=other_candidate_id,
                name="Other Tenant Source",
                source_type=SourceType.PASTE_SITE,
                network_tier=NetworkTier.CLEARNET,
                canonical_url_or_handle="https://other.example.com",
                politeness_delay_seconds=5,
                max_circuits_per_source=0,
                clearnet_fallback_allowed=False,
                tor_circuit_isolation_required=False,
                composite_score=0.8,
                enabled=True,
                approved_by=other_user_id,
                approved_at=now,
                created_at=now,
                updated_at=now,
            )
        )
        session.add(
            CrawlJob(
                id=other_job_id,
                tenant_id=other_tenant,
                source_id=other_source_id,
                status=CrawlJobStatus.QUEUED,
                pages_fetched=0,
                bytes_archived=0,
                created_at=now,
            )
        )
        session.commit()

    assert crawler_env.client.get("/api/v1/sources").json()["total"] == 0
    assert crawler_env.client.get("/api/v1/crawl-jobs").json()["total"] == 0
    assert (
        crawler_env.client.post(
            "/api/v1/crawl-jobs", json={"source_id": str(other_source_id)}
        ).status_code
        == 404
    )
    assert crawler_env.client.post(f"/api/v1/crawl-jobs/{other_job_id}/cancel").status_code == 404
