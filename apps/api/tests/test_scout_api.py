"""Unit tests for the PR-06 AI Scout dark-web source discovery API surface."""

from __future__ import annotations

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
    CandidateStatus,
    Effort,
    LLMProvider,
    LLMTaskType,
    NetworkTier,
    Role,
    SourceType,
    UserRole,
)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from sentinelforge_api.db.models import AuditLog, LLMRun, Source, SourceCandidate, User
from sentinelforge_api.main import create_app
from sentinelforge_api.scout.schemas import (
    CandidateApproveResponse,
    ScoutDiscoverResponse,
    ScoutRunListResponse,
    SourceCandidateListResponse,
    SourceCandidateResponse,
)
from sentinelforge_api.scout.service import (
    SCOUT_DISCOVER_TASK_NAME,
    CandidateConflictError,
    CandidateValidationError,
    CeleryScoutTaskDispatcher,
    ScoutService,
)
from sentinelforge_api.seed import DEV_TENANT_ID, SEED_NAMESPACE

ONION_URL_1 = "http://abcdefghijklmnop234567234567234567234567234567234567ad.onion"
ONION_URL_2 = "http://bcdefghijklmnopq234567234567234567234567234567234567ad.onion"
CLEARNET_URL = "https://paste.example.com"
TELEGRAM_HANDLE = "t.me/leak_feed_example"
LOCAL_HANDLE = "local://fixtures/scout_dump"
HEX_64_A = "a" * 64
HEX_64_B = "b" * 64


# ---------------------------------------------------------------- SQLite DDL mirroring PostgreSQL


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
        UNIQUE (tenant_id, id),
        CONSTRAINT ck_users_role
            CHECK (role IN ('admin', 'analyst', 'viewer')),
        CONSTRAINT ck_users_email_present
            CHECK (length(trim(email)) > 0 AND instr(email, '@') > 1),
        CONSTRAINT ck_users_password_hash_argon2id
            CHECK (password_hash LIKE '$argon2id$v=19$%')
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
        UNIQUE (tenant_id, canonical_url_or_handle),
        CONSTRAINT ck_source_candidates_source_type
            CHECK (
                source_type IN (
                    'paste_site', 'breach_forum', 'leak_forum', 'market_listing',
                    'telegram_channel', 'hibp_feed', 'local_corpus'
                )
            ),
        CONSTRAINT ck_source_candidates_network_tier
            CHECK (network_tier IN ('clearnet', 'tor_onion', 'telegram_mtproto', 'local')),
        CONSTRAINT ck_source_candidates_discovered_via
            CHECK (discovered_via IN ('query', 'link_graph', 'seed')),
        CONSTRAINT ck_source_candidates_status
            CHECK (
                status IN ('discovered', 'pending_review', 'approved', 'rejected', 'quarantined')
            ),
        CONSTRAINT ck_source_candidates_canonical_format
            CHECK (
                length(canonical_url_or_handle) > 0
                AND length(canonical_url_or_handle) <= 2048
                AND instr(canonical_url_or_handle, ' ') = 0
            ),
        CONSTRAINT ck_source_candidates_discovery_query_length
            CHECK (discovery_query IS NULL OR length(discovery_query) <= 1024),
        CONSTRAINT ck_source_candidates_query_when_query_discovered
            CHECK (
                discovered_via <> 'query'
                OR (discovery_query IS NOT NULL AND length(trim(discovery_query)) > 0)
            ),
        CONSTRAINT ck_source_candidates_reasoning_present
            CHECK (length(trim(reasoning)) > 0 AND length(reasoning) <= 8000),
        CONSTRAINT ck_source_candidates_unit_scores
            CHECK (
                watch_term_hit_rate BETWEEN 0 AND 1
                AND freshness_score BETWEEN 0 AND 1
                AND link_centrality_score BETWEEN 0 AND 1
                AND composite_score BETWEEN 0 AND 1
            ),
        CONSTRAINT ck_source_candidates_admission_threshold
            CHECK (admission_threshold = 0.5),
        CONSTRAINT ck_source_candidates_auto_scrape_requires_approval
            CHECK (NOT auto_scrape_eligible OR (composite_score >= 0.5 AND status = 'approved')),
        CONSTRAINT ck_source_candidates_approval_requires_threshold
            CHECK (status <> 'approved' OR composite_score >= 0.5),
        CONSTRAINT ck_source_candidates_onion_isolation
            CHECK (network_tier <> 'tor_onion' OR tor_circuit_isolation_required)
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
        CONSTRAINT ck_sources_name_present
            CHECK (length(trim(name)) > 0 AND length(name) <= 200),
        CONSTRAINT ck_sources_source_type
            CHECK (
                source_type IN (
                    'paste_site', 'breach_forum', 'leak_forum', 'market_listing',
                    'telegram_channel', 'hibp_feed', 'local_corpus'
                )
            ),
        CONSTRAINT ck_sources_network_tier
            CHECK (network_tier IN ('clearnet', 'tor_onion', 'telegram_mtproto', 'local')),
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

    def add_candidate(
        self,
        *,
        tenant_id: uuid.UUID = DEV_TENANT_ID,
        source_type: SourceType = SourceType.BREACH_FORUM,
        network_tier: NetworkTier = NetworkTier.TOR_ONION,
        canonical_url_or_handle: str = ONION_URL_1,
        discovered_via: str = "query",
        discovery_query: str | None = "example.com leak dump",
        reasoning: str = "Active onion breach forum mentioning watched domain.",
        watch_term_hit_rate: float = 0.85,
        freshness_score: float = 0.8,
        link_centrality_score: float = 0.7,
        composite_score: float = 0.8,
        status: CandidateStatus = CandidateStatus.PENDING_REVIEW,
        auto_scrape_eligible: bool = False,
        tor_circuit_isolation_required: bool | None = None,
        evidence_doc_ids: list[str] | None = None,
        llm_run_id: uuid.UUID | None = None,
        discovered_at: datetime | None = None,
    ) -> SourceCandidate:
        isolation = (
            network_tier is NetworkTier.TOR_ONION
            if tor_circuit_isolation_required is None
            else tor_circuit_isolation_required
        )
        row = SourceCandidate(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            source_type=source_type,
            network_tier=network_tier,
            canonical_url_or_handle=canonical_url_or_handle,
            discovered_via=discovered_via,
            discovery_query=discovery_query,
            reasoning=reasoning,
            watch_term_hit_rate=watch_term_hit_rate,
            freshness_score=freshness_score,
            link_centrality_score=link_centrality_score,
            composite_score=composite_score,
            admission_threshold=0.5,
            auto_scrape_eligible=auto_scrape_eligible,
            status=status,
            tor_circuit_isolation_required=isolation,
            evidence_doc_ids=list(evidence_doc_ids or []),
            llm_run_id=llm_run_id,
            discovered_at=discovered_at or datetime.now(UTC),
        )
        with self.sync_factory() as session:
            session.add(row)
            session.commit()
        return row

    def add_llm_run(
        self,
        *,
        tenant_id: uuid.UUID = DEV_TENANT_ID,
        role: Role = Role.SCOUT,
        task_type: LLMTaskType = LLMTaskType.DISCOVERY,
        provider: LLMProvider = LLMProvider.GEMINI,
        model: str = "scout-model-a",
        effort: Effort = Effort.MEDIUM,
        prompt_tokens: int = 1200,
        completion_tokens: int = 350,
        estimated_cost_usd: Decimal = Decimal("0.004200"),
        latency_ms: float = 412.5,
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
class RecordingScoutDispatcher:
    calls: list[dict[str, Any]] = field(default_factory=list)
    next_task_id: str = "task-scout-001"
    fail_with: Exception | None = None
    closed: bool = False

    async def dispatch_discover(
        self,
        *,
        tenant_id: str,
        max_candidates: int,
        include_seeds: bool,
    ) -> str:
        self.calls.append(
            {
                "tenant_id": tenant_id,
                "max_candidates": max_candidates,
                "include_seeds": include_seeds,
            }
        )
        if self.fail_with is not None:
            raise self.fail_with
        return self.next_task_id

    async def aclose(self) -> None:
        self.closed = True


@dataclass
class ScoutEnv:
    client: TestClient
    db: _SqliteHarness
    dispatcher: RecordingScoutDispatcher
    service: ScoutService


@pytest.fixture
def scout_env() -> Iterator[ScoutEnv]:
    settings = build_settings()
    db = _SqliteHarness()
    dispatcher = RecordingScoutDispatcher()
    service = ScoutService(
        settings,
        session_factory=db.session_factory,  # type: ignore[arg-type]
        task_dispatcher=dispatcher,
    )
    app = create_app(settings, probes=FakeProbes(), scout_service=service)
    with TestClient(app) as client:
        yield ScoutEnv(client=client, db=db, dispatcher=dispatcher, service=service)
    assert dispatcher.closed is True
    db.close()


# ---------------------------------------------------------------- candidate listing & filters


def test_list_candidates_filters_orders_paginates_and_isolates_tenant(
    scout_env: ScoutEnv,
) -> None:
    now = datetime.now(UTC)
    other_tenant = uuid.UUID("00000000-0000-4000-8000-000000000099")
    doc_id = str(uuid.uuid4())

    high = scout_env.db.add_candidate(
        canonical_url_or_handle=ONION_URL_1,
        network_tier=NetworkTier.TOR_ONION,
        composite_score=0.92,
        status=CandidateStatus.PENDING_REVIEW,
        evidence_doc_ids=[doc_id],
        discovered_at=now - timedelta(minutes=10),
    )
    mid = scout_env.db.add_candidate(
        canonical_url_or_handle=CLEARNET_URL,
        source_type=SourceType.PASTE_SITE,
        network_tier=NetworkTier.CLEARNET,
        composite_score=0.68,
        status=CandidateStatus.DISCOVERED,
        discovered_at=now - timedelta(minutes=5),
    )
    low = scout_env.db.add_candidate(
        canonical_url_or_handle=ONION_URL_2,
        network_tier=NetworkTier.TOR_ONION,
        composite_score=0.35,
        status=CandidateStatus.DISCOVERED,
        discovered_at=now,
    )
    # Candidate in another tenant must never appear.
    scout_env.db.add_candidate(
        tenant_id=other_tenant,
        canonical_url_or_handle=ONION_URL_1,
        network_tier=NetworkTier.TOR_ONION,
        composite_score=0.99,
        status=CandidateStatus.PENDING_REVIEW,
        discovered_at=now,
    )

    resp = scout_env.client.get("/api/v1/scout/candidates")
    assert resp.status_code == 200
    assert resp.headers["Cache-Control"] == "no-store"
    body = SourceCandidateListResponse.model_validate(resp.json())
    assert body.total == 3
    assert [item.id for item in body.items] == [str(high.id), str(mid.id), str(low.id)]
    assert body.items[0].evidence_doc_ids == [doc_id]

    # Filter by status
    by_status = scout_env.client.get("/api/v1/scout/candidates", params={"status": "discovered"})
    assert by_status.status_code == 200
    by_status_body = SourceCandidateListResponse.model_validate(by_status.json())
    assert by_status_body.total == 2
    assert [item.id for item in by_status_body.items] == [str(mid.id), str(low.id)]

    # Filter by network_tier and min_score
    filtered = scout_env.client.get(
        "/api/v1/scout/candidates",
        params={"network_tier": "tor_onion", "min_score": 0.5},
    )
    assert filtered.status_code == 200
    filtered_body = SourceCandidateListResponse.model_validate(filtered.json())
    assert filtered_body.total == 1
    assert filtered_body.items[0].id == str(high.id)

    # Pagination
    paged = scout_env.client.get("/api/v1/scout/candidates", params={"limit": 1, "offset": 1})
    assert paged.status_code == 200
    paged_body = SourceCandidateListResponse.model_validate(paged.json())
    assert paged_body.total == 3
    assert [item.id for item in paged_body.items] == [str(mid.id)]


# ---------------------------------------------------------------- candidate approval


def test_approve_candidate_promotes_atomically_to_sources_and_audits(scout_env: ScoutEnv) -> None:
    cand = scout_env.db.add_candidate(
        canonical_url_or_handle=ONION_URL_1,
        source_type=SourceType.BREACH_FORUM,
        network_tier=NetworkTier.TOR_ONION,
        composite_score=0.82,
        status=CandidateStatus.PENDING_REVIEW,
    )

    response = scout_env.client.post(
        f"/api/v1/scout/candidates/{cand.id}/approve",
        json={
            "name": "  Onion Leak Forum  ",
            "politeness_delay_seconds": 15,
            "max_circuits_per_source": 4,
            "clearnet_fallback_allowed": False,
            "enabled": True,
        },
        headers={"X-Request-ID": "req-approve-1"},
    )
    assert response.status_code == 201
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["X-Request-ID"] == "req-approve-1"

    body = CandidateApproveResponse.model_validate(response.json())
    assert body.candidate.id == str(cand.id)
    assert body.candidate.status is CandidateStatus.APPROVED
    assert body.candidate.auto_scrape_eligible is True
    assert body.source.name == "Onion Leak Forum"
    assert body.source.network_tier is NetworkTier.TOR_ONION
    assert body.source.canonical_url_or_handle == ONION_URL_1
    assert body.source.politeness_delay_seconds == 15
    assert body.source.max_circuits_per_source == 4
    assert body.source.clearnet_fallback_allowed is False
    assert body.source.tor_circuit_isolation_required is True
    assert body.source.composite_score == 0.82
    assert body.source.enabled is True

    expected_operator_id = uuid.uuid5(SEED_NAMESPACE, f"{DEV_TENANT_ID}|user|system-operator")
    with scout_env.db.sync_factory() as session:
        persisted_cand = session.get(SourceCandidate, cand.id)
        assert persisted_cand is not None
        assert persisted_cand.status is CandidateStatus.APPROVED
        assert persisted_cand.auto_scrape_eligible is True

        persisted_source = session.get(Source, uuid.UUID(body.source.id))
        assert persisted_source is not None
        assert persisted_source.candidate_id == cand.id
        assert persisted_source.approved_by == expected_operator_id
        assert persisted_source.approved_at is not None
        assert persisted_source.enabled is True

        operator = session.get(User, expected_operator_id)
        assert operator is not None
        assert operator.email == f"operator+{DEV_TENANT_ID}@sentinelforge.local"
        assert operator.role is UserRole.ADMIN
        assert operator.is_active is True

    audits = scout_env.db.audit_entries()
    assert len(audits) == 1
    assert audits[0].action == "source_candidate.approve"
    assert audits[0].actor_type == "user"
    assert audits[0].actor_user_id == expected_operator_id
    assert audits[0].resource_type == "source_candidate"
    assert audits[0].resource_id == str(cand.id)
    assert audits[0].request_id == "req-approve-1"
    assert audits[0].details_json == {
        "source_id": body.source.id,
        "enabled": True,
        "composite_score": 0.82,
    }


def test_approve_candidate_below_threshold_returns_422_and_leaves_untouched(
    scout_env: ScoutEnv,
) -> None:
    cand = scout_env.db.add_candidate(
        canonical_url_or_handle=ONION_URL_2,
        composite_score=0.49,
        status=CandidateStatus.DISCOVERED,
    )

    response = scout_env.client.post(
        f"/api/v1/scout/candidates/{cand.id}/approve",
        json={"name": "Low Score Candidate"},
    )
    assert response.status_code == 422
    assert response.headers["Cache-Control"] == "no-store"
    assert response.json()["error"]["code"] == "validation_error"
    assert "admission threshold" in response.json()["error"]["message"]

    with scout_env.db.sync_factory() as session:
        refreshed = session.get(SourceCandidate, cand.id)
        assert refreshed is not None
        assert refreshed.status is CandidateStatus.DISCOVERED
        assert refreshed.auto_scrape_eligible is False
        assert session.scalar(sa.select(sa.func.count()).select_from(Source)) == 0
    assert scout_env.db.audit_entries() == []


def test_approve_already_approved_candidate_returns_409(scout_env: ScoutEnv) -> None:
    cand = scout_env.db.add_candidate(composite_score=0.75)

    first = scout_env.client.post(
        f"/api/v1/scout/candidates/{cand.id}/approve",
        json={"name": "First Approval"},
    )
    assert first.status_code == 201

    second = scout_env.client.post(
        f"/api/v1/scout/candidates/{cand.id}/approve",
        json={"name": "Duplicate Approval"},
    )
    assert second.status_code == 409
    assert second.headers["Cache-Control"] == "no-store"
    assert second.json()["error"]["code"] == "conflict"


def test_approve_quarantined_candidate_returns_409_and_leaves_untouched(
    scout_env: ScoutEnv,
) -> None:
    cand = scout_env.db.add_candidate(
        canonical_url_or_handle=ONION_URL_2,
        composite_score=0.85,
        status=CandidateStatus.QUARANTINED,
    )

    response = scout_env.client.post(
        f"/api/v1/scout/candidates/{cand.id}/approve",
        json={"name": "Quarantined Candidate"},
    )
    assert response.status_code == 409
    assert response.headers["Cache-Control"] == "no-store"
    assert response.json()["error"]["code"] == "conflict"
    assert "quarantined candidate cannot be approved" in response.json()["error"]["message"]

    with scout_env.db.sync_factory() as session:
        refreshed = session.get(SourceCandidate, cand.id)
        assert refreshed is not None
        assert refreshed.status is CandidateStatus.QUARANTINED
        assert refreshed.auto_scrape_eligible is False
        assert session.scalar(sa.select(sa.func.count()).select_from(Source)) == 0
    assert scout_env.db.audit_entries() == []


def test_approve_candidate_returns_409_when_source_url_already_exists(
    scout_env: ScoutEnv,
) -> None:
    cand = scout_env.db.add_candidate(
        canonical_url_or_handle=CLEARNET_URL,
        source_type=SourceType.PASTE_SITE,
        network_tier=NetworkTier.CLEARNET,
        composite_score=0.8,
    )
    now = datetime.now(UTC)
    with scout_env.db.sync_factory() as session:
        session.add(
            Source(
                id=uuid.uuid4(),
                tenant_id=DEV_TENANT_ID,
                candidate_id=None,
                name="Pre-existing Clearnet Source",
                source_type=SourceType.PASTE_SITE,
                network_tier=NetworkTier.CLEARNET,
                canonical_url_or_handle=CLEARNET_URL,
                politeness_delay_seconds=10,
                max_circuits_per_source=0,
                clearnet_fallback_allowed=False,
                tor_circuit_isolation_required=False,
                composite_score=0.8,
                enabled=False,
                created_at=now,
                updated_at=now,
            )
        )
        session.commit()

    response = scout_env.client.post(
        f"/api/v1/scout/candidates/{cand.id}/approve",
        json={"name": "Colliding Source"},
    )
    assert response.status_code == 409
    assert response.headers["Cache-Control"] == "no-store"
    assert response.json()["error"]["code"] == "conflict"


@pytest.mark.parametrize(
    "payload",
    [
        {"name": "Onion Fallback", "clearnet_fallback_allowed": True},
        {"name": "Onion Zero Circuits", "max_circuits_per_source": 0},
        {"name": "   "},
        {"name": "Extra Key", "unexpected": True},
    ],
)
def test_approve_tor_onion_candidate_policy_violations_return_422(
    scout_env: ScoutEnv, payload: dict[str, Any]
) -> None:
    cand = scout_env.db.add_candidate(
        canonical_url_or_handle=ONION_URL_1,
        network_tier=NetworkTier.TOR_ONION,
        composite_score=0.88,
    )
    response = scout_env.client.post(
        f"/api/v1/scout/candidates/{cand.id}/approve",
        json=payload,
    )
    assert response.status_code == 422
    assert response.headers["Cache-Control"] == "no-store"
    assert response.json()["error"]["code"] == "validation_error"


def test_approve_non_tor_candidates_enforce_zero_circuits_and_no_fallback(
    scout_env: ScoutEnv,
) -> None:
    tg = scout_env.db.add_candidate(
        source_type=SourceType.TELEGRAM_CHANNEL,
        network_tier=NetworkTier.TELEGRAM_MTPROTO,
        canonical_url_or_handle=TELEGRAM_HANDLE,
        composite_score=0.77,
    )
    local = scout_env.db.add_candidate(
        source_type=SourceType.LOCAL_CORPUS,
        network_tier=NetworkTier.LOCAL,
        canonical_url_or_handle=LOCAL_HANDLE,
        composite_score=0.72,
    )

    # Explicit non-zero circuits rejected with 422
    bad_circuits = scout_env.client.post(
        f"/api/v1/scout/candidates/{tg.id}/approve",
        json={"name": "Bad Telegram", "max_circuits_per_source": 2},
    )
    assert bad_circuits.status_code == 422

    # Fallback allowed rejected with 422
    bad_fallback = scout_env.client.post(
        f"/api/v1/scout/candidates/{tg.id}/approve",
        json={"name": "Bad Telegram Fallback", "clearnet_fallback_allowed": True},
    )
    assert bad_fallback.status_code == 422

    # Omitting max_circuits_per_source auto-coerces to 0 and succeeds
    ok = scout_env.client.post(
        f"/api/v1/scout/candidates/{local.id}/approve",
        json={"name": "Local Scout Corpus"},
    )
    assert ok.status_code == 201
    approved = CandidateApproveResponse.model_validate(ok.json())
    assert approved.source.max_circuits_per_source == 0
    assert approved.source.clearnet_fallback_allowed is False


# ---------------------------------------------------------------- reject & quarantine


def test_reject_and_quarantine_transitions_audit_and_block_approved(scout_env: ScoutEnv) -> None:
    to_reject = scout_env.db.add_candidate(canonical_url_or_handle=ONION_URL_1, composite_score=0.6)
    to_quarantine = scout_env.db.add_candidate(
        canonical_url_or_handle=ONION_URL_2, composite_score=0.7
    )
    to_approve = scout_env.db.add_candidate(
        canonical_url_or_handle=CLEARNET_URL,
        source_type=SourceType.PASTE_SITE,
        network_tier=NetworkTier.CLEARNET,
        composite_score=0.85,
    )

    rej = scout_env.client.post(
        f"/api/v1/scout/candidates/{to_reject.id}/reject",
        json={"reason": "Known honeypot mirror"},
        headers={"X-Request-ID": "req-rej-1"},
    )
    assert rej.status_code == 200
    assert rej.headers["Cache-Control"] == "no-store"
    rej_body = SourceCandidateResponse.model_validate(rej.json())
    assert rej_body.status is CandidateStatus.REJECTED
    assert rej_body.auto_scrape_eligible is False

    quar = scout_env.client.post(
        f"/api/v1/scout/candidates/{to_quarantine.id}/quarantine",
        json={"reason": "Suspicious redirect chain"},
        headers={"X-Request-ID": "req-quar-1"},
    )
    assert quar.status_code == 200
    assert quar.headers["Cache-Control"] == "no-store"
    quar_body = SourceCandidateResponse.model_validate(quar.json())
    assert quar_body.status is CandidateStatus.QUARANTINED
    assert quar_body.auto_scrape_eligible is False

    # Promote third candidate, then verify reject and quarantine both yield 409.
    approved = scout_env.client.post(
        f"/api/v1/scout/candidates/{to_approve.id}/approve",
        json={"name": "Approved Paste"},
    )
    assert approved.status_code == 201

    for action in ("reject", "quarantine"):
        blocked = scout_env.client.post(f"/api/v1/scout/candidates/{to_approve.id}/{action}")
        assert blocked.status_code == 409
        assert blocked.headers["Cache-Control"] == "no-store"
        assert blocked.json()["error"]["code"] == "conflict"

    audits = scout_env.db.audit_entries()
    actions = {a.action: a for a in audits}
    assert set(actions) == {
        "source_candidate.reject",
        "source_candidate.quarantine",
        "source_candidate.approve",
    }
    assert actions["source_candidate.reject"].request_id == "req-rej-1"
    assert actions["source_candidate.reject"].details_json["reason"] == "Known honeypot mirror"
    assert actions["source_candidate.quarantine"].request_id == "req-quar-1"
    assert (
        actions["source_candidate.quarantine"].details_json["reason"] == "Suspicious redirect chain"
    )


async def test_transition_candidate_maps_integrity_errors_to_conflict_and_validation(
    scout_env: ScoutEnv,
) -> None:
    cand = scout_env.db.add_candidate(
        canonical_url_or_handle=ONION_URL_1,
        composite_score=0.75,
        status=CandidateStatus.PENDING_REVIEW,
    )
    # Pre-create the system operator so _ensure_system_operator does not flush first.
    now = datetime.now(UTC)
    async with scout_env.db.session_factory() as setup_session, setup_session.begin():
        await scout_env.service._ensure_system_operator(setup_session, now)  # type: ignore[arg-type]

    class _FailingFlushSession(_AsyncSessionAdapter):
        def __init__(self, sync_session: Session, exc: IntegrityError) -> None:
            super().__init__(sync_session)
            self._exc = exc

        async def flush(self) -> None:
            raise self._exc

    unique_exc = IntegrityError(
        "UPDATE source_candidates", {}, Exception("UNIQUE constraint failed: source_candidates")
    )
    with pytest.raises(CandidateConflictError):
        async with _FailingFlushSession(scout_env.db.sync_factory(), unique_exc) as session:
            await scout_env.service.reject_candidate(
                str(cand.id),
                reason="duplicate",
                session=session,  # type: ignore[arg-type]
            )

    check_exc = IntegrityError(
        "UPDATE source_candidates", {}, Exception("CHECK constraint failed: ck_source_candidates")
    )
    with pytest.raises(CandidateValidationError):
        async with _FailingFlushSession(scout_env.db.sync_factory(), check_exc) as session:
            await scout_env.service.quarantine_candidate(
                str(cand.id),
                reason="invalid constraint",
                session=session,  # type: ignore[arg-type]
            )

    # Also verify HTTP layer maps unique IntegrityError -> 409 and CHECK IntegrityError -> 422
    # on both /reject and /quarantine (never 500 or 503).
    orig_factory = scout_env.service.session_factory
    try:
        scout_env.service.session_factory = lambda: _FailingFlushSession(  # type: ignore[assignment]
            scout_env.db.sync_factory(), unique_exc
        )
        resp = scout_env.client.post(
            f"/api/v1/scout/candidates/{cand.id}/reject",
            json={"reason": "conflict test"},
        )
        assert resp.status_code == 409
        assert resp.headers["Cache-Control"] == "no-store"
        assert resp.json()["error"]["code"] == "conflict"

        scout_env.service.session_factory = lambda: _FailingFlushSession(  # type: ignore[assignment]
            scout_env.db.sync_factory(), check_exc
        )
        for action in ("reject", "quarantine"):
            resp_check = scout_env.client.post(
                f"/api/v1/scout/candidates/{cand.id}/{action}",
                json={"reason": "constraint test"},
            )
            assert resp_check.status_code == 422
            assert resp_check.headers["Cache-Control"] == "no-store"
            assert resp_check.json()["error"]["code"] == "validation_error"
    finally:
        scout_env.service.session_factory = orig_factory


def test_missing_or_other_tenant_candidate_returns_404(scout_env: ScoutEnv) -> None:
    other_tenant = uuid.UUID("00000000-0000-4000-8000-000000000088")
    other_cand = scout_env.db.add_candidate(tenant_id=other_tenant, composite_score=0.9)

    for target in (str(uuid.uuid4()), "not-a-uuid", str(other_cand.id)):
        assert (
            scout_env.client.post(
                f"/api/v1/scout/candidates/{target}/approve",
                json={"name": "Nope"},
            ).status_code
            == 404
        )
        assert scout_env.client.post(f"/api/v1/scout/candidates/{target}/reject").status_code == 404
        assert (
            scout_env.client.post(f"/api/v1/scout/candidates/{target}/quarantine").status_code
            == 404
        )


# ---------------------------------------------------------------- discovery trigger


def test_trigger_discovery_dispatches_task_and_audits(scout_env: ScoutEnv) -> None:
    response = scout_env.client.post(
        "/api/v1/scout/discover",
        json={"max_candidates": 25, "include_seeds": True},
        headers={"X-Request-ID": "req-disc-1"},
    )
    assert response.status_code == 202
    assert response.headers["Cache-Control"] == "no-store"
    body = ScoutDiscoverResponse.model_validate(response.json())
    assert body.status == "queued"
    assert body.task_id == "task-scout-001"
    assert body.tenant_id == str(DEV_TENANT_ID)
    assert body.detail is None

    assert scout_env.dispatcher.calls == [
        {
            "tenant_id": str(DEV_TENANT_ID),
            "max_candidates": 25,
            "include_seeds": True,
        }
    ]

    audits = scout_env.db.audit_entries()
    assert len(audits) == 1
    assert audits[0].action == "scout.discover_triggered"
    assert audits[0].actor_type == "system"
    assert audits[0].actor_user_id is None
    assert audits[0].resource_type == "scout"
    assert audits[0].resource_id == "task-scout-001"
    assert audits[0].request_id == "req-disc-1"
    assert audits[0].details_json == {
        "max_candidates": 25,
        "include_seeds": True,
        "status": "queued",
    }


def test_trigger_discovery_handles_unavailable_or_failing_dispatcher_without_leaking_secrets() -> (
    None
):
    secret_pw = "DO-NOT-LEAK-scout-broker-pw"
    broker_url = f"redis://:{secret_pw}@secret-redis.internal:6379/1"
    settings = build_settings(celery_broker_url=broker_url)

    # 1. Failing dispatcher never leaks broker URL or password.
    failing = RecordingScoutDispatcher(
        fail_with=ConnectionError(f"{broker_url} connection refused")
    )
    service_failing = ScoutService(settings, session_factory=None, task_dispatcher=failing)
    with TestClient(
        create_app(settings, probes=FakeProbes(), scout_service=service_failing)
    ) as client:
        resp = client.post("/api/v1/scout/discover", json={"max_candidates": 10})
        assert resp.status_code == 202
        assert resp.headers["Cache-Control"] == "no-store"
        body = ScoutDiscoverResponse.model_validate(resp.json())
        assert body.status == "unavailable"
        assert body.task_id is None
        assert body.detail is not None
        assert secret_pw not in resp.text
        assert "secret-redis.internal" not in resp.text

    # 2. Unconfigured dispatcher returns status="unavailable" cleanly.
    service_unconfigured = ScoutService(settings, session_factory=None, task_dispatcher=None)
    with TestClient(
        create_app(settings, probes=FakeProbes(), scout_service=service_unconfigured)
    ) as client:
        resp = client.post("/api/v1/scout/discover")
        assert resp.status_code == 202
        assert resp.headers["Cache-Control"] == "no-store"
        body = ScoutDiscoverResponse.model_validate(resp.json())
        assert body.status == "unavailable"
        assert body.task_id is None


async def test_celery_scout_dispatcher_sends_exact_task_name_and_kwargs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[tuple[str, dict[str, Any]]] = []

    class _FakeResult:
        id = "celery-uuid-123"

    class _FakeCelery:
        def send_task(self, name: str, *, kwargs: dict[str, Any]) -> _FakeResult:
            sent.append((name, kwargs))
            return _FakeResult()

        def close(self) -> None:
            pass

    dispatcher = CeleryScoutTaskDispatcher(build_settings())
    monkeypatch.setattr(dispatcher, "_celery_app", lambda: _FakeCelery())

    task_id = await dispatcher.dispatch_discover(
        tenant_id=str(DEV_TENANT_ID),
        max_candidates=42,
        include_seeds=True,
    )
    assert task_id == "celery-uuid-123"
    assert sent == [
        (
            SCOUT_DISCOVER_TASK_NAME,
            {
                "tenant_id": str(DEV_TENANT_ID),
                "max_candidates": 42,
                "include_seeds": True,
            },
        )
    ]
    await dispatcher.aclose()


# ---------------------------------------------------------------- scout LLM runs


def test_list_scout_runs_scopes_to_scout_role_and_tenant(scout_env: ScoutEnv) -> None:
    now = datetime.now(UTC)
    other_tenant = uuid.UUID("00000000-0000-4000-8000-000000000077")

    older = scout_env.db.add_llm_run(
        role=Role.SCOUT,
        model="scout-model-b",
        created_at=now - timedelta(minutes=15),
    )
    newer = scout_env.db.add_llm_run(
        role=Role.SCOUT,
        model="scout-model-a",
        status="failed",
        error_detail="upstream timeout",
        created_at=now - timedelta(minutes=2),
    )
    # Non-scout role in same tenant must be excluded.
    scout_env.db.add_llm_run(
        role=Role.ARCHITECT,
        task_type=LLMTaskType.ARCHITECTURE,
        provider=LLMProvider.ANTHROPIC,
        model="architect-model-a",
        created_at=now,
    )
    # Scout role in another tenant must be excluded.
    scout_env.db.add_llm_run(
        tenant_id=other_tenant,
        role=Role.SCOUT,
        model="scout-model-a",
        created_at=now,
    )

    resp = scout_env.client.get("/api/v1/scout/runs")
    assert resp.status_code == 200
    assert resp.headers["Cache-Control"] == "no-store"
    body = ScoutRunListResponse.model_validate(resp.json())
    assert body.total == 2
    assert [r.id for r in body.items] == [str(newer.id), str(older.id)]
    assert body.items[0].status == "failed"
    assert body.items[0].error_detail == "upstream timeout"
    assert body.items[1].status == "succeeded"
    assert body.items[1].estimated_cost_usd == pytest.approx(0.0042)


# ---------------------------------------------------------------- database unavailable


def test_scout_db_endpoints_return_503_when_database_not_configured() -> None:
    settings = build_settings(database_url="")
    service = ScoutService(settings, session_factory=None, task_dispatcher=None)
    with TestClient(create_app(settings, probes=FakeProbes(), scout_service=service)) as client:
        for method, path, body in (
            ("GET", "/api/v1/scout/candidates", None),
            ("POST", f"/api/v1/scout/candidates/{uuid.uuid4()}/approve", {"name": "Src"}),
            ("POST", f"/api/v1/scout/candidates/{uuid.uuid4()}/reject", None),
            ("POST", f"/api/v1/scout/candidates/{uuid.uuid4()}/quarantine", None),
            ("GET", "/api/v1/scout/runs", None),
        ):
            response = client.request(method, path, json=body)
            assert response.status_code == 503
            assert response.json()["error"]["message"] == "database unavailable"
            assert response.headers["Cache-Control"] == "no-store"
