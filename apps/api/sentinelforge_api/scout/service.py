"""AI Scout candidate triage, source promotion, audit logging, and Celery dispatch."""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Any, Final, Protocol, cast

import sqlalchemy as sa
from celery import Celery
from sentinelforge_shared.config import SharedSettings
from sentinelforge_shared.schemas import (
    AuditActorType,
    CandidateStatus,
    NetworkTier,
    Role,
    UserRole,
)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from ..crawler.schemas import SourceResponse
from ..db.models import DISCOVERED_VIA, AuditLog, LLMRun, Source, SourceCandidate, User
from ..db.session import create_engine, create_session_factory
from ..logging import get_logger
from ..probes import ErrorSanitizer
from ..seed import DEV_TENANT_ID, SEED_NAMESPACE
from .schemas import (
    CandidateApproveRequest,
    CandidateApproveResponse,
    DiscoveredVia,
    ScoutDiscoverRequest,
    ScoutDiscoverResponse,
    ScoutRunListResponse,
    ScoutRunResponse,
    SourceCandidateListResponse,
    SourceCandidateResponse,
)

SCOUT_DISCOVER_TASK_NAME: Final = "sentinelforge.scout_discover"
ADMISSION_THRESHOLD: Final = 0.5
DISPATCH_TIMEOUT_SECONDS: Final = 2.0
_SYSTEM_OPERATOR_PASSWORD_HASH: Final = (
    "$argon2id$v=19$m=65536,t=3,p=4$c2VudGluZWxmb3JnZWRldlNhbHQ"  # noqa: S105
    "$c2VudGluZWxmb3JnZWRldkhhc2hMb2NrZWRBZG1pbg"
)

log = get_logger(__name__)


# ---------------------------------------------------------------- errors


class ScoutError(Exception):
    """Base error for scout service operations."""


class ScoutDatabaseUnavailableError(ScoutError):
    """Raised when the database is unconfigured or unreachable."""


class CandidateNotFoundError(ScoutError):
    """Raised when the requested candidate does not exist in the tenant."""


class CandidateBelowThresholdError(ScoutError):
    """Raised when attempting to approve a candidate below the admission threshold."""


class CandidateConflictError(ScoutError):
    """Raised when a candidate transition or source promotion conflicts with existing state."""


class CandidateValidationError(ScoutError):
    """Raised when candidate approval violates network-tier or database constraints."""


# ---------------------------------------------------------------- dispatcher


class ScoutTaskDispatcher(Protocol):
    async def dispatch_discover(
        self,
        *,
        tenant_id: str,
        max_candidates: int,
        include_seeds: bool,
    ) -> str: ...

    async def aclose(self) -> None: ...


class CeleryScoutTaskDispatcher:
    """Dispatches ``sentinelforge.scout_discover`` to Celery with JSON-only serialization."""

    def __init__(
        self, settings: SharedSettings, *, timeout_s: float = DISPATCH_TIMEOUT_SECONDS
    ) -> None:
        self._settings = settings
        self._timeout = timeout_s
        self._celery: Any = None

    def _celery_app(self) -> Any:
        if self._celery is None:
            app = Celery(
                "sentinelforge-api-scout",
                broker=self._settings.celery_broker_url,
                backend=self._settings.celery_result_backend or None,
                set_as_current=False,
            )
            app.conf.update(
                accept_content=["json"],
                task_serializer="json",
                result_serializer="json",
                broker_connection_retry=False,
                broker_connection_max_retries=1,
                broker_connection_timeout=self._timeout,
                broker_transport_options={
                    "socket_connect_timeout": self._timeout,
                    "socket_timeout": self._timeout,
                    "max_retries": 1,
                },
            )
            self._celery = app
        return self._celery

    async def dispatch_discover(
        self,
        *,
        tenant_id: str,
        max_candidates: int,
        include_seeds: bool,
    ) -> str:
        app = self._celery_app()
        result = await asyncio.to_thread(
            app.send_task,
            SCOUT_DISCOVER_TASK_NAME,
            kwargs={
                "tenant_id": tenant_id,
                "max_candidates": max_candidates,
                "include_seeds": include_seeds,
            },
        )
        task_id = getattr(result, "id", None)
        return str(task_id) if task_id else str(uuid.uuid4())

    async def aclose(self) -> None:
        if self._celery is not None:
            self._celery.close()
            self._celery = None


# ---------------------------------------------------------------- helpers


def _ensure_aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _require_aware(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _parse_uuid(raw: str) -> uuid.UUID | None:
    try:
        return uuid.UUID(raw)
    except ValueError:
        return None


def _is_unique_violation(exc: IntegrityError) -> bool:
    orig = exc.orig
    pgcode = getattr(orig, "pgcode", None) or getattr(orig, "sqlstate", None)
    if pgcode == "23505":
        return True
    if pgcode is not None:
        return False
    detail = f"{orig or ''} {exc}".lower()
    return "unique" in detail or "duplicate key" in detail


def _parse_discovered_via(raw: str) -> DiscoveredVia:
    if raw not in DISCOVERED_VIA:
        raise CandidateValidationError(f"unsupported discovered_via value: {raw!r}")
    return cast(DiscoveredVia, raw)


def _to_candidate_response(row: SourceCandidate) -> SourceCandidateResponse:
    return SourceCandidateResponse(
        id=str(row.id),
        source_type=row.source_type,
        network_tier=row.network_tier,
        canonical_url_or_handle=row.canonical_url_or_handle,
        discovered_via=_parse_discovered_via(row.discovered_via),
        discovery_query=row.discovery_query,
        reasoning=row.reasoning,
        watch_term_hit_rate=float(row.watch_term_hit_rate),
        freshness_score=float(row.freshness_score),
        link_centrality_score=float(row.link_centrality_score),
        composite_score=float(row.composite_score),
        admission_threshold=float(row.admission_threshold),
        auto_scrape_eligible=row.auto_scrape_eligible,
        status=row.status,
        tor_circuit_isolation_required=row.tor_circuit_isolation_required,
        evidence_doc_ids=list(row.evidence_doc_ids),
        llm_run_id=str(row.llm_run_id) if row.llm_run_id is not None else None,
        discovered_at=_require_aware(row.discovered_at),
    )


def _to_source_response(row: Source) -> SourceResponse:
    return SourceResponse(
        id=str(row.id),
        name=row.name,
        source_type=row.source_type,
        network_tier=row.network_tier,
        canonical_url_or_handle=row.canonical_url_or_handle,
        politeness_delay_seconds=row.politeness_delay_seconds,
        max_circuits_per_source=row.max_circuits_per_source,
        clearnet_fallback_allowed=row.clearnet_fallback_allowed,
        tor_circuit_isolation_required=row.tor_circuit_isolation_required,
        composite_score=float(row.composite_score),
        enabled=row.enabled,
        last_crawled_at=_ensure_aware(row.last_crawled_at),
        created_at=_require_aware(row.created_at),
    )


def _to_scout_run_response(row: LLMRun) -> ScoutRunResponse:
    return ScoutRunResponse(
        id=str(row.id),
        task_type=row.task_type,
        provider=row.provider,
        model=row.model,
        effort=row.effort,
        prompt_tokens=row.prompt_tokens,
        completion_tokens=row.completion_tokens,
        estimated_cost_usd=float(row.estimated_cost_usd),
        latency_ms=float(row.latency_ms),
        attempts=row.attempts,
        fallback_depth=row.fallback_depth,
        status=row.status,
        error_detail=row.error_detail,
        created_at=_require_aware(row.created_at),
    )


# ---------------------------------------------------------------- service


class ScoutService:
    """Manages scout-discovered source candidates, operator triage, and discovery dispatch."""

    def __init__(
        self,
        settings: SharedSettings,
        *,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        task_dispatcher: ScoutTaskDispatcher | None = None,
        tenant_id: uuid.UUID = DEV_TENANT_ID,
        engine: AsyncEngine | None = None,
    ) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self.task_dispatcher = task_dispatcher
        self.tenant_id = tenant_id
        self._engine = engine
        self._sanitize = ErrorSanitizer(settings)

    @classmethod
    def from_settings(cls, settings: SharedSettings) -> ScoutService:
        engine: AsyncEngine | None = None
        factory: async_sessionmaker[AsyncSession] | None = None
        if settings.database_url:
            engine = create_engine(settings, pool_size=2, max_overflow=2)
            factory = create_session_factory(engine)
        dispatcher: ScoutTaskDispatcher | None = None
        if settings.celery_broker_url:
            dispatcher = CeleryScoutTaskDispatcher(settings)
        return cls(
            settings,
            session_factory=factory,
            task_dispatcher=dispatcher,
            engine=engine,
        )

    async def aclose(self) -> None:
        if self.task_dispatcher is not None:
            await self.task_dispatcher.aclose()
        if self._engine is not None:
            await self._engine.dispose()

    def _require_factory(self) -> async_sessionmaker[AsyncSession]:
        if self.session_factory is None:
            raise ScoutDatabaseUnavailableError("DATABASE_URL is not set")
        return self.session_factory

    async def _ensure_system_operator(self, session: AsyncSession, now: datetime) -> User:
        operator_id = uuid.uuid5(SEED_NAMESPACE, f"{self.tenant_id}|user|system-operator")
        operator = await session.scalar(
            sa.select(User).where(User.tenant_id == self.tenant_id, User.id == operator_id)
        )
        if operator is None:
            operator = User(
                id=operator_id,
                tenant_id=self.tenant_id,
                email=f"operator+{self.tenant_id}@sentinelforge.local",
                password_hash=_SYSTEM_OPERATOR_PASSWORD_HASH,
                role=UserRole.ADMIN,
                is_active=True,
                created_at=now,
                updated_at=now,
            )
            session.add(operator)
            await session.flush()
        return operator

    # -------------------------------------------------------------- candidates

    async def list_candidates(
        self,
        *,
        status: CandidateStatus | None = None,
        network_tier: NetworkTier | None = None,
        min_score: float | None = None,
        limit: int = 50,
        offset: int = 0,
        session: AsyncSession | None = None,
    ) -> SourceCandidateListResponse:
        if session is not None:
            return await self._list_candidates(
                session,
                status=status,
                network_tier=network_tier,
                min_score=min_score,
                limit=limit,
                offset=offset,
            )
        factory = self._require_factory()
        try:
            async with factory() as own:
                return await self._list_candidates(
                    own,
                    status=status,
                    network_tier=network_tier,
                    min_score=min_score,
                    limit=limit,
                    offset=offset,
                )
        except ScoutError:
            raise
        except Exception as exc:
            log.warning("scout_candidates_list_failed", error=self._sanitize.describe(exc))
            raise ScoutDatabaseUnavailableError("database unavailable") from exc

    async def _list_candidates(
        self,
        session: AsyncSession,
        *,
        status: CandidateStatus | None,
        network_tier: NetworkTier | None,
        min_score: float | None,
        limit: int,
        offset: int,
    ) -> SourceCandidateListResponse:
        filters: list[sa.ColumnElement[bool]] = [SourceCandidate.tenant_id == self.tenant_id]
        if status is not None:
            filters.append(SourceCandidate.status == status)
        if network_tier is not None:
            filters.append(SourceCandidate.network_tier == network_tier)
        if min_score is not None:
            filters.append(SourceCandidate.composite_score >= min_score)

        total_val = await session.scalar(
            sa.select(sa.func.count()).select_from(SourceCandidate).where(*filters)
        )
        stmt = (
            sa.select(SourceCandidate)
            .where(*filters)
            .order_by(
                SourceCandidate.composite_score.desc(),
                SourceCandidate.discovered_at.desc(),
                SourceCandidate.id.desc(),
            )
            .limit(limit)
            .offset(offset)
        )
        rows = list((await session.execute(stmt)).scalars().all())
        return SourceCandidateListResponse(
            total=int(total_val or 0),
            items=[_to_candidate_response(row) for row in rows],
        )

    async def approve_candidate(
        self,
        candidate_id: str,
        payload: CandidateApproveRequest,
        *,
        request_id: str | None = None,
        session: AsyncSession | None = None,
    ) -> CandidateApproveResponse:
        if session is not None:
            return await self._approve_candidate(
                session, candidate_id, payload, request_id=request_id
            )
        factory = self._require_factory()
        try:
            async with factory() as own, own.begin():
                return await self._approve_candidate(
                    own, candidate_id, payload, request_id=request_id
                )
        except ScoutError:
            raise
        except Exception as exc:
            log.warning("scout_candidate_approve_failed", error=self._sanitize.describe(exc))
            raise ScoutDatabaseUnavailableError("database unavailable") from exc

    async def _approve_candidate(
        self,
        session: AsyncSession,
        candidate_id: str,
        payload: CandidateApproveRequest,
        *,
        request_id: str | None,
    ) -> CandidateApproveResponse:
        cand_uuid = _parse_uuid(candidate_id)
        if cand_uuid is None:
            raise CandidateNotFoundError("source candidate not found")

        cand = await session.scalar(
            sa.select(SourceCandidate).where(
                SourceCandidate.id == cand_uuid,
                SourceCandidate.tenant_id == self.tenant_id,
            )
        )
        if cand is None:
            raise CandidateNotFoundError("source candidate not found")

        if float(cand.composite_score) < ADMISSION_THRESHOLD:
            raise CandidateBelowThresholdError(
                f"candidate composite_score {float(cand.composite_score):.2f} is below "
                f"admission threshold {ADMISSION_THRESHOLD}"
            )

        if cand.status is CandidateStatus.APPROVED:
            raise CandidateConflictError("source candidate is already approved")

        if cand.status is CandidateStatus.QUARANTINED:
            raise CandidateConflictError("quarantined candidate cannot be approved")

        existing_source_id = await session.scalar(
            sa.select(Source.id).where(
                Source.tenant_id == self.tenant_id,
                sa.or_(
                    Source.canonical_url_or_handle == cand.canonical_url_or_handle,
                    Source.candidate_id == cand.id,
                ),
            )
        )
        if existing_source_id is not None:
            raise CandidateConflictError(
                "a source already exists for this candidate or canonical_url_or_handle"
            )

        max_circuits, tor_isolation = self._resolve_network_policy(cand, payload)

        now = datetime.now(UTC)
        operator = await self._ensure_system_operator(session, now)

        cand.status = CandidateStatus.APPROVED
        cand.auto_scrape_eligible = True
        if cand.network_tier is NetworkTier.TOR_ONION:
            cand.tor_circuit_isolation_required = True

        source = Source(
            id=uuid.uuid4(),
            tenant_id=self.tenant_id,
            candidate_id=cand.id,
            name=payload.name,
            source_type=cand.source_type,
            network_tier=cand.network_tier,
            canonical_url_or_handle=cand.canonical_url_or_handle,
            politeness_delay_seconds=payload.politeness_delay_seconds,
            max_circuits_per_source=max_circuits,
            clearnet_fallback_allowed=payload.clearnet_fallback_allowed,
            tor_circuit_isolation_required=tor_isolation,
            composite_score=float(cand.composite_score),
            enabled=payload.enabled,
            last_crawled_at=None,
            approved_by=operator.id,
            approved_at=now,
            created_at=now,
            updated_at=now,
        )
        session.add(source)
        session.add(
            AuditLog(
                id=uuid.uuid4(),
                tenant_id=self.tenant_id,
                actor_user_id=operator.id,
                actor_type=AuditActorType.USER.value,
                action="source_candidate.approve",
                resource_type="source_candidate",
                resource_id=str(cand.id),
                details_json={
                    "source_id": str(source.id),
                    "enabled": source.enabled,
                    "composite_score": float(cand.composite_score),
                },
                request_id=request_id or None,
                created_at=now,
            )
        )
        try:
            await session.flush()
        except IntegrityError as exc:
            if _is_unique_violation(exc):
                raise CandidateConflictError(
                    "a source already exists for this candidate or canonical_url_or_handle"
                ) from exc
            raise CandidateValidationError(
                "candidate approval violates database validation constraints"
            ) from exc

        log.info(
            "source_candidate_approved",
            candidate_id=str(cand.id),
            source_id=str(source.id),
            network_tier=cand.network_tier.value,
            enabled=source.enabled,
        )
        return CandidateApproveResponse(
            candidate=_to_candidate_response(cand),
            source=_to_source_response(source),
        )

    @staticmethod
    def _resolve_network_policy(
        cand: SourceCandidate, payload: CandidateApproveRequest
    ) -> tuple[int, bool]:
        if cand.network_tier is NetworkTier.TOR_ONION:
            if payload.clearnet_fallback_allowed:
                raise CandidateValidationError(
                    "tor_onion sources must set clearnet_fallback_allowed=False"
                )
            if payload.max_circuits_per_source < 1:
                raise CandidateValidationError(
                    "tor_onion sources require max_circuits_per_source >= 1"
                )
            return payload.max_circuits_per_source, True

        if cand.network_tier in {NetworkTier.TELEGRAM_MTPROTO, NetworkTier.LOCAL}:
            if payload.clearnet_fallback_allowed:
                raise CandidateValidationError(
                    f"{cand.network_tier.value} sources must set clearnet_fallback_allowed=False"
                )
            if "max_circuits_per_source" in payload.model_fields_set:
                if payload.max_circuits_per_source != 0:
                    raise CandidateValidationError(
                        f"{cand.network_tier.value} sources require max_circuits_per_source == 0"
                    )
                return 0, cand.tor_circuit_isolation_required
            return 0, cand.tor_circuit_isolation_required

        return payload.max_circuits_per_source, cand.tor_circuit_isolation_required

    async def reject_candidate(
        self,
        candidate_id: str,
        *,
        reason: str | None = None,
        request_id: str | None = None,
        session: AsyncSession | None = None,
    ) -> SourceCandidateResponse:
        if session is not None:
            return await self._transition_candidate(
                session,
                candidate_id,
                target_status=CandidateStatus.REJECTED,
                action="source_candidate.reject",
                reason=reason,
                request_id=request_id,
            )
        factory = self._require_factory()
        try:
            async with factory() as own, own.begin():
                return await self._transition_candidate(
                    own,
                    candidate_id,
                    target_status=CandidateStatus.REJECTED,
                    action="source_candidate.reject",
                    reason=reason,
                    request_id=request_id,
                )
        except ScoutError:
            raise
        except Exception as exc:
            log.warning("scout_candidate_reject_failed", error=self._sanitize.describe(exc))
            raise ScoutDatabaseUnavailableError("database unavailable") from exc

    async def quarantine_candidate(
        self,
        candidate_id: str,
        *,
        reason: str | None = None,
        request_id: str | None = None,
        session: AsyncSession | None = None,
    ) -> SourceCandidateResponse:
        if session is not None:
            return await self._transition_candidate(
                session,
                candidate_id,
                target_status=CandidateStatus.QUARANTINED,
                action="source_candidate.quarantine",
                reason=reason,
                request_id=request_id,
            )
        factory = self._require_factory()
        try:
            async with factory() as own, own.begin():
                return await self._transition_candidate(
                    own,
                    candidate_id,
                    target_status=CandidateStatus.QUARANTINED,
                    action="source_candidate.quarantine",
                    reason=reason,
                    request_id=request_id,
                )
        except ScoutError:
            raise
        except Exception as exc:
            log.warning("scout_candidate_quarantine_failed", error=self._sanitize.describe(exc))
            raise ScoutDatabaseUnavailableError("database unavailable") from exc

    async def _transition_candidate(
        self,
        session: AsyncSession,
        candidate_id: str,
        *,
        target_status: CandidateStatus,
        action: str,
        reason: str | None,
        request_id: str | None,
    ) -> SourceCandidateResponse:
        cand_uuid = _parse_uuid(candidate_id)
        if cand_uuid is None:
            raise CandidateNotFoundError("source candidate not found")

        cand = await session.scalar(
            sa.select(SourceCandidate).where(
                SourceCandidate.id == cand_uuid,
                SourceCandidate.tenant_id == self.tenant_id,
            )
        )
        if cand is None:
            raise CandidateNotFoundError("source candidate not found")

        if cand.status is CandidateStatus.APPROVED:
            raise CandidateConflictError(
                f"approved candidates cannot be transitioned to {target_status.value}"
            )

        previous_status = cand.status
        now = datetime.now(UTC)
        operator = await self._ensure_system_operator(session, now)

        cand.status = target_status
        cand.auto_scrape_eligible = False

        details: dict[str, Any] = {"previous_status": previous_status.value}
        if reason is not None:
            details["reason"] = reason

        session.add(
            AuditLog(
                id=uuid.uuid4(),
                tenant_id=self.tenant_id,
                actor_user_id=operator.id,
                actor_type=AuditActorType.USER.value,
                action=action,
                resource_type="source_candidate",
                resource_id=str(cand.id),
                details_json=details,
                request_id=request_id or None,
                created_at=now,
            )
        )
        try:
            await session.flush()
        except IntegrityError as exc:
            if _is_unique_violation(exc):
                raise CandidateConflictError(
                    "candidate transition conflicts with an existing record"
                ) from exc
            raise CandidateValidationError(
                "candidate transition violates database validation constraints"
            ) from exc
        log.info(
            action.replace(".", "_"),
            candidate_id=str(cand.id),
            previous_status=previous_status.value,
            status=target_status.value,
        )
        return _to_candidate_response(cand)

    # -------------------------------------------------------------- discovery

    async def trigger_discovery(
        self,
        payload: ScoutDiscoverRequest,
        *,
        request_id: str | None = None,
        session: AsyncSession | None = None,
    ) -> ScoutDiscoverResponse:
        tenant_str = str(self.tenant_id)
        if self.task_dispatcher is None:
            log.info("scout_discover_dispatch_skipped", reason="no_dispatcher")
            return ScoutDiscoverResponse(
                task_id=None,
                status="unavailable",
                tenant_id=tenant_str,
                detail="scout discovery task dispatcher is not configured",
            )

        try:
            task_id = await self.task_dispatcher.dispatch_discover(
                tenant_id=tenant_str,
                max_candidates=payload.max_candidates,
                include_seeds=payload.include_seeds,
            )
        except Exception as exc:
            sanitized = self._sanitize.describe(exc)
            log.warning("scout_discover_dispatch_failed", error=sanitized)
            return ScoutDiscoverResponse(
                task_id=None,
                status="unavailable",
                tenant_id=tenant_str,
                detail="scout discovery task dispatcher unavailable",
            )

        await self._record_discovery_audit(
            task_id=task_id,
            payload=payload,
            request_id=request_id,
            session=session,
        )
        log.info(
            "scout_discover_queued",
            task_id=task_id,
            max_candidates=payload.max_candidates,
            include_seeds=payload.include_seeds,
        )
        return ScoutDiscoverResponse(
            task_id=task_id,
            status="queued",
            tenant_id=tenant_str,
            detail=None,
        )

    async def _record_discovery_audit(
        self,
        *,
        task_id: str,
        payload: ScoutDiscoverRequest,
        request_id: str | None,
        session: AsyncSession | None,
    ) -> None:
        now = datetime.now(UTC)
        entry = AuditLog(
            id=uuid.uuid4(),
            tenant_id=self.tenant_id,
            actor_user_id=None,
            actor_type=AuditActorType.SYSTEM.value,
            action="scout.discover_triggered",
            resource_type="scout",
            resource_id=task_id,
            details_json={
                "max_candidates": payload.max_candidates,
                "include_seeds": payload.include_seeds,
                "status": "queued",
            },
            request_id=request_id or None,
            created_at=now,
        )
        if session is not None:
            session.add(entry)
            await session.flush()
            return
        if self.session_factory is None:
            return
        try:
            async with self.session_factory() as own, own.begin():
                own.add(entry)
                await own.flush()
        except Exception as exc:
            log.warning("scout_discover_audit_failed", error=self._sanitize.describe(exc))

    # -------------------------------------------------------------- scout runs

    async def list_scout_runs(
        self,
        *,
        limit: int = 25,
        offset: int = 0,
        session: AsyncSession | None = None,
    ) -> ScoutRunListResponse:
        if session is not None:
            return await self._list_scout_runs(session, limit=limit, offset=offset)
        factory = self._require_factory()
        try:
            async with factory() as own:
                return await self._list_scout_runs(own, limit=limit, offset=offset)
        except ScoutError:
            raise
        except Exception as exc:
            log.warning("scout_runs_list_failed", error=self._sanitize.describe(exc))
            raise ScoutDatabaseUnavailableError("database unavailable") from exc

    async def _list_scout_runs(
        self,
        session: AsyncSession,
        *,
        limit: int,
        offset: int,
    ) -> ScoutRunListResponse:
        filters = [
            LLMRun.tenant_id == self.tenant_id,
            LLMRun.role == Role.SCOUT,
        ]
        total_val = await session.scalar(
            sa.select(sa.func.count()).select_from(LLMRun).where(*filters)
        )
        stmt = (
            sa.select(LLMRun)
            .where(*filters)
            .order_by(LLMRun.created_at.desc(), LLMRun.id.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = list((await session.execute(stmt)).scalars().all())
        return ScoutRunListResponse(
            total=int(total_val or 0),
            items=[_to_scout_run_response(row) for row in rows],
        )


__all__ = [
    "ADMISSION_THRESHOLD",
    "DISPATCH_TIMEOUT_SECONDS",
    "SCOUT_DISCOVER_TASK_NAME",
    "CandidateBelowThresholdError",
    "CandidateConflictError",
    "CandidateNotFoundError",
    "CandidateValidationError",
    "CeleryScoutTaskDispatcher",
    "ScoutDatabaseUnavailableError",
    "ScoutError",
    "ScoutService",
    "ScoutTaskDispatcher",
]
