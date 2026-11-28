"""Sources and crawl jobs persistence, audit logging, and Celery dispatch."""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Any, Final, Protocol

import sqlalchemy as sa
from celery import Celery
from sentinelforge_shared.config import SharedSettings
from sentinelforge_shared.schemas import (
    AuditActorType,
    CandidateStatus,
    CrawlJobStatus,
    NetworkTier,
    UserRole,
)
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from ..db.models import AuditLog, CrawlJob, Source, SourceCandidate, User
from ..db.session import create_engine, create_session_factory
from ..logging import get_logger
from ..probes import ErrorSanitizer
from ..seed import DEV_TENANT_ID, SEED_NAMESPACE
from .schemas import (
    CrawlJobCreateRequest,
    CrawlJobListResponse,
    CrawlJobResponse,
    SourceCreateRequest,
    SourceListResponse,
    SourceResponse,
)

CRAWL_TASK_NAME: Final = "sentinelforge.crawl_source"
ACTIVE_CRAWL_STATUSES: Final[tuple[CrawlJobStatus, ...]] = (
    CrawlJobStatus.QUEUED,
    CrawlJobStatus.RUNNING,
)
CRAWLABLE_NETWORK_TIERS: Final[frozenset[NetworkTier]] = frozenset(
    {NetworkTier.CLEARNET, NetworkTier.TOR_ONION}
)
DISPATCH_TIMEOUT_SECONDS: Final = 2.0
_SYSTEM_OPERATOR_PASSWORD_HASH: Final = (
    "$argon2id$v=19$m=65536,t=3,p=4$c2VudGluZWxmb3JnZWRldlNhbHQ"  # noqa: S105
    "$c2VudGluZWxmb3JnZWRldkhhc2hMb2NrZWRBZG1pbg"
)

log = get_logger(__name__)


# ---------------------------------------------------------------- errors


class CrawlerError(Exception):
    """Base error for crawler service operations."""


class CrawlerDatabaseUnavailableError(CrawlerError):
    """Raised when the database is unconfigured or unreachable."""


class SourceNotFoundError(CrawlerError):
    """Raised when the requested source does not exist in the tenant."""


class SourceConflictError(CrawlerError):
    """Raised when a source violates a uniqueness constraint."""


class SourceValidationError(CrawlerError):
    """Raised when a source or crawl job violates domain or database validation rules."""


class SourceDisabledError(CrawlerError):
    """Raised when attempting to enqueue a crawl for a disabled source."""


class ActiveCrawlJobConflictError(CrawlerError):
    """Raised when the source already has a queued or running crawl job."""


class CrawlJobNotFoundError(CrawlerError):
    """Raised when the requested crawl job does not exist in the tenant."""


class CrawlJobConflictError(CrawlerError):
    """Raised when a crawl job cannot transition from its current state."""


# ---------------------------------------------------------------- dispatcher


class CrawlTaskDispatcher(Protocol):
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
    ) -> None: ...

    async def aclose(self) -> None: ...


class CeleryCrawlTaskDispatcher:
    """Dispatches ``sentinelforge.crawl_source`` to Celery with JSON-only serialization."""

    def __init__(
        self, settings: SharedSettings, *, timeout_s: float = DISPATCH_TIMEOUT_SECONDS
    ) -> None:
        self._settings = settings
        self._timeout = timeout_s
        self._celery: Any = None

    def _celery_app(self) -> Any:
        if self._celery is None:
            app = Celery(
                "sentinelforge-api-crawler",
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
        app = self._celery_app()
        await asyncio.to_thread(
            app.send_task,
            CRAWL_TASK_NAME,
            kwargs={
                "tenant_id": tenant_id,
                "source_id": source_id,
                "job_id": job_id,
                "seed_urls": seed_urls,
                "network_tier": network_tier,
                "politeness_delay_seconds": politeness_delay_seconds,
                "max_pages": max_pages,
                "max_bytes": max_bytes,
                "max_depth": max_depth,
            },
        )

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


def _to_crawl_job_response(row: CrawlJob) -> CrawlJobResponse:
    return CrawlJobResponse(
        id=str(row.id),
        source_id=str(row.source_id),
        status=row.status,
        tor_circuit_id=row.tor_circuit_id,
        pages_fetched=row.pages_fetched,
        bytes_archived=row.bytes_archived,
        error_detail=row.error_detail,
        started_at=_ensure_aware(row.started_at),
        finished_at=_ensure_aware(row.finished_at),
        created_at=_require_aware(row.created_at),
    )


# ---------------------------------------------------------------- service


class CrawlerService:
    """Manages crawlable sources and crawl jobs for a tenant."""

    def __init__(
        self,
        settings: SharedSettings,
        *,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        task_dispatcher: CrawlTaskDispatcher | None = None,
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
    def from_settings(cls, settings: SharedSettings) -> CrawlerService:
        engine: AsyncEngine | None = None
        factory: async_sessionmaker[AsyncSession] | None = None
        if settings.database_url:
            engine = create_engine(settings, pool_size=2, max_overflow=2)
            factory = create_session_factory(engine)
        dispatcher: CrawlTaskDispatcher | None = None
        if settings.celery_broker_url:
            dispatcher = CeleryCrawlTaskDispatcher(settings)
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
            raise CrawlerDatabaseUnavailableError("DATABASE_URL is not set")
        return self.session_factory

    # -------------------------------------------------------------- sources

    async def list_sources(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        enabled: bool | None = None,
        network_tier: NetworkTier | None = None,
        session: AsyncSession | None = None,
    ) -> SourceListResponse:
        if session is not None:
            return await self._list_sources(
                session, limit=limit, offset=offset, enabled=enabled, network_tier=network_tier
            )
        factory = self._require_factory()
        try:
            async with factory() as own:
                return await self._list_sources(
                    own, limit=limit, offset=offset, enabled=enabled, network_tier=network_tier
                )
        except CrawlerError:
            raise
        except Exception as exc:
            log.warning("crawler_sources_list_failed", error=self._sanitize.describe(exc))
            raise CrawlerDatabaseUnavailableError("database unavailable") from exc

    async def _list_sources(
        self,
        session: AsyncSession,
        *,
        limit: int,
        offset: int,
        enabled: bool | None,
        network_tier: NetworkTier | None,
    ) -> SourceListResponse:
        filters: list[sa.ColumnElement[bool]] = [Source.tenant_id == self.tenant_id]
        if enabled is not None:
            filters.append(Source.enabled == enabled)
        if network_tier is not None:
            filters.append(Source.network_tier == network_tier)

        total_val = await session.scalar(
            sa.select(sa.func.count()).select_from(Source).where(*filters)
        )
        stmt = (
            sa.select(Source)
            .where(*filters)
            .order_by(Source.created_at.desc(), Source.id.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = list((await session.execute(stmt)).scalars().all())
        return SourceListResponse(
            total=int(total_val or 0),
            items=[_to_source_response(row) for row in rows],
        )

    async def create_source(
        self,
        payload: SourceCreateRequest,
        *,
        request_id: str | None = None,
        session: AsyncSession | None = None,
    ) -> SourceResponse:
        if session is not None:
            return await self._create_source(session, payload, request_id=request_id)
        factory = self._require_factory()
        try:
            async with factory() as own, own.begin():
                return await self._create_source(own, payload, request_id=request_id)
        except CrawlerError:
            raise
        except Exception as exc:
            log.warning("crawler_source_create_failed", error=self._sanitize.describe(exc))
            raise CrawlerDatabaseUnavailableError("database unavailable") from exc

    async def _ensure_system_operator(self, session: AsyncSession, now: datetime) -> User:
        operator_id = uuid.uuid5(SEED_NAMESPACE, f"{self.tenant_id}|user|system-operator")
        operator = await session.scalar(
            sa.select(User).where(User.tenant_id == self.tenant_id, User.id == operator_id)
        )
        if operator is None:
            operator = User(
                id=operator_id,
                tenant_id=self.tenant_id,
                email=f"operator+{str(self.tenant_id)[:8]}@sentinelforge.local",
                password_hash=_SYSTEM_OPERATOR_PASSWORD_HASH,
                role=UserRole.ADMIN,
                is_active=True,
                created_at=now,
                updated_at=now,
            )
            session.add(operator)
            await session.flush()
        return operator

    async def _ensure_approved_candidate(
        self,
        session: AsyncSession,
        payload: SourceCreateRequest,
        now: datetime,
    ) -> SourceCandidate:
        candidate = await session.scalar(
            sa.select(SourceCandidate).where(
                SourceCandidate.tenant_id == self.tenant_id,
                SourceCandidate.canonical_url_or_handle == payload.canonical_url_or_handle,
            )
        )
        if candidate is not None:
            if candidate.status is not CandidateStatus.APPROVED:
                candidate.status = CandidateStatus.APPROVED
                if candidate.composite_score < 0.5:
                    candidate.composite_score = payload.composite_score
                await session.flush()
            return candidate

        candidate = SourceCandidate(
            id=uuid.uuid4(),
            tenant_id=self.tenant_id,
            source_type=payload.source_type,
            network_tier=payload.network_tier,
            canonical_url_or_handle=payload.canonical_url_or_handle,
            discovered_via="seed",
            discovery_query=None,
            reasoning="Direct operator seed registration",
            watch_term_hit_rate=payload.composite_score,
            freshness_score=payload.composite_score,
            link_centrality_score=payload.composite_score,
            composite_score=payload.composite_score,
            admission_threshold=0.5,
            auto_scrape_eligible=True,
            status=CandidateStatus.APPROVED,
            tor_circuit_isolation_required=payload.tor_circuit_isolation_required,
            evidence_doc_ids=[],
            llm_run_id=None,
            discovered_at=now,
        )
        session.add(candidate)
        await session.flush()
        return candidate

    async def _create_source(
        self,
        session: AsyncSession,
        payload: SourceCreateRequest,
        *,
        request_id: str | None,
    ) -> SourceResponse:
        existing_id = await session.scalar(
            sa.select(Source.id).where(
                Source.tenant_id == self.tenant_id,
                Source.canonical_url_or_handle == payload.canonical_url_or_handle,
            )
        )
        if existing_id is not None:
            raise SourceConflictError("a source with this canonical_url_or_handle already exists")

        now = datetime.now(UTC)
        candidate_id: uuid.UUID | None = None
        approved_by: uuid.UUID | None = None
        approved_at: datetime | None = None
        if payload.enabled:
            operator = await self._ensure_system_operator(session, now)
            candidate = await self._ensure_approved_candidate(session, payload, now)
            candidate_id = candidate.id
            approved_by = operator.id
            approved_at = now

        source = Source(
            id=uuid.uuid4(),
            tenant_id=self.tenant_id,
            candidate_id=candidate_id,
            name=payload.name,
            source_type=payload.source_type,
            network_tier=payload.network_tier,
            canonical_url_or_handle=payload.canonical_url_or_handle,
            politeness_delay_seconds=payload.politeness_delay_seconds,
            max_circuits_per_source=payload.max_circuits_per_source,
            clearnet_fallback_allowed=payload.clearnet_fallback_allowed,
            tor_circuit_isolation_required=payload.tor_circuit_isolation_required,
            composite_score=payload.composite_score,
            enabled=payload.enabled,
            last_crawled_at=None,
            approved_by=approved_by,
            approved_at=approved_at,
            created_at=now,
            updated_at=now,
        )
        session.add(source)
        session.add(
            AuditLog(
                id=uuid.uuid4(),
                tenant_id=self.tenant_id,
                actor_user_id=None,
                actor_type=AuditActorType.SYSTEM.value,
                action="source.create",
                resource_type="source",
                resource_id=str(source.id),
                details_json={
                    "name": source.name,
                    "source_type": source.source_type.value,
                    "network_tier": source.network_tier.value,
                    "canonical_url_or_handle": source.canonical_url_or_handle,
                    "enabled": source.enabled,
                    "composite_score": source.composite_score,
                },
                request_id=request_id or None,
                created_at=now,
            )
        )
        try:
            await session.flush()
        except IntegrityError as exc:
            if _is_unique_violation(exc):
                raise SourceConflictError(
                    "a source with this canonical_url_or_handle already exists"
                ) from exc
            raise SourceValidationError("source violates database validation constraints") from exc
        log.info(
            "source_created",
            source_id=str(source.id),
            source_type=source.source_type.value,
            network_tier=source.network_tier.value,
            enabled=source.enabled,
        )
        return _to_source_response(source)

    # -------------------------------------------------------------- crawl jobs

    async def list_crawl_jobs(
        self,
        *,
        source_id: str | None = None,
        status: CrawlJobStatus | None = None,
        limit: int = 50,
        offset: int = 0,
        session: AsyncSession | None = None,
    ) -> CrawlJobListResponse:
        parsed_source_id: uuid.UUID | None = None
        if source_id is not None:
            parsed_source_id = _parse_uuid(source_id)
            if parsed_source_id is None:
                return CrawlJobListResponse(total=0, items=[])

        if session is not None:
            return await self._list_crawl_jobs(
                session,
                source_id=parsed_source_id,
                status=status,
                limit=limit,
                offset=offset,
            )
        factory = self._require_factory()
        try:
            async with factory() as own:
                return await self._list_crawl_jobs(
                    own,
                    source_id=parsed_source_id,
                    status=status,
                    limit=limit,
                    offset=offset,
                )
        except CrawlerError:
            raise
        except Exception as exc:
            log.warning("crawler_jobs_list_failed", error=self._sanitize.describe(exc))
            raise CrawlerDatabaseUnavailableError("database unavailable") from exc

    async def _list_crawl_jobs(
        self,
        session: AsyncSession,
        *,
        source_id: uuid.UUID | None,
        status: CrawlJobStatus | None,
        limit: int,
        offset: int,
    ) -> CrawlJobListResponse:
        filters: list[sa.ColumnElement[bool]] = [CrawlJob.tenant_id == self.tenant_id]
        if source_id is not None:
            filters.append(CrawlJob.source_id == source_id)
        if status is not None:
            filters.append(CrawlJob.status == status)

        total_val = await session.scalar(
            sa.select(sa.func.count()).select_from(CrawlJob).where(*filters)
        )
        stmt = (
            sa.select(CrawlJob)
            .where(*filters)
            .order_by(CrawlJob.created_at.desc(), CrawlJob.id.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = list((await session.execute(stmt)).scalars().all())
        return CrawlJobListResponse(
            total=int(total_val or 0),
            items=[_to_crawl_job_response(row) for row in rows],
        )

    async def create_crawl_job(
        self,
        payload: CrawlJobCreateRequest,
        *,
        request_id: str | None = None,
        session: AsyncSession | None = None,
    ) -> CrawlJobResponse:
        if session is not None:
            response, source_meta = await self._create_crawl_job(
                session, payload, request_id=request_id
            )
        else:
            factory = self._require_factory()
            try:
                async with factory() as own, own.begin():
                    response, source_meta = await self._create_crawl_job(
                        own, payload, request_id=request_id
                    )
            except CrawlerError:
                raise
            except SQLAlchemyError as exc:
                log.warning("crawler_job_create_failed", error=self._sanitize.describe(exc))
                raise CrawlerDatabaseUnavailableError("database unavailable") from exc
            except Exception as exc:
                log.warning("crawler_job_create_failed", error=self._sanitize.describe(exc))
                raise CrawlerDatabaseUnavailableError("database unavailable") from exc

        return await self._dispatch_task(
            response,
            payload,
            source_meta,
            request_id=request_id,
            session=session,
        )

    async def _create_crawl_job(
        self,
        session: AsyncSession,
        payload: CrawlJobCreateRequest,
        *,
        request_id: str | None,
    ) -> tuple[CrawlJobResponse, tuple[str, str, float]]:
        source_uuid = _parse_uuid(payload.source_id)
        if source_uuid is None:
            raise SourceNotFoundError("source not found")

        source = await session.scalar(
            sa.select(Source).where(Source.id == source_uuid, Source.tenant_id == self.tenant_id)
        )
        if source is None:
            raise SourceNotFoundError("source not found")
        if not source.enabled:
            raise SourceDisabledError("source is disabled")
        if source.network_tier not in CRAWLABLE_NETWORK_TIERS:
            raise SourceValidationError(
                f"network_tier {source.network_tier.value!r} is not HTTP-crawlable"
            )

        active_job_id = await session.scalar(
            sa.select(CrawlJob.id).where(
                CrawlJob.tenant_id == self.tenant_id,
                CrawlJob.source_id == source.id,
                CrawlJob.status.in_(ACTIVE_CRAWL_STATUSES),
            )
        )
        if active_job_id is not None:
            raise ActiveCrawlJobConflictError("an active crawl job already exists for this source")

        now = datetime.now(UTC)
        job = CrawlJob(
            id=uuid.uuid4(),
            tenant_id=self.tenant_id,
            source_id=source.id,
            status=CrawlJobStatus.QUEUED,
            tor_circuit_id=None,
            pages_fetched=0,
            bytes_archived=0,
            error_detail=None,
            started_at=None,
            finished_at=None,
            created_at=now,
        )
        session.add(job)
        session.add(
            AuditLog(
                id=uuid.uuid4(),
                tenant_id=self.tenant_id,
                actor_user_id=None,
                actor_type=AuditActorType.SYSTEM.value,
                action="crawl_job.enqueue",
                resource_type="crawl_job",
                resource_id=str(job.id),
                details_json={
                    "source_id": str(source.id),
                    "max_pages": payload.max_pages,
                    "max_bytes": payload.max_bytes,
                    "max_depth": payload.max_depth,
                },
                request_id=request_id or None,
                created_at=now,
            )
        )
        try:
            await session.flush()
        except IntegrityError as exc:
            # Handles concurrent inserts hitting uq_crawl_jobs_one_active_per_source.
            raise ActiveCrawlJobConflictError(
                "an active crawl job already exists for this source"
            ) from exc

        log.info(
            "crawl_job_enqueued",
            job_id=str(job.id),
            source_id=str(source.id),
            max_pages=payload.max_pages,
            max_bytes=payload.max_bytes,
            max_depth=payload.max_depth,
        )
        return (
            _to_crawl_job_response(job),
            (
                source.canonical_url_or_handle,
                source.network_tier.value,
                float(source.politeness_delay_seconds),
            ),
        )

    async def _dispatch_task(
        self,
        job: CrawlJobResponse,
        payload: CrawlJobCreateRequest,
        source_meta: tuple[str, str, float],
        *,
        request_id: str | None = None,
        session: AsyncSession | None = None,
    ) -> CrawlJobResponse:
        if self.task_dispatcher is None:
            log.info("crawl_task_dispatch_skipped", job_id=job.id, reason="no_dispatcher")
            return job
        seed_url, network_tier, politeness_delay_seconds = source_meta
        try:
            await self.task_dispatcher.dispatch_crawl(
                job_id=job.id,
                source_id=job.source_id,
                tenant_id=str(self.tenant_id),
                seed_urls=[seed_url],
                network_tier=network_tier,
                politeness_delay_seconds=politeness_delay_seconds,
                max_pages=payload.max_pages,
                max_bytes=payload.max_bytes,
                max_depth=payload.max_depth,
            )
        except Exception as exc:
            sanitized = self._sanitize.describe(exc)
            log.warning(
                "crawl_task_dispatch_failed",
                job_id=job.id,
                source_id=job.source_id,
                error=sanitized,
            )
            error_detail = f"dispatch failed: {sanitized}"[:2000]
            return await self._mark_dispatch_failed(
                job.id,
                error_detail=error_detail,
                request_id=request_id,
                session=session,
            )
        return job

    async def _mark_dispatch_failed(
        self,
        job_id: str,
        *,
        error_detail: str,
        request_id: str | None,
        session: AsyncSession | None,
    ) -> CrawlJobResponse:
        if session is not None:
            return await self._apply_dispatch_failure(
                session, job_id, error_detail=error_detail, request_id=request_id
            )
        factory = self._require_factory()
        try:
            async with factory() as own, own.begin():
                return await self._apply_dispatch_failure(
                    own, job_id, error_detail=error_detail, request_id=request_id
                )
        except CrawlerError:
            raise
        except Exception as exc:
            log.warning(
                "crawler_job_dispatch_fail_persist_failed",
                error=self._sanitize.describe(exc),
            )
            raise CrawlerDatabaseUnavailableError("database unavailable") from exc

    async def _apply_dispatch_failure(
        self,
        session: AsyncSession,
        job_id: str,
        *,
        error_detail: str,
        request_id: str | None,
    ) -> CrawlJobResponse:
        job_uuid = uuid.UUID(job_id)
        job = await session.scalar(
            sa.select(CrawlJob).where(CrawlJob.id == job_uuid, CrawlJob.tenant_id == self.tenant_id)
        )
        if job is None:
            raise CrawlJobNotFoundError("crawl job not found")
        now = datetime.now(UTC)
        started = _ensure_aware(job.started_at) or now
        job.status = CrawlJobStatus.FAILED
        job.started_at = started
        job.finished_at = max(now, started)
        job.error_detail = error_detail
        session.add(
            AuditLog(
                id=uuid.uuid4(),
                tenant_id=self.tenant_id,
                actor_user_id=None,
                actor_type=AuditActorType.SYSTEM.value,
                action="crawl_job.dispatch_failed",
                resource_type="crawl_job",
                resource_id=str(job.id),
                details_json={
                    "source_id": str(job.source_id),
                    "error_detail": error_detail,
                },
                request_id=request_id or None,
                created_at=now,
            )
        )
        await session.flush()
        return _to_crawl_job_response(job)

    async def cancel_crawl_job(
        self,
        job_id: str,
        *,
        request_id: str | None = None,
        session: AsyncSession | None = None,
    ) -> CrawlJobResponse:
        if session is not None:
            return await self._cancel_crawl_job(session, job_id, request_id=request_id)
        factory = self._require_factory()
        try:
            async with factory() as own, own.begin():
                return await self._cancel_crawl_job(own, job_id, request_id=request_id)
        except CrawlerError:
            raise
        except Exception as exc:
            log.warning("crawler_job_cancel_failed", error=self._sanitize.describe(exc))
            raise CrawlerDatabaseUnavailableError("database unavailable") from exc

    async def _cancel_crawl_job(
        self,
        session: AsyncSession,
        job_id: str,
        *,
        request_id: str | None,
    ) -> CrawlJobResponse:
        job_uuid = _parse_uuid(job_id)
        if job_uuid is None:
            raise CrawlJobNotFoundError("crawl job not found")

        job = await session.scalar(
            sa.select(CrawlJob).where(CrawlJob.id == job_uuid, CrawlJob.tenant_id == self.tenant_id)
        )
        if job is None:
            raise CrawlJobNotFoundError("crawl job not found")
        if job.status.is_terminal:
            raise CrawlJobConflictError(f"crawl job is already {job.status.value}")

        previous_status = job.status
        now = datetime.now(UTC)
        started = _ensure_aware(job.started_at)
        job.status = CrawlJobStatus.CANCELLED
        job.finished_at = max(now, started) if started is not None else now

        session.add(
            AuditLog(
                id=uuid.uuid4(),
                tenant_id=self.tenant_id,
                actor_user_id=None,
                actor_type=AuditActorType.SYSTEM.value,
                action="crawl_job.cancel",
                resource_type="crawl_job",
                resource_id=str(job.id),
                details_json={
                    "source_id": str(job.source_id),
                    "previous_status": previous_status.value,
                },
                request_id=request_id or None,
                created_at=now,
            )
        )
        await session.flush()
        log.info(
            "crawl_job_cancelled",
            job_id=str(job.id),
            source_id=str(job.source_id),
            previous_status=previous_status.value,
        )
        return _to_crawl_job_response(job)


__all__ = [
    "ACTIVE_CRAWL_STATUSES",
    "CRAWLABLE_NETWORK_TIERS",
    "CRAWL_TASK_NAME",
    "ActiveCrawlJobConflictError",
    "CeleryCrawlTaskDispatcher",
    "CrawlJobConflictError",
    "CrawlJobNotFoundError",
    "CrawlTaskDispatcher",
    "CrawlerDatabaseUnavailableError",
    "CrawlerError",
    "CrawlerService",
    "SourceConflictError",
    "SourceDisabledError",
    "SourceNotFoundError",
    "SourceValidationError",
]
