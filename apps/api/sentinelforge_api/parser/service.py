"""AI Parser & Entity Extraction document browsing, findings query, audit logging, and dispatch."""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Any, Final, Literal, Protocol

import sqlalchemy as sa
from celery import Celery
from sentinelforge_shared.config import SharedSettings
from sentinelforge_shared.schemas import (
    AuditActorType,
    EvidenceSpan,
    FindingStatus,
    FindingType,
    LLMTaskType,
    Severity,
)
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from ..db.models import AuditLog, Entity, Finding, LLMRun, RawDocument
from ..db.session import create_engine, create_session_factory
from ..logging import get_logger
from ..probes import ErrorSanitizer
from ..seed import DEV_TENANT_ID
from .schemas import (
    ExtractedFindingListResponse,
    ExtractedFindingResponse,
    ParseDocumentRequest,
    ParserRunListResponse,
    ParserRunResponse,
    ParseTriggerResponse,
    RawDocumentDetailResponse,
    RawDocumentListResponse,
    RawDocumentSummary,
)

PARSE_TASK_NAME: Final = "sentinelforge.parse_document"
DISPATCH_TIMEOUT_SECONDS: Final = 2.0
TEXT_EXCERPT_PREVIEW_CHARS: Final = 280

log = get_logger(__name__)


# ---------------------------------------------------------------- errors


class ParserError(Exception):
    """Base error for parser service operations."""


class ParserDatabaseUnavailableError(ParserError):
    """Raised when the database is unconfigured or unreachable."""


class DocumentNotFoundError(ParserError):
    """Raised when the requested raw document does not exist in the tenant."""


class DocumentNotParseableError(ParserError):
    """Raised when a raw document has no normalized text available for parsing."""


# ---------------------------------------------------------------- dispatcher


class ParserTaskDispatcher(Protocol):
    async def dispatch_parse(
        self,
        *,
        tenant_id: str,
        document_id: str,
        force_deterministic: bool,
    ) -> str: ...

    async def aclose(self) -> None: ...


class CeleryParserTaskDispatcher:
    """Dispatches ``sentinelforge.parse_document`` to Celery with JSON-only serialization."""

    def __init__(
        self, settings: SharedSettings, *, timeout_s: float = DISPATCH_TIMEOUT_SECONDS
    ) -> None:
        self._settings = settings
        self._timeout = timeout_s
        self._celery: Any = None

    def _celery_app(self) -> Any:
        if self._celery is None:
            app = Celery(
                "sentinelforge-api-parser",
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

    async def dispatch_parse(
        self,
        *,
        tenant_id: str,
        document_id: str,
        force_deterministic: bool,
    ) -> str:
        app = self._celery_app()
        result = await asyncio.to_thread(
            app.send_task,
            PARSE_TASK_NAME,
            kwargs={
                "tenant_id": tenant_id,
                "document_id": document_id,
                "force_deterministic": force_deterministic,
            },
        )
        task_id = getattr(result, "id", None)
        return str(task_id) if task_id else str(uuid.uuid4())

    async def aclose(self) -> None:
        if self._celery is not None:
            self._celery.close()
            self._celery = None


# ---------------------------------------------------------------- helpers


def _require_aware(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _parse_uuid(raw: str) -> uuid.UUID | None:
    try:
        return uuid.UUID(raw)
    except ValueError:
        return None


def _to_document_summary(row: RawDocument, *, finding_count: int) -> RawDocumentSummary:
    preview = (
        row.text_excerpt[:TEXT_EXCERPT_PREVIEW_CHARS] if row.text_excerpt is not None else None
    )
    return RawDocumentSummary(
        id=str(row.id),
        source_id=str(row.source_id) if row.source_id is not None else None,
        crawl_job_id=str(row.crawl_job_id) if row.crawl_job_id is not None else None,
        content_sha256=row.content_sha256,
        content_type=row.content_type,
        byte_size=int(row.byte_size),
        has_normalized_text=row.normalized_text_sha256 is not None,
        text_excerpt_preview=preview,
        finding_count=finding_count,
        captured_at=_require_aware(row.captured_at),
        created_at=_require_aware(row.created_at),
    )


def _to_finding_response(
    finding: Finding, entity: Entity | None = None
) -> ExtractedFindingResponse:
    return ExtractedFindingResponse(
        id=str(finding.id),
        finding_type=finding.finding_type,
        title=finding.title,
        summary=finding.summary,
        severity=finding.severity,
        risk_score=float(finding.risk_score),
        risk_breakdown=dict(finding.risk_breakdown),
        confidence=float(finding.confidence),
        entity_id=str(finding.entity_id) if finding.entity_id is not None else None,
        entity_type=entity.entity_type if entity is not None else None,
        entity_value=entity.canonical_value if entity is not None else None,
        raw_document_id=str(finding.raw_document_id)
        if finding.raw_document_id is not None
        else None,
        evidence_spans=[EvidenceSpan.model_validate(span) for span in finding.evidence_spans],
        llm_run_id=str(finding.llm_run_id) if finding.llm_run_id is not None else None,
        status=finding.status,
        discovered_at=_require_aware(finding.discovered_at),
        created_at=_require_aware(finding.created_at),
    )


def _to_parser_run_response(row: LLMRun) -> ParserRunResponse:
    return ParserRunResponse(
        id=str(row.id),
        role=row.role,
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


class ParserService:
    """Queries archived raw documents, extracted findings, extraction LLM runs, and parse tasks."""

    def __init__(
        self,
        settings: SharedSettings,
        *,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        task_dispatcher: ParserTaskDispatcher | None = None,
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
    def from_settings(cls, settings: SharedSettings) -> ParserService:
        engine: AsyncEngine | None = None
        factory: async_sessionmaker[AsyncSession] | None = None
        if settings.database_url:
            engine = create_engine(settings, pool_size=2, max_overflow=2)
            factory = create_session_factory(engine)
        dispatcher: ParserTaskDispatcher | None = None
        if settings.celery_broker_url:
            dispatcher = CeleryParserTaskDispatcher(settings)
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
            raise ParserDatabaseUnavailableError("DATABASE_URL is not set")
        return self.session_factory

    # -------------------------------------------------------------- documents

    async def list_documents(
        self,
        *,
        source_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
        session: AsyncSession | None = None,
    ) -> RawDocumentListResponse:
        if session is not None:
            return await self._list_documents(
                session, source_id=source_id, limit=limit, offset=offset
            )
        factory = self._require_factory()
        try:
            async with factory() as own:
                return await self._list_documents(
                    own, source_id=source_id, limit=limit, offset=offset
                )
        except ParserError:
            raise
        except Exception as exc:
            log.warning("parser_documents_list_failed", error=self._sanitize.describe(exc))
            raise ParserDatabaseUnavailableError("database unavailable") from exc

    async def _list_documents(
        self,
        session: AsyncSession,
        *,
        source_id: str | None,
        limit: int,
        offset: int,
    ) -> RawDocumentListResponse:
        filters: list[sa.ColumnElement[bool]] = [RawDocument.tenant_id == self.tenant_id]
        if source_id is not None:
            source_uuid = _parse_uuid(source_id)
            if source_uuid is None:
                return RawDocumentListResponse(total=0, items=[])
            filters.append(RawDocument.source_id == source_uuid)

        total_val = await session.scalar(
            sa.select(sa.func.count()).select_from(RawDocument).where(*filters)
        )
        stmt = (
            sa.select(RawDocument)
            .where(*filters)
            .order_by(RawDocument.captured_at.desc(), RawDocument.id.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = list((await session.execute(stmt)).scalars().all())

        finding_counts: dict[uuid.UUID, int] = {}
        if rows:
            doc_ids = [row.id for row in rows]
            count_stmt = (
                sa.select(Finding.raw_document_id, sa.func.count(Finding.id))
                .where(
                    Finding.tenant_id == self.tenant_id,
                    Finding.raw_document_id.in_(doc_ids),
                )
                .group_by(Finding.raw_document_id)
            )
            for doc_id, count in (await session.execute(count_stmt)).all():
                if doc_id is not None:
                    finding_counts[doc_id] = int(count)

        return RawDocumentListResponse(
            total=int(total_val or 0),
            items=[
                _to_document_summary(row, finding_count=finding_counts.get(row.id, 0))
                for row in rows
            ],
        )

    async def get_document_detail(
        self,
        document_id: str,
        *,
        session: AsyncSession | None = None,
    ) -> RawDocumentDetailResponse:
        if session is not None:
            return await self._get_document_detail(session, document_id)
        factory = self._require_factory()
        try:
            async with factory() as own:
                return await self._get_document_detail(own, document_id)
        except ParserError:
            raise
        except Exception as exc:
            log.warning("parser_document_detail_failed", error=self._sanitize.describe(exc))
            raise ParserDatabaseUnavailableError("database unavailable") from exc

    async def _get_document_detail(
        self,
        session: AsyncSession,
        document_id: str,
    ) -> RawDocumentDetailResponse:
        doc_uuid = _parse_uuid(document_id)
        if doc_uuid is None:
            raise DocumentNotFoundError("raw document not found")

        doc = await session.scalar(
            sa.select(RawDocument).where(
                RawDocument.id == doc_uuid,
                RawDocument.tenant_id == self.tenant_id,
            )
        )
        if doc is None:
            raise DocumentNotFoundError("raw document not found")

        finding_stmt = (
            sa.select(Finding, Entity)
            .outerjoin(
                Entity,
                sa.and_(Entity.id == Finding.entity_id, Entity.tenant_id == Finding.tenant_id),
            )
            .where(
                Finding.tenant_id == self.tenant_id,
                Finding.raw_document_id == doc.id,
            )
            .order_by(
                Finding.risk_score.desc(),
                Finding.discovered_at.desc(),
                Finding.id.desc(),
            )
        )
        pairs = (await session.execute(finding_stmt)).all()

        return RawDocumentDetailResponse(
            id=str(doc.id),
            source_id=str(doc.source_id) if doc.source_id is not None else None,
            crawl_job_id=str(doc.crawl_job_id) if doc.crawl_job_id is not None else None,
            content_sha256=doc.content_sha256,
            content_type=doc.content_type,
            byte_size=int(doc.byte_size),
            normalized_text_sha256=doc.normalized_text_sha256,
            text_excerpt=doc.text_excerpt,
            metadata_json=dict(doc.metadata_json),
            captured_at=_require_aware(doc.captured_at),
            created_at=_require_aware(doc.created_at),
            findings=[_to_finding_response(finding, entity) for finding, entity in pairs],
        )

    # -------------------------------------------------------------- findings

    async def list_findings(
        self,
        *,
        finding_type: FindingType | None = None,
        severity: Severity | None = None,
        status: FindingStatus | None = None,
        document_id: str | None = None,
        min_confidence: float | None = None,
        limit: int = 50,
        offset: int = 0,
        session: AsyncSession | None = None,
    ) -> ExtractedFindingListResponse:
        if session is not None:
            return await self._list_findings(
                session,
                finding_type=finding_type,
                severity=severity,
                status=status,
                document_id=document_id,
                min_confidence=min_confidence,
                limit=limit,
                offset=offset,
            )
        factory = self._require_factory()
        try:
            async with factory() as own:
                return await self._list_findings(
                    own,
                    finding_type=finding_type,
                    severity=severity,
                    status=status,
                    document_id=document_id,
                    min_confidence=min_confidence,
                    limit=limit,
                    offset=offset,
                )
        except ParserError:
            raise
        except Exception as exc:
            log.warning("parser_findings_list_failed", error=self._sanitize.describe(exc))
            raise ParserDatabaseUnavailableError("database unavailable") from exc

    async def _list_findings(
        self,
        session: AsyncSession,
        *,
        finding_type: FindingType | None,
        severity: Severity | None,
        status: FindingStatus | None,
        document_id: str | None,
        min_confidence: float | None,
        limit: int,
        offset: int,
    ) -> ExtractedFindingListResponse:
        filters: list[sa.ColumnElement[bool]] = [Finding.tenant_id == self.tenant_id]
        if finding_type is None:
            filters.append(Finding.raw_document_id.is_not(None))
        else:
            filters.append(Finding.finding_type == finding_type)
        if severity is not None:
            filters.append(Finding.severity == severity)
        if status is not None:
            filters.append(Finding.status == status)
        if document_id is not None:
            doc_uuid = _parse_uuid(document_id)
            if doc_uuid is None:
                return ExtractedFindingListResponse(total=0, items=[])
            filters.append(Finding.raw_document_id == doc_uuid)
        if min_confidence is not None:
            filters.append(Finding.confidence >= min_confidence)

        total_val = await session.scalar(
            sa.select(sa.func.count()).select_from(Finding).where(*filters)
        )
        stmt = (
            sa.select(Finding, Entity)
            .outerjoin(
                Entity,
                sa.and_(Entity.id == Finding.entity_id, Entity.tenant_id == Finding.tenant_id),
            )
            .where(*filters)
            .order_by(
                Finding.risk_score.desc(),
                Finding.discovered_at.desc(),
                Finding.id.desc(),
            )
            .limit(limit)
            .offset(offset)
        )
        pairs = (await session.execute(stmt)).all()
        return ExtractedFindingListResponse(
            total=int(total_val or 0),
            items=[_to_finding_response(finding, entity) for finding, entity in pairs],
        )

    # -------------------------------------------------------------- parse trigger

    async def trigger_parse(
        self,
        payload: ParseDocumentRequest,
        *,
        request_id: str | None = None,
        session: AsyncSession | None = None,
    ) -> ParseTriggerResponse:
        doc_uuid = _parse_uuid(payload.document_id)
        if doc_uuid is None:
            raise DocumentNotFoundError("raw document not found")

        doc = await self._load_parseable_document(doc_uuid, session=session)
        tenant_str = str(self.tenant_id)
        doc_id_str = str(doc.id)

        task_id: str | None = None
        dispatch_status: Literal["queued", "unavailable"]
        detail: str | None = None

        if self.task_dispatcher is None:
            log.info(
                "parser_parse_dispatch_skipped", document_id=doc_id_str, reason="no_dispatcher"
            )
            dispatch_status = "unavailable"
            detail = "parser task dispatcher is not configured"
        else:
            try:
                task_id = await self.task_dispatcher.dispatch_parse(
                    tenant_id=tenant_str,
                    document_id=doc_id_str,
                    force_deterministic=payload.force_deterministic,
                )
            except Exception as exc:
                sanitized = self._sanitize.describe(exc)
                log.warning(
                    "parser_parse_dispatch_failed",
                    document_id=doc_id_str,
                    error=sanitized,
                )
                dispatch_status = "unavailable"
                detail = "parser task dispatcher unavailable"
            else:
                dispatch_status = "queued"
                log.info(
                    "parser_parse_queued",
                    task_id=task_id,
                    document_id=doc_id_str,
                    force_deterministic=payload.force_deterministic,
                )

        await self._record_parse_audit(
            document_id=doc_id_str,
            force_deterministic=payload.force_deterministic,
            status=dispatch_status,
            request_id=request_id,
            session=session,
        )
        return ParseTriggerResponse(
            task_id=task_id,
            document_id=doc_id_str,
            status=dispatch_status,
            tenant_id=tenant_str,
            detail=detail,
        )

    async def _load_parseable_document(
        self,
        doc_uuid: uuid.UUID,
        *,
        session: AsyncSession | None,
    ) -> RawDocument:
        if session is not None:
            return await self._fetch_parseable_document(session, doc_uuid)
        factory = self._require_factory()
        try:
            async with factory() as own:
                return await self._fetch_parseable_document(own, doc_uuid)
        except ParserError:
            raise
        except Exception as exc:
            log.warning("parser_document_lookup_failed", error=self._sanitize.describe(exc))
            raise ParserDatabaseUnavailableError("database unavailable") from exc

    async def _fetch_parseable_document(
        self, session: AsyncSession, doc_uuid: uuid.UUID
    ) -> RawDocument:
        doc = await session.scalar(
            sa.select(RawDocument).where(
                RawDocument.id == doc_uuid,
                RawDocument.tenant_id == self.tenant_id,
            )
        )
        if doc is None:
            raise DocumentNotFoundError("raw document not found")
        if doc.normalized_text_sha256 is None:
            raise DocumentNotParseableError("raw document has no normalized text to parse")
        return doc

    async def _record_parse_audit(
        self,
        *,
        document_id: str,
        force_deterministic: bool,
        status: Literal["queued", "unavailable"],
        request_id: str | None,
        session: AsyncSession | None,
    ) -> None:
        entry = AuditLog(
            id=uuid.uuid4(),
            tenant_id=self.tenant_id,
            actor_user_id=None,
            actor_type=AuditActorType.SYSTEM.value,
            action="parser.parse_triggered",
            resource_type="raw_document",
            resource_id=document_id,
            details_json={
                "force_deterministic": force_deterministic,
                "status": status,
            },
            request_id=request_id or None,
            created_at=datetime.now(UTC),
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
            log.warning("parser_parse_audit_failed", error=self._sanitize.describe(exc))

    # -------------------------------------------------------------- parser runs

    async def list_parser_runs(
        self,
        *,
        limit: int = 25,
        offset: int = 0,
        session: AsyncSession | None = None,
    ) -> ParserRunListResponse:
        if session is not None:
            return await self._list_parser_runs(session, limit=limit, offset=offset)
        factory = self._require_factory()
        try:
            async with factory() as own:
                return await self._list_parser_runs(own, limit=limit, offset=offset)
        except ParserError:
            raise
        except Exception as exc:
            log.warning("parser_runs_list_failed", error=self._sanitize.describe(exc))
            raise ParserDatabaseUnavailableError("database unavailable") from exc

    async def _list_parser_runs(
        self,
        session: AsyncSession,
        *,
        limit: int,
        offset: int,
    ) -> ParserRunListResponse:
        filters = [
            LLMRun.tenant_id == self.tenant_id,
            LLMRun.task_type == LLMTaskType.EXTRACTION,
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
        return ParserRunListResponse(
            total=int(total_val or 0),
            items=[_to_parser_run_response(row) for row in rows],
        )


__all__ = [
    "DISPATCH_TIMEOUT_SECONDS",
    "PARSE_TASK_NAME",
    "TEXT_EXCERPT_PREVIEW_CHARS",
    "CeleryParserTaskDispatcher",
    "DocumentNotFoundError",
    "DocumentNotParseableError",
    "ParserDatabaseUnavailableError",
    "ParserError",
    "ParserService",
    "ParserTaskDispatcher",
]
