"""``/api/v1/sources`` and ``/api/v1/crawl-jobs`` endpoints."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, status
from sentinelforge_shared.schemas import CrawlJobStatus, NetworkTier

from ..middleware import request_id_var
from .schemas import (
    CrawlJobCreateRequest,
    CrawlJobListResponse,
    CrawlJobResponse,
    SourceCreateRequest,
    SourceListResponse,
    SourceResponse,
)
from .service import (
    ActiveCrawlJobConflictError,
    CrawlerDatabaseUnavailableError,
    CrawlerService,
    CrawlJobConflictError,
    CrawlJobNotFoundError,
    SourceConflictError,
    SourceDisabledError,
    SourceNotFoundError,
    SourceValidationError,
)

router = APIRouter(tags=["crawler"])


def _service(request: Request) -> CrawlerService:
    service: CrawlerService | None = getattr(request.app.state, "crawler_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="crawler service is not available")
    return service


@router.get("/api/v1/sources", response_model=SourceListResponse)
async def list_sources(
    request: Request,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    enabled: bool | None = None,
    network_tier: NetworkTier | None = None,
) -> SourceListResponse:
    service = _service(request)
    try:
        return await service.list_sources(
            limit=limit, offset=offset, enabled=enabled, network_tier=network_tier
        )
    except CrawlerDatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail="database unavailable") from exc


@router.post(
    "/api/v1/sources",
    response_model=SourceResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_source(body: SourceCreateRequest, request: Request) -> SourceResponse:
    service = _service(request)
    try:
        return await service.create_source(body, request_id=request_id_var.get() or None)
    except SourceValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except SourceConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except CrawlerDatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail="database unavailable") from exc


@router.get("/api/v1/crawl-jobs", response_model=CrawlJobListResponse)
async def list_crawl_jobs(
    request: Request,
    source_id: str | None = None,
    job_status: Annotated[CrawlJobStatus | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> CrawlJobListResponse:
    service = _service(request)
    try:
        return await service.list_crawl_jobs(
            source_id=source_id, status=job_status, limit=limit, offset=offset
        )
    except CrawlerDatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail="database unavailable") from exc


@router.post(
    "/api/v1/crawl-jobs",
    response_model=CrawlJobResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_crawl_job(body: CrawlJobCreateRequest, request: Request) -> CrawlJobResponse:
    service = _service(request)
    try:
        return await service.create_crawl_job(body, request_id=request_id_var.get() or None)
    except SourceNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except SourceValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except (SourceDisabledError, ActiveCrawlJobConflictError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except CrawlerDatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail="database unavailable") from exc


@router.post("/api/v1/crawl-jobs/{job_id}/cancel", response_model=CrawlJobResponse)
async def cancel_crawl_job(job_id: str, request: Request) -> CrawlJobResponse:
    service = _service(request)
    try:
        return await service.cancel_crawl_job(job_id, request_id=request_id_var.get() or None)
    except CrawlJobNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except CrawlJobConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except CrawlerDatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail="database unavailable") from exc


__all__ = ["router"]
