"""``/api/v1/parser/*`` endpoints for documents, findings, parse dispatch, and LLM runs."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, status
from sentinelforge_shared.schemas import FindingStatus, FindingType, Severity

from ..middleware import request_id_var
from .schemas import (
    ExtractedFindingListResponse,
    ParseDocumentRequest,
    ParserRunListResponse,
    ParseTriggerResponse,
    RawDocumentDetailResponse,
    RawDocumentListResponse,
)
from .service import (
    DocumentNotFoundError,
    DocumentNotParseableError,
    ParserDatabaseUnavailableError,
    ParserService,
)

router = APIRouter(tags=["parser"])


def _service(request: Request) -> ParserService:
    service: ParserService | None = getattr(request.app.state, "parser_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="parser service is not available")
    return service


@router.get("/api/v1/parser/documents", response_model=RawDocumentListResponse)
async def list_documents(
    request: Request,
    source_id: str | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> RawDocumentListResponse:
    service = _service(request)
    try:
        return await service.list_documents(source_id=source_id, limit=limit, offset=offset)
    except ParserDatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail="database unavailable") from exc


@router.get("/api/v1/parser/documents/{document_id}", response_model=RawDocumentDetailResponse)
async def get_document_detail(
    document_id: str,
    request: Request,
) -> RawDocumentDetailResponse:
    service = _service(request)
    try:
        return await service.get_document_detail(document_id)
    except DocumentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ParserDatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail="database unavailable") from exc


@router.get("/api/v1/parser/findings", response_model=ExtractedFindingListResponse)
async def list_findings(
    request: Request,
    finding_type: FindingType | None = None,
    severity: Severity | None = None,
    finding_status: Annotated[FindingStatus | None, Query(alias="status")] = None,
    document_id: str | None = None,
    min_confidence: Annotated[float | None, Query(ge=0.0, le=1.0)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ExtractedFindingListResponse:
    service = _service(request)
    try:
        return await service.list_findings(
            finding_type=finding_type,
            severity=severity,
            status=finding_status,
            document_id=document_id,
            min_confidence=min_confidence,
            limit=limit,
            offset=offset,
        )
    except ParserDatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail="database unavailable") from exc


@router.post(
    "/api/v1/parser/parse",
    response_model=ParseTriggerResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def trigger_parse(
    body: ParseDocumentRequest,
    request: Request,
) -> ParseTriggerResponse:
    service = _service(request)
    try:
        return await service.trigger_parse(body, request_id=request_id_var.get() or None)
    except DocumentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except DocumentNotParseableError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ParserDatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail="database unavailable") from exc


@router.get("/api/v1/parser/runs", response_model=ParserRunListResponse)
async def list_parser_runs(
    request: Request,
    limit: Annotated[int, Query(ge=1, le=200)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ParserRunListResponse:
    service = _service(request)
    try:
        return await service.list_parser_runs(limit=limit, offset=offset)
    except ParserDatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail="database unavailable") from exc


__all__ = ["router"]
