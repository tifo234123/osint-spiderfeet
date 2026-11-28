"""``/api/v1/scout/*`` endpoints for candidate triage, discovery, and LLM run history."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, status
from sentinelforge_shared.schemas import CandidateStatus, NetworkTier

from ..middleware import request_id_var
from .schemas import (
    CandidateApproveRequest,
    CandidateApproveResponse,
    CandidateDecisionRequest,
    ScoutDiscoverRequest,
    ScoutDiscoverResponse,
    ScoutRunListResponse,
    SourceCandidateListResponse,
    SourceCandidateResponse,
)
from .service import (
    CandidateBelowThresholdError,
    CandidateConflictError,
    CandidateNotFoundError,
    CandidateValidationError,
    ScoutDatabaseUnavailableError,
    ScoutService,
)

router = APIRouter(tags=["scout"])


def _service(request: Request) -> ScoutService:
    service: ScoutService | None = getattr(request.app.state, "scout_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="scout service is not available")
    return service


@router.get("/api/v1/scout/candidates", response_model=SourceCandidateListResponse)
async def list_candidates(
    request: Request,
    candidate_status: Annotated[CandidateStatus | None, Query(alias="status")] = None,
    network_tier: NetworkTier | None = None,
    min_score: Annotated[float | None, Query(ge=0.0, le=1.0)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> SourceCandidateListResponse:
    service = _service(request)
    try:
        return await service.list_candidates(
            status=candidate_status,
            network_tier=network_tier,
            min_score=min_score,
            limit=limit,
            offset=offset,
        )
    except ScoutDatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail="database unavailable") from exc


@router.post(
    "/api/v1/scout/discover",
    response_model=ScoutDiscoverResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def trigger_discovery(
    request: Request,
    body: ScoutDiscoverRequest | None = None,
) -> ScoutDiscoverResponse:
    service = _service(request)
    payload = body if body is not None else ScoutDiscoverRequest()
    return await service.trigger_discovery(payload, request_id=request_id_var.get() or None)


@router.post(
    "/api/v1/scout/candidates/{candidate_id}/approve",
    response_model=CandidateApproveResponse,
    status_code=status.HTTP_201_CREATED,
)
async def approve_candidate(
    candidate_id: str,
    body: CandidateApproveRequest,
    request: Request,
) -> CandidateApproveResponse:
    service = _service(request)
    try:
        return await service.approve_candidate(
            candidate_id, body, request_id=request_id_var.get() or None
        )
    except CandidateNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (CandidateBelowThresholdError, CandidateValidationError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except CandidateConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ScoutDatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail="database unavailable") from exc


@router.post(
    "/api/v1/scout/candidates/{candidate_id}/reject",
    response_model=SourceCandidateResponse,
    status_code=status.HTTP_200_OK,
)
async def reject_candidate(
    candidate_id: str,
    request: Request,
    body: CandidateDecisionRequest | None = None,
) -> SourceCandidateResponse:
    service = _service(request)
    reason = body.reason if body is not None else None
    try:
        return await service.reject_candidate(
            candidate_id, reason=reason, request_id=request_id_var.get() or None
        )
    except CandidateNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except CandidateConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except CandidateValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ScoutDatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail="database unavailable") from exc


@router.post(
    "/api/v1/scout/candidates/{candidate_id}/quarantine",
    response_model=SourceCandidateResponse,
    status_code=status.HTTP_200_OK,
)
async def quarantine_candidate(
    candidate_id: str,
    request: Request,
    body: CandidateDecisionRequest | None = None,
) -> SourceCandidateResponse:
    service = _service(request)
    reason = body.reason if body is not None else None
    try:
        return await service.quarantine_candidate(
            candidate_id, reason=reason, request_id=request_id_var.get() or None
        )
    except CandidateNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except CandidateConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except CandidateValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ScoutDatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail="database unavailable") from exc


@router.get("/api/v1/scout/runs", response_model=ScoutRunListResponse)
async def list_scout_runs(
    request: Request,
    limit: Annotated[int, Query(ge=1, le=200)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ScoutRunListResponse:
    service = _service(request)
    try:
        return await service.list_scout_runs(limit=limit, offset=offset)
    except ScoutDatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail="database unavailable") from exc


__all__ = ["router"]
