"""AI Scout dark-web source discovery API surface."""

from __future__ import annotations

from .router import router
from .schemas import (
    CandidateApproveRequest,
    CandidateApproveResponse,
    CandidateDecisionRequest,
    ScoutDiscoverRequest,
    ScoutDiscoverResponse,
    ScoutRunListResponse,
    ScoutRunResponse,
    SourceCandidateListResponse,
    SourceCandidateResponse,
)
from .service import (
    ADMISSION_THRESHOLD,
    SCOUT_DISCOVER_TASK_NAME,
    CandidateBelowThresholdError,
    CandidateConflictError,
    CandidateNotFoundError,
    CandidateValidationError,
    CeleryScoutTaskDispatcher,
    ScoutDatabaseUnavailableError,
    ScoutError,
    ScoutService,
    ScoutTaskDispatcher,
)

__all__ = [
    "ADMISSION_THRESHOLD",
    "SCOUT_DISCOVER_TASK_NAME",
    "CandidateApproveRequest",
    "CandidateApproveResponse",
    "CandidateBelowThresholdError",
    "CandidateConflictError",
    "CandidateDecisionRequest",
    "CandidateNotFoundError",
    "CandidateValidationError",
    "CeleryScoutTaskDispatcher",
    "ScoutDatabaseUnavailableError",
    "ScoutDiscoverRequest",
    "ScoutDiscoverResponse",
    "ScoutError",
    "ScoutRunListResponse",
    "ScoutRunResponse",
    "ScoutService",
    "ScoutTaskDispatcher",
    "SourceCandidateListResponse",
    "SourceCandidateResponse",
    "router",
]
