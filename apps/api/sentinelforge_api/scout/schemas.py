"""Strict Pydantic v2 request and response models for AI Scout discovery."""

from __future__ import annotations

from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator
from sentinelforge_shared.schemas import (
    CandidateStatus,
    Effort,
    LLMProvider,
    LLMTaskType,
    NetworkTier,
    SourceType,
)

from ..crawler.schemas import SourceResponse

DiscoveredVia = Literal["query", "link_graph", "seed"]


class _ScoutModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SourceCandidateResponse(_ScoutModel):
    """Serialized view of a scout-discovered source candidate."""

    id: str
    source_type: SourceType
    network_tier: NetworkTier
    canonical_url_or_handle: str
    discovered_via: DiscoveredVia
    discovery_query: str | None = None
    reasoning: str
    watch_term_hit_rate: float = Field(ge=0.0, le=1.0)
    freshness_score: float = Field(ge=0.0, le=1.0)
    link_centrality_score: float = Field(ge=0.0, le=1.0)
    composite_score: float = Field(ge=0.0, le=1.0)
    admission_threshold: float = 0.5
    auto_scrape_eligible: bool
    status: CandidateStatus
    tor_circuit_isolation_required: bool
    evidence_doc_ids: list[str] = Field(default_factory=list)
    llm_run_id: str | None = None
    discovered_at: AwareDatetime


class SourceCandidateListResponse(_ScoutModel):
    total: int = Field(ge=0)
    items: list[SourceCandidateResponse] = Field(default_factory=list)


class CandidateApproveRequest(_ScoutModel):
    """Operator parameters when promoting an eligible candidate into ``sources``."""

    name: str = Field(min_length=1, max_length=200)
    politeness_delay_seconds: int = Field(default=10, ge=1, le=86400)
    max_circuits_per_source: int = Field(default=3, ge=0, le=8)
    clearnet_fallback_allowed: bool = False
    enabled: bool = True

    @field_validator("name")
    @classmethod
    def _check_name(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("name must not be blank")
        return stripped


class CandidateApproveResponse(_ScoutModel):
    """Outcome of atomically approving a candidate and creating its source."""

    candidate: SourceCandidateResponse
    source: SourceResponse


class CandidateDecisionRequest(_ScoutModel):
    """Optional operator rationale for rejecting or quarantining a candidate."""

    reason: str | None = Field(default=None, max_length=1000)

    @field_validator("reason")
    @classmethod
    def _normalize_reason(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        return stripped or None


class ScoutDiscoverRequest(_ScoutModel):
    """Parameters for triggering an asynchronous AI Scout discovery pass."""

    max_candidates: int = Field(default=50, ge=1, le=200)
    include_seeds: bool = False


class ScoutDiscoverResponse(_ScoutModel):
    """Acknowledgement for a queued or unavailable scout discovery task."""

    task_id: str | None = None
    status: Literal["queued", "unavailable"]
    tenant_id: str
    detail: str | None = None


class ScoutRunResponse(_ScoutModel):
    """Serialized view of an ``llm_runs`` record produced by the Scout role."""

    id: str
    task_type: LLMTaskType
    provider: LLMProvider
    model: str
    effort: Effort
    prompt_tokens: int = Field(ge=0)
    completion_tokens: int = Field(ge=0)
    estimated_cost_usd: float = Field(ge=0.0)
    latency_ms: float = Field(ge=0.0)
    attempts: int = Field(ge=0)
    fallback_depth: int = Field(ge=0)
    status: str
    error_detail: str | None = None
    created_at: AwareDatetime


class ScoutRunListResponse(_ScoutModel):
    total: int = Field(ge=0)
    items: list[ScoutRunResponse] = Field(default_factory=list)


__all__ = [
    "CandidateApproveRequest",
    "CandidateApproveResponse",
    "CandidateDecisionRequest",
    "DiscoveredVia",
    "ScoutDiscoverRequest",
    "ScoutDiscoverResponse",
    "ScoutRunListResponse",
    "ScoutRunResponse",
    "SourceCandidateListResponse",
    "SourceCandidateResponse",
]
