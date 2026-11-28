"""Strict Pydantic v2 request and response models for AI Parser & Entity Extraction."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator
from sentinelforge_shared.schemas import (
    Effort,
    EntityType,
    EvidenceSpan,
    FindingStatus,
    FindingType,
    LLMProvider,
    LLMTaskType,
    Role,
    Severity,
)


class _ParserModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class RawDocumentSummary(_ParserModel):
    """Summary view of an archived raw evidence document."""

    id: str
    source_id: str | None = None
    crawl_job_id: str | None = None
    content_sha256: str
    content_type: str
    byte_size: int = Field(ge=0)
    has_normalized_text: bool
    text_excerpt_preview: str | None = None
    finding_count: int = Field(ge=0)
    captured_at: AwareDatetime
    created_at: AwareDatetime


class RawDocumentListResponse(_ParserModel):
    total: int = Field(ge=0)
    items: list[RawDocumentSummary] = Field(default_factory=list)


class ExtractedFindingResponse(_ParserModel):
    """Serialized view of an evidence-backed finding extracted from a document."""

    id: str
    finding_type: FindingType
    title: str
    summary: str
    severity: Severity
    risk_score: float = Field(ge=0.0, le=100.0)
    risk_breakdown: dict[str, Any]
    confidence: float = Field(ge=0.0, le=1.0)
    entity_id: str | None = None
    entity_type: EntityType | None = None
    entity_value: str | None = None
    raw_document_id: str | None = None
    evidence_spans: list[EvidenceSpan] = Field(default_factory=list)
    llm_run_id: str | None = None
    status: FindingStatus
    discovered_at: AwareDatetime
    created_at: AwareDatetime


class ExtractedFindingListResponse(_ParserModel):
    total: int = Field(ge=0)
    items: list[ExtractedFindingResponse] = Field(default_factory=list)


class RawDocumentDetailResponse(_ParserModel):
    """Detailed view of a raw document together with its extracted findings."""

    id: str
    source_id: str | None = None
    crawl_job_id: str | None = None
    content_sha256: str
    content_type: str
    byte_size: int = Field(ge=0)
    normalized_text_sha256: str | None = None
    text_excerpt: str | None = None
    metadata_json: dict[str, Any] = Field(default_factory=dict)
    captured_at: AwareDatetime
    created_at: AwareDatetime
    findings: list[ExtractedFindingResponse] = Field(default_factory=list)


class ParseDocumentRequest(_ParserModel):
    """Request to queue asynchronous parsing and entity extraction for one document."""

    document_id: str = Field(min_length=1)
    force_deterministic: bool = False

    @field_validator("document_id")
    @classmethod
    def _check_document_id(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("document_id must not be blank")
        return stripped


class ParseTriggerResponse(_ParserModel):
    """Acknowledgement for a queued or unavailable parse_document task."""

    task_id: str | None = None
    document_id: str
    status: Literal["queued", "unavailable"]
    tenant_id: str
    detail: str | None = None


class ParserRunResponse(_ParserModel):
    """Serialized view of an ``llm_runs`` record produced for extraction tasks."""

    id: str
    role: Role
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


class ParserRunListResponse(_ParserModel):
    total: int = Field(ge=0)
    items: list[ParserRunResponse] = Field(default_factory=list)


__all__ = [
    "ExtractedFindingListResponse",
    "ExtractedFindingResponse",
    "ParseDocumentRequest",
    "ParseTriggerResponse",
    "ParserRunListResponse",
    "ParserRunResponse",
    "RawDocumentDetailResponse",
    "RawDocumentListResponse",
    "RawDocumentSummary",
]
