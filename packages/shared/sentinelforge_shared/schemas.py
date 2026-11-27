"""Wire models shared by the api, the worker and the TypeScript mirror in packages/shared-ts."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any, Final, Literal, Self

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)


class _WireModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class LLMProvider(StrEnum):
    ANTHROPIC = "anthropic"
    NVIDIA = "nvidia"
    GEMINI = "gemini"


class Role(StrEnum):
    ARCHITECT = "architect"
    SCOUT = "scout"
    IMPLEMENTER_CORE = "implementer_core"
    IMPLEMENTER_SURFACE = "implementer_surface"
    CORPUS_ANALYST = "corpus_analyst"
    VERIFIER = "verifier"
    REVIEWER = "reviewer"
    REDTEAMER = "redteamer"


class Effort(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


# ---------------------------------------------------------------- health and status


class HealthLiveResponse(_WireModel):
    status: Literal["ok"] = "ok"
    service: str = Field(min_length=1)
    version: str = Field(min_length=1)


class DependencyCheck(_WireModel):
    status: Literal["ok", "error", "unconfigured"]
    latency_ms: float | None = Field(default=None, ge=0)
    detail: str | None = None


class HealthReadyResponse(_WireModel):
    status: Literal["ready", "degraded"]
    checks: dict[str, DependencyCheck]
    timestamp: datetime


class ProviderSummary(_WireModel):
    provider: str = Field(min_length=1)
    configured: bool
    roles: list[str]
    models: list[str]


class LLMProvidersResponse(_WireModel):
    fallback_chain: list[str]
    monthly_cost_cap_usd: float = Field(ge=0)
    providers: list[ProviderSummary]


class SystemStatusResponse(_WireModel):
    service: str = Field(min_length=1)
    version: str = Field(min_length=1)
    environment: str = Field(min_length=1)
    status: str = Field(min_length=1)
    checks: dict[str, DependencyCheck]
    llm: LLMProvidersResponse
    timestamp: datetime


# ---------------------------------------------------------------- intelligence


class EvidenceSpan(_WireModel):
    """A half-open range ``[start_char, end_char)`` of Unicode code points into the
    normalized text of one evidence document; ``excerpt_sha256`` is the hex SHA-256
    of the UTF-8 bytes of that excerpt, so a span is verified without trusting a model."""

    document_id: str = Field(min_length=1)
    start_char: int
    end_char: int
    excerpt_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def _check_bounds(self) -> Self:
        if self.start_char < 0:
            raise ValueError("start_char must be >= 0")
        if self.end_char <= self.start_char:
            raise ValueError("end_char must be greater than start_char")
        return self


class BreachFindingRecord(_WireModel):
    finding_id: str = Field(min_length=1)
    source_type: str = Field(min_length=1)
    affected_email_or_domain: str = Field(min_length=3, max_length=320)
    data_classes: list[str] = Field(min_length=1)
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_spans: list[EvidenceSpan] = Field(min_length=1)
    discovered_at: AwareDatetime

    @field_validator("affected_email_or_domain")
    @classmethod
    def _normalize_target(cls, value: str) -> str:
        normalized = value.strip().lower()
        if any(ch.isspace() for ch in normalized):
            raise ValueError("affected_email_or_domain must not contain whitespace")
        if "." not in normalized.rsplit("@", 1)[-1]:
            raise ValueError("affected_email_or_domain must name a domain")
        return normalized

    @field_validator("data_classes")
    @classmethod
    def _check_data_classes(cls, value: list[str]) -> list[str]:
        if any(not item.strip() for item in value):
            raise ValueError("data_classes must not contain blank entries")
        if len(set(value)) != len(value):
            raise ValueError("data_classes must not contain duplicates")
        return value


# ---------------------------------------------------------------- LLM contract


@dataclass(frozen=True, slots=True)
class SamplingPolicy:
    temperature: float
    deterministic: bool


# Seed applied to deterministic task types when the caller passes none, so the same
# prompt replays the same sampling path on providers that honour a seed.
DETERMINISTIC_SEED: Final = 20240601


class LLMTaskType(StrEnum):
    ARCHITECTURE = "architecture"
    DISCOVERY = "discovery"
    EXTRACTION = "extraction"
    TRIAGE = "triage"
    NARRATIVE = "narrative"
    REVIEW = "review"
    HEALTH_PROBE = "health_probe"

    @property
    def policy(self) -> SamplingPolicy:
        return _SAMPLING_POLICIES[self]

    def resolve_seed(self, seed: int | None) -> int | None:
        if seed is not None:
            return seed
        return DETERMINISTIC_SEED if self.policy.deterministic else None


# Anything whose output is checked against evidence or a schema runs at temperature 0;
# only discovery and narrative prose benefit from variety.
_SAMPLING_POLICIES: Final[dict[LLMTaskType, SamplingPolicy]] = {
    LLMTaskType.ARCHITECTURE: SamplingPolicy(temperature=0.2, deterministic=False),
    LLMTaskType.DISCOVERY: SamplingPolicy(temperature=0.7, deterministic=False),
    LLMTaskType.EXTRACTION: SamplingPolicy(temperature=0.0, deterministic=True),
    LLMTaskType.TRIAGE: SamplingPolicy(temperature=0.0, deterministic=True),
    LLMTaskType.NARRATIVE: SamplingPolicy(temperature=0.4, deterministic=False),
    LLMTaskType.REVIEW: SamplingPolicy(temperature=0.0, deterministic=True),
    LLMTaskType.HEALTH_PROBE: SamplingPolicy(temperature=0.0, deterministic=True),
}


def sampling_policy(task_type: LLMTaskType) -> SamplingPolicy:
    return task_type.policy


class ChatMessage(_WireModel):
    role: Literal["system", "user", "assistant"]
    content: str = Field(min_length=1)


class LLMRequest(_WireModel):
    task_type: LLMTaskType
    role: Role
    messages: list[ChatMessage] = Field(min_length=1)
    response_schema: dict[str, Any] | None = None
    max_tokens: int = Field(default=1024, gt=0, le=200_000)
    seed: int | None = Field(default=None, ge=0)

    @field_validator("messages")
    @classmethod
    def _require_conversation(cls, value: list[ChatMessage]) -> list[ChatMessage]:
        if all(message.role == "system" for message in value):
            raise ValueError("messages must contain at least one user or assistant message")
        return value

    @field_validator("response_schema")
    @classmethod
    def _check_schema(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        try:
            Draft202012Validator.check_schema(value)
        except SchemaError as exc:
            raise ValueError(f"response_schema is not a valid JSON Schema: {exc.message}") from exc
        if value.get("type") != "object":
            raise ValueError('response_schema must describe a JSON object ("type": "object")')
        return value


class LLMResponse(_WireModel):
    provider: str = Field(min_length=1)
    model: str = Field(min_length=1)
    content: str
    parsed_json: dict[str, Any] | None = None
    prompt_tokens: int = Field(ge=0)
    completion_tokens: int = Field(ge=0)
    estimated_cost_usd: float = Field(ge=0)
    latency_ms: float = Field(ge=0)
    attempts: int = Field(ge=1)
    role: Role
    effort: Effort
    prompt_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    fallback_depth: int = Field(ge=0)


__all__ = [
    "DETERMINISTIC_SEED",
    "BreachFindingRecord",
    "ChatMessage",
    "DependencyCheck",
    "Effort",
    "EvidenceSpan",
    "HealthLiveResponse",
    "HealthReadyResponse",
    "LLMProvider",
    "LLMProvidersResponse",
    "LLMRequest",
    "LLMResponse",
    "LLMTaskType",
    "ProviderSummary",
    "Role",
    "SamplingPolicy",
    "SystemStatusResponse",
    "sampling_policy",
]
