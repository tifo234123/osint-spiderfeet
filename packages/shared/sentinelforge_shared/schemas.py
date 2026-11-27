"""Wire models shared by the api, the worker and the TypeScript mirror in packages/shared-ts."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import date, datetime
from enum import StrEnum
from typing import Any, Final, Literal, Self

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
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


class SourceType(StrEnum):
    """Mirrors ``$defs.SourceType`` in schemas/source_registry.schema.json."""

    PASTE_SITE = "paste_site"
    BREACH_FORUM = "breach_forum"
    LEAK_FORUM = "leak_forum"
    MARKET_LISTING = "market_listing"
    TELEGRAM_CHANNEL = "telegram_channel"
    HIBP_FEED = "hibp_feed"
    LOCAL_CORPUS = "local_corpus"


class NetworkTier(StrEnum):
    CLEARNET = "clearnet"
    TOR_ONION = "tor_onion"
    TELEGRAM_MTPROTO = "telegram_mtproto"
    LOCAL = "local"


class CandidateStatus(StrEnum):
    DISCOVERED = "discovered"
    PENDING_REVIEW = "pending_review"
    APPROVED = "approved"
    REJECTED = "rejected"
    QUARANTINED = "quarantined"


class EntityType(StrEnum):
    EMAIL = "email"
    DOMAIN = "domain"
    USERNAME = "username"
    PHONE = "phone"
    IP = "ip"
    HASH = "hash"
    KEYWORD = "keyword"


class FindingType(StrEnum):
    BREACH_EXPOSURE = "breach_exposure"
    DARKWEB_MENTION = "darkweb_mention"
    PASTE_LEAK = "paste_leak"
    STEALER_LOG = "stealer_log"


class Severity(StrEnum):
    """Declared in ascending order; ``rank`` compares by that order, not alphabetically."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class FindingStatus(StrEnum):
    OPEN = "open"
    TRIAGED = "triaged"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class WatchType(StrEnum):
    DOMAIN = "domain"
    EMAIL = "email"
    KEYWORD = "keyword"
    IP = "ip"


class AlertRuleType(StrEnum):
    KEYWORD = "keyword"
    SOURCE = "source"
    RISK_THRESHOLD = "risk_threshold"
    NEW_FINDING = "new_finding"


class NotificationChannel(StrEnum):
    EMAIL = "email"
    WEBHOOK = "webhook"
    SLACK = "slack"
    TEAMS = "teams"


class NotificationStatus(StrEnum):
    PENDING = "pending"
    SENT = "sent"
    FAILED = "failed"
    SUPPRESSED = "suppressed"


class CrawlJobStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"

    @property
    def is_terminal(self) -> bool:
        return self in {CrawlJobStatus.SUCCEEDED, CrawlJobStatus.FAILED, CrawlJobStatus.CANCELLED}


class UserRole(StrEnum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


class AuditActorType(StrEnum):
    USER = "user"
    SYSTEM = "system"
    AGENT = "agent"


class LLMRunStatus(StrEnum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    BUDGET_EXCEEDED = "budget_exceeded"


class BreachSourceProvider(StrEnum):
    HIBP = "hibp"
    XPOSEDORNOT = "xposedornot"
    LEAKCHECK = "leakcheck"
    HUDSONROCK = "hudsonrock"
    LOCAL_CORPUS = "local_corpus"
    DARKWEB = "darkweb"


ProviderLookupState = Literal[
    "ok",
    "not_found",
    "unconfigured",
    "rate_limited",
    "timeout",
    "error",
    "skipped",
]

RiskLabel = Literal["None", "Low", "Medium", "High", "Critical"]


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


class SchemaStatusResponse(_WireModel):
    """Row counts per table and the applied migration; never a row's content."""

    alembic_revision: str | None = Field(default=None, min_length=1)
    tables: dict[str, int]
    buckets: list[str]

    @field_validator("tables")
    @classmethod
    def _check_non_negative_counts(cls, value: dict[str, int]) -> dict[str, int]:
        for table, count in value.items():
            if not table.strip():
                raise ValueError("table names must not be blank")
            if count < 0:
                raise ValueError(f"table count for {table!r} must be >= 0")
        return value


class SystemStatusResponse(_WireModel):
    service: str = Field(min_length=1)
    version: str = Field(min_length=1)
    environment: str = Field(min_length=1)
    status: str = Field(min_length=1)
    checks: dict[str, DependencyCheck]
    llm: LLMProvidersResponse
    timestamp: datetime


class TorHealthStatus(_WireModel):
    """Bootstrap and circuit state of the Tor service; never a credential."""

    enabled: bool
    status: Literal["ok", "bootstrapping", "error", "unconfigured"]
    bootstrap_progress: int = Field(default=0, ge=0, le=100)
    socks_port: int
    http_tunnel_port: int
    active_circuits: int = Field(default=0, ge=0)
    excluded_nodes: int = Field(default=0, ge=0)
    newnym_cooldown_remaining_s: float = Field(default=0.0, ge=0)
    clearnet_fallback_enabled: bool = False
    detail: str | None = None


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


# ---------------------------------------------------------------- domain records


class BreachEventSummary(_WireModel):
    id: str = Field(min_length=1)
    source_provider: BreachSourceProvider
    external_key: str = Field(min_length=1)
    name: str = Field(min_length=1)
    title: str = Field(min_length=1)
    domain: str | None = None
    breach_date: date | None = None
    added_date: AwareDatetime
    pwn_count: int = Field(default=0, ge=0)
    data_classes: list[str] = Field(default_factory=list)
    is_verified: bool = False
    is_sensitive: bool = False
    raw_document_id: str | None = None

    @field_validator("domain")
    @classmethod
    def _normalize_domain(cls, value: str | None) -> str | None:
        if value is None:
            return None
        # HIBP reports a breach with no associated site as an empty domain
        return value.strip().lower() or None

    @field_validator("data_classes")
    @classmethod
    def _check_data_classes(cls, value: list[str]) -> list[str]:
        if any(not item.strip() for item in value):
            raise ValueError("data_classes must not contain blank entries")
        if len(set(value)) != len(value):
            raise ValueError("data_classes must not contain duplicates")
        return value


# ---------------------------------------------------------------- breach ingestion (PR-04)


class BreachLookupRequest(_WireModel):
    query: str = Field(min_length=3, max_length=320)
    bypass_cache: bool = False
    persist: bool = True
    providers: list[BreachSourceProvider] | None = None


class ProviderLookupStatus(_WireModel):
    provider: BreachSourceProvider
    status: ProviderLookupState
    breach_count: int = Field(default=0, ge=0)
    latency_ms: float = Field(default=0.0, ge=0)
    cached: bool = False
    detail: str | None = None


class BreachHit(_WireModel):
    source_provider: BreachSourceProvider
    external_key: str
    name: str
    title: str
    domain: str | None = None
    breach_date: str | None = None
    added_date: str | None = None
    pwn_count: int = Field(default=0, ge=0)
    description: str = ""
    data_classes: list[str] = Field(default_factory=list)
    is_verified: bool = False
    is_sensitive: bool = False
    finding_type: FindingType = FindingType.BREACH_EXPOSURE
    industry: str | None = None
    password_risk: str | None = None
    references: list[str] = Field(default_factory=list)
    evidence_document_id: str | None = None
    finding_id: str | None = None


class StealerExposure(_WireModel):
    date_compromised: str | None = None
    operating_system: str | None = None
    computer_name_redacted: str | None = None
    total_corporate_services: int = Field(default=0, ge=0)
    total_user_services: int = Field(default=0, ge=0)
    antiviruses: list[str] = Field(default_factory=list)


class BreachLookupResponse(_WireModel):
    query: str
    query_type: Literal["email", "domain"]
    breached: bool
    breach_count: int = Field(ge=0)
    stealer_count: int = Field(ge=0)
    risk_score: float = Field(ge=0.0, le=100.0)
    risk_label: RiskLabel
    risk_breakdown: dict[str, float] = Field(default_factory=dict)
    exposed_data_classes: list[str] = Field(default_factory=list)
    breaches: list[BreachHit] = Field(default_factory=list)
    stealers: list[StealerExposure] = Field(default_factory=list)
    providers: list[ProviderLookupStatus] = Field(default_factory=list)
    persisted: bool = False
    checked_at: AwareDatetime


class BreachListResponse(_WireModel):
    total: int = Field(ge=0)
    items: list[BreachEventSummary] = Field(default_factory=list)


class PwnedPasswordRequest(_WireModel):
    sha1_prefix: str | None = Field(default=None, pattern=r"^[0-9A-Fa-f]{5}$")
    sha1_suffix: str | None = Field(default=None, pattern=r"^[0-9A-Fa-f]{35}$")
    password: SecretStr | None = None

    @model_validator(mode="after")
    def _check_input_mode(self) -> Self:
        has_prefix = self.sha1_prefix is not None
        has_suffix = self.sha1_suffix is not None
        if has_prefix != has_suffix:
            raise ValueError("sha1_prefix and sha1_suffix must be provided together")
        has_hash = has_prefix and has_suffix
        has_password = self.password is not None and len(self.password.get_secret_value()) > 0
        if not has_hash and not has_password:
            raise ValueError("either sha1_prefix and sha1_suffix or password must be provided")
        return self


class PwnedPasswordResponse(_WireModel):
    pwned: bool
    count: int = Field(ge=0)
    checked_prefix: str = Field(pattern=r"^[0-9A-F]{5}$")


class CorpusImportRequest(_WireModel):
    file_path: str = Field(min_length=1)
    source_name: str = Field(min_length=1, max_length=120)
    format_hint: Literal["auto", "csv", "jsonl", "sql", "combo"] = "auto"
    use_llm_column_inference: bool = True
    dry_run: bool = False


class CorpusImportResponse(_WireModel):
    source_name: str
    detected_format: str
    rows_processed: int = Field(ge=0)
    entities_upserted: int = Field(ge=0)
    breach_accounts_upserted: int = Field(ge=0)
    findings_created: int = Field(ge=0)
    llm_assisted: bool = False
    dry_run: bool = False


class WatchlistItemSchema(_WireModel):
    id: str = Field(min_length=1)
    watch_type: WatchType
    value: str = Field(min_length=1, max_length=320)
    normalized_value: str | None = Field(default=None, min_length=1, max_length=320)
    description: str | None = Field(default=None, max_length=500)
    enabled: bool = True
    created_by: str | None = None
    created_at: AwareDatetime

    @model_validator(mode="after")
    def _normalize_value(self) -> Self:
        raw = self.value.strip()
        if not raw:
            raise ValueError("value must not be blank")
        if self.watch_type in {WatchType.EMAIL, WatchType.DOMAIN}:
            norm = raw.lower()
            if any(ch.isspace() for ch in norm):
                raise ValueError("value must not contain whitespace")
            if "." not in norm.rsplit("@", 1)[-1]:
                raise ValueError("value must name a domain")
            if self.watch_type is WatchType.EMAIL and norm.count("@") != 1:
                raise ValueError("an email value must contain exactly one @")
            if self.watch_type is WatchType.DOMAIN and "@" in norm:
                raise ValueError("a domain value must not contain @")
        elif self.watch_type is WatchType.IP:
            try:
                norm = ipaddress.ip_address(raw).compressed
            except ValueError as exc:
                raise ValueError("an ip value must be an IPv4 or IPv6 address") from exc
        else:
            norm = raw.lower()
        if self.normalized_value is not None and self.normalized_value != norm:
            raise ValueError("normalized_value must match normalized form of value")
        object.__setattr__(self, "value", raw)
        object.__setattr__(self, "normalized_value", norm)
        return self


class AuditLogEntrySchema(_WireModel):
    id: str = Field(min_length=1)
    actor_user_id: str | None = None
    actor_type: AuditActorType = AuditActorType.SYSTEM
    action: str = Field(min_length=3, max_length=100, pattern=r"^[a-z0-9_]+\.[a-z0-9_]+$")
    resource_type: str = Field(min_length=1, max_length=100)
    resource_id: str = Field(min_length=1, max_length=200)
    details_json: dict[str, Any] = Field(default_factory=dict)
    request_id: str | None = None
    created_at: AwareDatetime

    @model_validator(mode="after")
    def _check_actor_consistency(self) -> Self:
        if self.actor_type is AuditActorType.USER and not self.actor_user_id:
            raise ValueError("actor_user_id is required when actor_type is 'user'")
        if self.actor_type is not AuditActorType.USER and self.actor_user_id is not None:
            raise ValueError("actor_user_id must be null unless actor_type is 'user'")
        return self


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


class LLMRunRecordSchema(_WireModel):
    """One routed LLM call as persisted for cost and audit; it never carries prompt text."""

    id: str = Field(min_length=1)
    role: Role
    task_type: LLMTaskType
    provider: LLMProvider
    model: str = Field(min_length=1)
    effort: Effort
    prompt_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    response_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    estimated_cost_usd: float = Field(default=0.0, ge=0)
    latency_ms: float = Field(default=0.0, ge=0)
    attempts: int = Field(default=1, ge=0)
    fallback_depth: int = Field(default=0, ge=0)
    status: LLMRunStatus
    error_detail: str | None = None
    created_at: AwareDatetime

    @model_validator(mode="after")
    def _check_outcome(self) -> Self:
        if self.status is LLMRunStatus.SUCCEEDED:
            if self.error_detail is not None:
                raise ValueError("a succeeded run must not carry an error_detail")
            if self.attempts < 1:
                raise ValueError("a succeeded run must have attempts >= 1")
            if self.response_sha256 is None:
                raise ValueError("a succeeded run must carry response_sha256")
        else:
            if not (self.error_detail and self.error_detail.strip()):
                raise ValueError("a failed or budget_exceeded run must carry error_detail")
            if self.status is LLMRunStatus.FAILED and self.attempts < 1:
                raise ValueError("a failed run must have attempts >= 1")
            if self.status is LLMRunStatus.BUDGET_EXCEEDED and self.attempts != 0:
                raise ValueError("a budget_exceeded run must have attempts == 0")
        return self

    @classmethod
    def from_response(
        cls,
        *,
        record_id: str,
        task_type: LLMTaskType,
        response: LLMResponse,
        response_sha256: str,
        created_at: datetime,
    ) -> LLMRunRecordSchema:
        return cls(
            id=record_id,
            task_type=task_type,
            role=response.role,
            provider=LLMProvider(response.provider),
            model=response.model,
            effort=response.effort,
            prompt_sha256=response.prompt_sha256,
            response_sha256=response_sha256,
            prompt_tokens=response.prompt_tokens,
            completion_tokens=response.completion_tokens,
            estimated_cost_usd=response.estimated_cost_usd,
            latency_ms=response.latency_ms,
            attempts=response.attempts,
            fallback_depth=response.fallback_depth,
            status=LLMRunStatus.SUCCEEDED,
            error_detail=None,
            created_at=created_at,
        )


__all__ = [
    "DETERMINISTIC_SEED",
    "AlertRuleType",
    "AuditActorType",
    "AuditLogEntrySchema",
    "BreachEventSummary",
    "BreachFindingRecord",
    "BreachHit",
    "BreachListResponse",
    "BreachLookupRequest",
    "BreachLookupResponse",
    "BreachSourceProvider",
    "CandidateStatus",
    "ChatMessage",
    "CorpusImportRequest",
    "CorpusImportResponse",
    "CrawlJobStatus",
    "DependencyCheck",
    "Effort",
    "EntityType",
    "EvidenceSpan",
    "FindingStatus",
    "FindingType",
    "HealthLiveResponse",
    "HealthReadyResponse",
    "LLMProvider",
    "LLMProvidersResponse",
    "LLMRequest",
    "LLMResponse",
    "LLMRunRecordSchema",
    "LLMRunStatus",
    "LLMTaskType",
    "NetworkTier",
    "NotificationChannel",
    "NotificationStatus",
    "ProviderLookupState",
    "ProviderLookupStatus",
    "ProviderSummary",
    "PwnedPasswordRequest",
    "PwnedPasswordResponse",
    "RiskLabel",
    "Role",
    "SamplingPolicy",
    "SchemaStatusResponse",
    "Severity",
    "SourceType",
    "StealerExposure",
    "SystemStatusResponse",
    "TorHealthStatus",
    "UserRole",
    "WatchType",
    "WatchlistItemSchema",
    "sampling_policy",
]
