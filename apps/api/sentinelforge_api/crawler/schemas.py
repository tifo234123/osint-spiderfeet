"""Strict Pydantic v2 request and response models for sources and crawl jobs."""

from __future__ import annotations

from typing import Self
from urllib.parse import urlsplit

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator
from sentinelforge_shared.schemas import CrawlJobStatus, NetworkTier, SourceType
from sentinelforge_shared.tor import is_onion


def _validate_http_url(url: str, *, require_onion: bool) -> None:
    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise ValueError("canonical_url_or_handle must be a valid http or https URL") from exc
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if scheme not in {"http", "https"} or not hostname:
        raise ValueError("canonical_url_or_handle must be a valid http or https URL")
    onion = hostname.endswith(".onion") and len(hostname) > len(".onion") and is_onion(hostname)
    if require_onion and not onion:
        raise ValueError("tor_onion sources require an http or https .onion URL")
    if not require_onion and (is_onion(hostname) or hostname.endswith(".onion")):
        raise ValueError("clearnet sources must not use a .onion URL")


class _CrawlerModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SourceCreateRequest(_CrawlerModel):
    """Request payload for registering a crawlable intelligence source."""

    name: str = Field(min_length=1, max_length=200)
    source_type: SourceType
    network_tier: NetworkTier
    canonical_url_or_handle: str = Field(min_length=1, max_length=2048)
    politeness_delay_seconds: int = Field(default=5, ge=1, le=86400)
    max_circuits_per_source: int = Field(default=3, ge=0, le=8)
    clearnet_fallback_allowed: bool = False
    tor_circuit_isolation_required: bool = True
    composite_score: float = Field(default=0.75, ge=0.5, le=1.0)
    enabled: bool = True

    @field_validator("name")
    @classmethod
    def _check_name(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("name must not be blank")
        return stripped

    @field_validator("canonical_url_or_handle")
    @classmethod
    def _check_canonical(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("canonical_url_or_handle must not be blank")
        if any(ch.isspace() for ch in stripped):
            raise ValueError("canonical_url_or_handle must not contain whitespace")
        return stripped

    @model_validator(mode="after")
    def _check_network_policy(self) -> Self:
        if self.network_tier is NetworkTier.TOR_ONION:
            _validate_http_url(self.canonical_url_or_handle, require_onion=True)
            if self.clearnet_fallback_allowed:
                raise ValueError("tor_onion sources must set clearnet_fallback_allowed=False")
            if not self.tor_circuit_isolation_required:
                raise ValueError("tor_onion sources must set tor_circuit_isolation_required=True")
            if self.max_circuits_per_source < 1:
                raise ValueError("tor_onion sources require max_circuits_per_source >= 1")
        elif self.network_tier is NetworkTier.CLEARNET:
            _validate_http_url(self.canonical_url_or_handle, require_onion=False)
        elif self.network_tier in {NetworkTier.TELEGRAM_MTPROTO, NetworkTier.LOCAL}:
            if self.clearnet_fallback_allowed:
                raise ValueError(
                    f"{self.network_tier.value} sources must set clearnet_fallback_allowed=False"
                )
            if "max_circuits_per_source" in self.model_fields_set:
                if self.max_circuits_per_source != 0:
                    raise ValueError(
                        f"{self.network_tier.value} sources require max_circuits_per_source == 0"
                    )
            elif self.max_circuits_per_source != 0:
                object.__setattr__(self, "max_circuits_per_source", 0)
        return self


class SourceResponse(_CrawlerModel):
    """Serialized view of a registered intelligence source."""

    id: str
    name: str
    source_type: SourceType
    network_tier: NetworkTier
    canonical_url_or_handle: str
    politeness_delay_seconds: int
    max_circuits_per_source: int
    clearnet_fallback_allowed: bool
    tor_circuit_isolation_required: bool
    composite_score: float
    enabled: bool
    last_crawled_at: AwareDatetime | None = None
    created_at: AwareDatetime


class SourceListResponse(_CrawlerModel):
    total: int = Field(ge=0)
    items: list[SourceResponse] = Field(default_factory=list)


class CrawlJobCreateRequest(_CrawlerModel):
    """Request payload for enqueueing a crawl job against a registered source."""

    source_id: str = Field(min_length=1)
    max_pages: int = Field(default=25, ge=1, le=500)
    max_bytes: int = Field(default=5_242_880, ge=1024, le=104_857_600)
    max_depth: int = Field(default=2, ge=0, le=5)


class CrawlJobResponse(_CrawlerModel):
    """Serialized view of a crawl job."""

    id: str
    source_id: str
    status: CrawlJobStatus
    tor_circuit_id: str | None = None
    pages_fetched: int = Field(default=0, ge=0)
    bytes_archived: int = Field(default=0, ge=0)
    error_detail: str | None = None
    started_at: AwareDatetime | None = None
    finished_at: AwareDatetime | None = None
    created_at: AwareDatetime


class CrawlJobListResponse(_CrawlerModel):
    total: int = Field(ge=0)
    items: list[CrawlJobResponse] = Field(default_factory=list)


__all__ = [
    "CrawlJobCreateRequest",
    "CrawlJobListResponse",
    "CrawlJobResponse",
    "SourceCreateRequest",
    "SourceListResponse",
    "SourceResponse",
]
