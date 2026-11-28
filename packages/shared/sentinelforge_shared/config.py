"""Environment-backed settings: the only reader of ``.env`` in the platform.

Model ids are opaque strings that live in the environment, never here, so every model
field defaults to ``""``. A missing credential is not an error (the stack must boot
without LLM keys); an unknown provider id or effort value is, so typos fail at startup.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Final, Self

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .schemas import Effort, LLMProvider, LLMProvidersResponse, ProviderSummary, Role

DEFAULT_NVIDIA_API_BASE_URL: Final = "https://integrate.api.nvidia.com/v1"
DEFAULT_ANTHROPIC_API_BASE_URL: Final = "https://api.anthropic.com/v1"
DEFAULT_GEMINI_API_BASE_URL: Final = "https://generativelanguage.googleapis.com/v1beta"

_SECRET_FIELDS: Final = (
    "postgres_password",
    "minio_root_password",
    "anthropic_api_key",
    "nvidia_api_key",
    "gemini_api_key",
    "tor_control_password",
    "hibp_api_key",
    "password_hmac_key",
)
_PROVIDER_IDS: Final = frozenset(p.value for p in LLMProvider)
_EFFORT_IDS: Final = frozenset(e.value for e in Effort)
_PROVIDER_FIELDS: Final = tuple(f"llm_{role.value}_provider" for role in Role)
_EFFORT_FIELDS: Final = tuple(f"llm_{role.value}_effort" for role in Role)
_MODEL_FIELDS: Final = (
    *(f"llm_{role.value}_model" for role in Role),
    *(f"llm_fallback_{provider.value}_model" for provider in LLMProvider),
)


@dataclass(frozen=True, slots=True)
class RoleBinding:
    role: Role
    provider: LLMProvider | None
    model: str
    effort: Effort

    @property
    def is_bound(self) -> bool:
        return self.provider is not None and bool(self.model)


class SharedSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=None,
        case_sensitive=False,
        extra="ignore",
        validate_default=True,
    )

    # runtime
    app_env: str = "development"
    app_version: str = "0.0.0"
    log_level: str = "INFO"
    api_port: int = Field(default=8000, ge=1, le=65535)
    web_port: int = Field(default=3000, ge=1, le=65535)
    cors_origins: str = "http://localhost:3000"

    # datastores; DSNs embed credentials, so they stay out of repr
    postgres_user: str = ""
    postgres_password: SecretStr | None = None
    postgres_db: str = ""
    postgres_port: int = Field(default=5432, ge=1, le=65535)
    database_url: str = Field(default="", repr=False)
    redis_url: str = Field(default="", repr=False)
    celery_broker_url: str = Field(default="", repr=False)
    celery_result_backend: str = Field(default="", repr=False)
    minio_root_user: str = ""
    minio_root_password: SecretStr | None = None
    minio_endpoint: str = ""
    minio_secure: bool = False
    minio_bucket_evidence: str = "sentinelforge-evidence"
    minio_bucket_warc: str = "sentinelforge-warc"
    minio_bucket_screenshots: str = "sentinelforge-screenshots"
    minio_bucket_reports: str = "sentinelforge-reports"

    # LLM provider credentials
    anthropic_api_key: SecretStr | None = None
    nvidia_api_key: SecretStr | None = None
    gemini_api_key: SecretStr | None = None
    anthropic_api_base_url: str = DEFAULT_ANTHROPIC_API_BASE_URL
    nvidia_api_base_url: str = DEFAULT_NVIDIA_API_BASE_URL
    gemini_api_base_url: str = DEFAULT_GEMINI_API_BASE_URL

    # LLM role roster
    llm_architect_provider: str = ""
    llm_architect_model: str = ""
    llm_architect_effort: str = "medium"
    llm_scout_provider: str = ""
    llm_scout_model: str = ""
    llm_scout_effort: str = "medium"
    llm_implementer_core_provider: str = ""
    llm_implementer_core_model: str = ""
    llm_implementer_core_effort: str = "medium"
    llm_implementer_surface_provider: str = ""
    llm_implementer_surface_model: str = ""
    llm_implementer_surface_effort: str = "medium"
    llm_corpus_analyst_provider: str = ""
    llm_corpus_analyst_model: str = ""
    llm_corpus_analyst_effort: str = "medium"
    llm_verifier_provider: str = ""
    llm_verifier_model: str = ""
    llm_verifier_effort: str = "medium"
    llm_reviewer_provider: str = ""
    llm_reviewer_model: str = ""
    llm_reviewer_effort: str = "medium"
    llm_redteamer_provider: str = ""
    llm_redteamer_model: str = ""
    llm_redteamer_effort: str = "medium"

    # Model used on a provider reached through the fallback chain rather than a role binding
    llm_fallback_anthropic_model: str = ""
    llm_fallback_nvidia_model: str = ""
    llm_fallback_gemini_model: str = ""

    llm_fallback_chain: str = "anthropic,nvidia,gemini"
    llm_monthly_cost_cap_usd: float = Field(default=0.0, ge=0)
    llm_request_timeout_seconds: float = Field(default=120.0, gt=0)
    llm_max_retries: int = Field(default=3, ge=0, le=10)

    # tor
    tor_enabled: bool = True
    tor_host: str = "tor"
    tor_socks_port: int = Field(default=9050, ge=1, le=65535)
    tor_control_port: int = Field(default=9051, ge=1, le=65535)
    tor_http_tunnel_port: int = Field(default=8118, ge=1, le=65535)
    tor_control_password: SecretStr | None = None
    tor_max_circuits_per_source: int = Field(default=3, ge=1)
    tor_circuit_cooldown_seconds: int = Field(default=60, ge=0)

    # breach ingestion
    hibp_api_key: SecretStr | None = None
    hibp_user_agent: str = "SentinelForge/0.1 (defensive-security-monitor)"
    hibp_rate_limit_seconds: float = Field(default=1.6, ge=0.0)
    breach_cache_ttl_seconds: int = Field(default=900, ge=0)
    breach_lookup_timeout_seconds: float = Field(default=12.0, gt=0)
    password_hmac_key: SecretStr | None = None
    corpus_import_allowed_roots: str = "/tmp/sentinelforge-imports"  # noqa: S108

    # source discovery
    scout_max_candidates_per_run: int = Field(default=50, ge=1, le=200)
    scout_max_query_results: int = Field(default=50, ge=1, le=200)
    scout_link_graph_max_depth: int = Field(default=2, ge=1, le=2)
    scout_link_graph_max_pages_per_seed: int = Field(default=20, ge=1, le=100)
    scout_freshness_half_life_days: int = Field(default=14, ge=1, le=365)

    # document parsing
    parser_chunk_max_chars: int = Field(default=12_000, ge=500, le=100_000)
    parser_chunk_overlap_chars: int = Field(default=500, ge=0, le=5_000)
    parser_max_chunks_per_doc: int = Field(default=32, ge=1, le=200)
    parser_min_confidence: float = Field(default=0.25, ge=0.0, le=1.0)

    @field_validator(*_SECRET_FIELDS, mode="before")
    @classmethod
    def _blank_secret_is_unset(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            return None
        if isinstance(value, SecretStr) and not value.get_secret_value().strip():
            return None
        return value

    @field_validator("log_level")
    @classmethod
    def _check_log_level(cls, value: str) -> str:
        level = value.strip().upper()
        if level not in {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"}:
            raise ValueError(f"unknown log level {value!r}")
        return level

    @field_validator(*_PROVIDER_FIELDS)
    @classmethod
    def _check_provider(cls, value: str) -> str:
        provider = value.strip().lower()
        if provider and provider not in _PROVIDER_IDS:
            raise ValueError(f"unknown LLM provider {value!r}; expected one of {_provider_ids()}")
        return provider

    @field_validator(*_EFFORT_FIELDS)
    @classmethod
    def _check_effort(cls, value: str) -> str:
        effort = value.strip().lower()
        if effort not in _EFFORT_IDS:
            raise ValueError(f"unknown effort {value!r}; expected one of low, medium, high")
        return effort

    @field_validator(*_MODEL_FIELDS)
    @classmethod
    def _strip_model(cls, value: str) -> str:
        return value.strip()

    @field_validator("llm_fallback_chain")
    @classmethod
    def _check_fallback_chain(cls, value: str) -> str:
        chain: list[str] = []
        for raw in value.split(","):
            provider = raw.strip().lower()
            if not provider:
                continue
            if provider not in _PROVIDER_IDS:
                raise ValueError(
                    f"unknown provider {raw.strip()!r} in LLM_FALLBACK_CHAIN; "
                    f"expected one of {_provider_ids()}"
                )
            if provider not in chain:
                chain.append(provider)
        return ",".join(chain)

    @model_validator(mode="after")
    def _check_parser_chunking(self) -> Self:
        # An overlap as wide as the chunk would stop the chunker from advancing.
        if self.parser_chunk_overlap_chars >= self.parser_chunk_max_chars:
            raise ValueError("PARSER_CHUNK_OVERLAP_CHARS must be less than PARSER_CHUNK_MAX_CHARS")
        return self

    @property
    def fallback_chain(self) -> list[LLMProvider]:
        return [LLMProvider(p) for p in self.llm_fallback_chain.split(",") if p]

    @property
    def minio_buckets(self) -> tuple[str, ...]:
        return (
            self.minio_bucket_evidence,
            self.minio_bucket_warc,
            self.minio_bucket_screenshots,
            self.minio_bucket_reports,
        )

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def corpus_import_allowed_root_list(self) -> list[str]:
        return [
            root.strip() for root in self.corpus_import_allowed_roots.split(",") if root.strip()
        ]

    def role_binding(self, role: Role | str) -> RoleBinding:
        role = Role(role)
        provider = str(getattr(self, f"llm_{role.value}_provider"))
        return RoleBinding(
            role=role,
            provider=LLMProvider(provider) if provider else None,
            model=str(getattr(self, f"llm_{role.value}_model")),
            effort=Effort(str(getattr(self, f"llm_{role.value}_effort"))),
        )

    def role_bindings(self) -> list[RoleBinding]:
        return [self.role_binding(role) for role in Role]

    def api_key_for(self, provider: LLMProvider | str) -> SecretStr | None:
        key: SecretStr | None = getattr(self, f"{LLMProvider(provider).value}_api_key")
        return key

    def base_url_for(self, provider: LLMProvider | str) -> str:
        return str(getattr(self, f"{LLMProvider(provider).value}_api_base_url")).rstrip("/")

    def fallback_model_for(self, provider: LLMProvider | str) -> str:
        return str(getattr(self, f"llm_fallback_{LLMProvider(provider).value}_model"))

    def is_provider_configured(self, provider: LLMProvider | str) -> bool:
        return self.api_key_for(provider) is not None

    def provider_summaries(self) -> list[ProviderSummary]:
        """Public metadata per provider: never a credential, only whether one is set."""
        ordered = [*self.fallback_chain, *(p for p in LLMProvider if p not in self.fallback_chain)]
        bindings = self.role_bindings()
        summaries: list[ProviderSummary] = []
        for provider in ordered:
            roles = [b.role.value for b in bindings if b.provider is provider]
            models: list[str] = []
            for binding in bindings:
                if binding.provider is provider and binding.model and binding.model not in models:
                    models.append(binding.model)
            fallback_model = self.fallback_model_for(provider)
            if fallback_model and fallback_model not in models:
                models.append(fallback_model)
            summaries.append(
                ProviderSummary(
                    provider=provider.value,
                    configured=self.is_provider_configured(provider),
                    roles=roles,
                    models=models,
                )
            )
        return summaries

    def llm_providers_response(self) -> LLMProvidersResponse:
        return LLMProvidersResponse(
            fallback_chain=[p.value for p in self.fallback_chain],
            monthly_cost_cap_usd=self.llm_monthly_cost_cap_usd,
            providers=self.provider_summaries(),
        )


def _provider_ids() -> str:
    return ", ".join(p.value for p in LLMProvider)


@lru_cache(maxsize=1)
def get_settings() -> SharedSettings:
    """Process-wide settings, read once. Tests construct ``SharedSettings`` directly."""
    return SharedSettings()


__all__ = [
    "DEFAULT_ANTHROPIC_API_BASE_URL",
    "DEFAULT_GEMINI_API_BASE_URL",
    "DEFAULT_NVIDIA_API_BASE_URL",
    "RoleBinding",
    "SharedSettings",
    "get_settings",
]
