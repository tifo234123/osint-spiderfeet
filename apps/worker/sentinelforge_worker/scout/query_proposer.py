"""LLM-proposed discovery queries, every one checked against the tenant's watchlist.

The model only suggests search strings. A query reaches a search engine only if it names
at least one of the tenant's own watch terms, so a manipulated or drifting model cannot
point discovery at anything the tenant does not monitor.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal

import structlog
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sentinelforge_shared.llm_router import (
    LLMBudgetExceeded,
    LLMProviderUnavailable,
    LLMRouter,
    LLMRouterError,
    _prompt_digest,
    _with_schema_instruction,
)
from sentinelforge_shared.schemas import (
    ChatMessage,
    Effort,
    LLMProvider,
    LLMRequest,
    LLMRunStatus,
    LLMTaskType,
    Role,
)

from ..crawler.dedup import redact_secrets

log = structlog.get_logger(__name__)

MAX_QUERY_CHARS: Final = 1024
MAX_RATIONALE_CHARS: Final = 2000
ERROR_DETAIL_MAX_CHARS: Final = 2000
DEFAULT_MAX_QUERIES: Final = 10
MAX_PROMPT_WATCH_TERMS: Final = 50
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]+")

PROPOSAL_SCHEMA: Final[dict[str, Any]] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["queries"],
    "properties": {
        "queries": {
            "type": "array",
            "maxItems": 20,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["query", "watch_terms_used", "rationale"],
                "properties": {
                    "query": {"type": "string", "minLength": 1, "maxLength": MAX_QUERY_CHARS},
                    "watch_terms_used": {
                        "type": "array",
                        "items": {"type": "string", "minLength": 1},
                    },
                    "rationale": {"type": "string", "maxLength": MAX_RATIONALE_CHARS},
                },
            },
        }
    },
}

_SYSTEM_PROMPT: Final = (
    "You help a defensive security team find where data belonging to their own "
    "organisation may have leaked. Given the organisation's watch terms, propose short "
    "search queries for an onion-service search index that would surface paste sites, "
    "leak forums or breach announcements mentioning those terms. Every query must "
    "contain at least one watch term verbatim. Never propose queries about unrelated "
    "targets, illegal goods or services."
)


class ProposedQuery(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    query: str = Field(min_length=1, max_length=MAX_QUERY_CHARS)
    watch_terms_used: list[str] = Field(default_factory=list)
    rationale: str = ""


class QueryProposalResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    queries: list[ProposedQuery]


@dataclass(frozen=True, slots=True)
class LLMRunAudit:
    """One routed call shaped for ``llm_runs``; it carries digests, never prompt text."""

    role: Role
    task_type: LLMTaskType
    provider: LLMProvider
    model: str
    effort: Effort
    prompt_sha256: str
    response_sha256: str | None
    prompt_tokens: int
    completion_tokens: int
    estimated_cost_usd: float
    latency_ms: float
    attempts: int
    fallback_depth: int
    status: LLMRunStatus
    error_detail: str | None


@dataclass(frozen=True, slots=True)
class QueryProposalResult:
    queries: list[ProposedQuery]
    llm_run: LLMRunAudit | None
    source: Literal["llm", "fallback", "none"] = "llm"

    @property
    def from_llm(self) -> bool:
        return self.source == "llm"


def clean_watch_terms(watch_terms: Sequence[str]) -> list[str]:
    terms: dict[str, str] = {}
    for raw in watch_terms:
        term = _clean_text(str(raw))
        if term:
            terms.setdefault(term.casefold(), term)
    return list(terms.values())


def validate_queries(
    proposed: Sequence[ProposedQuery], watch_terms: Sequence[str], *, max_queries: int
) -> list[ProposedQuery]:
    """Keeps only on-scope queries; ``watch_terms_used`` is recomputed, not trusted."""
    terms = clean_watch_terms(watch_terms)
    accepted: list[ProposedQuery] = []
    seen: set[str] = set()
    for item in proposed:
        query = _clean_text(item.query)[:MAX_QUERY_CHARS].strip()
        folded = query.casefold()
        used = [term for term in terms if term.casefold() in folded]
        if not query or not used or folded in seen:
            continue
        seen.add(folded)
        accepted.append(
            ProposedQuery(
                query=query,
                watch_terms_used=used,
                rationale=redact_secrets(_clean_text(item.rationale))[:MAX_RATIONALE_CHARS],
            )
        )
        if len(accepted) >= max_queries:
            break
    return accepted


def fallback_queries(
    watch_terms: Sequence[str], *, max_queries: int = DEFAULT_MAX_QUERIES
) -> list[ProposedQuery]:
    proposed: list[ProposedQuery] = []
    for term in clean_watch_terms(watch_terms):
        bare = term.replace('"', "").strip()
        if bare:
            proposed.append(
                ProposedQuery(
                    query=f'"{bare}" leak OR breach',
                    watch_terms_used=[bare],
                    rationale="Deterministic watch-term query",
                )
            )
    return validate_queries(proposed, watch_terms, max_queries=max_queries)


async def propose_queries(
    router: LLMRouter,
    watch_terms: Sequence[str],
    *,
    max_queries: int = DEFAULT_MAX_QUERIES,
) -> QueryProposalResult:
    """Never raises a router error: an unusable model falls back to deterministic queries."""
    terms = clean_watch_terms(watch_terms)
    if not terms:
        return QueryProposalResult(queries=[], llm_run=None, source="none")
    request = LLMRequest(
        task_type=LLMTaskType.DISCOVERY,
        role=Role.SCOUT,
        messages=[
            ChatMessage(role="system", content=_SYSTEM_PROMPT),
            ChatMessage(
                role="user",
                content=json.dumps(
                    {"watch_terms": terms[:MAX_PROMPT_WATCH_TERMS], "max_queries": max_queries},
                    ensure_ascii=False,
                ),
            ),
        ],
        response_schema=PROPOSAL_SCHEMA,
        max_tokens=2048,
    )
    try:
        response = await router.complete(request)
    except LLMProviderUnavailable:
        log.info("scout_queries_fallback", reason="llm_unconfigured")
        return _fallback(terms, max_queries, None)
    except LLMRouterError as exc:
        log.warning("scout_queries_fallback", reason=type(exc).__name__)
        return _fallback(terms, max_queries, _failure_audit(router, request, exc))

    audit = LLMRunAudit(
        role=Role.SCOUT,
        task_type=LLMTaskType.DISCOVERY,
        provider=LLMProvider(response.provider),
        model=response.model,
        effort=response.effort,
        prompt_sha256=response.prompt_sha256,
        response_sha256=hashlib.sha256(response.content.encode("utf-8")).hexdigest(),
        prompt_tokens=response.prompt_tokens,
        completion_tokens=response.completion_tokens,
        estimated_cost_usd=response.estimated_cost_usd,
        latency_ms=response.latency_ms,
        attempts=response.attempts,
        fallback_depth=response.fallback_depth,
        status=LLMRunStatus.SUCCEEDED,
        error_detail=None,
    )
    try:
        parsed = QueryProposalResponse.model_validate(response.parsed_json or {})
    except ValidationError:
        log.warning("scout_queries_fallback", reason="proposal_invalid")
        return _fallback(terms, max_queries, audit)
    queries = validate_queries(parsed.queries, terms, max_queries=max_queries)
    log.info("scout_queries_proposed", proposed=len(parsed.queries), accepted=len(queries))
    if not queries:
        return _fallback(terms, max_queries, audit)
    return QueryProposalResult(queries=queries, llm_run=audit, source="llm")


def _fallback(
    terms: Sequence[str], max_queries: int, audit: LLMRunAudit | None
) -> QueryProposalResult:
    return QueryProposalResult(
        queries=fallback_queries(terms, max_queries=max_queries), llm_run=audit, source="fallback"
    )


def _failure_audit(
    router: LLMRouter, request: LLMRequest, exc: LLMRouterError
) -> LLMRunAudit | None:
    """None when no provider and model can be named: ``llm_runs`` requires both."""
    settings = router.settings
    binding = settings.role_binding(Role.SCOUT)
    provider, model = binding.provider, binding.model
    if provider is None or not model:
        provider, model = next(
            (
                (p, settings.fallback_model_for(p))
                for p in settings.fallback_chain
                if settings.fallback_model_for(p)
            ),
            (None, ""),
        )
    if provider is None or not model:
        return None
    budget = isinstance(exc, LLMBudgetExceeded)
    prompt_sha256 = _prompt_digest(
        _with_schema_instruction(request.messages, request.response_schema)
    )
    return LLMRunAudit(
        role=Role.SCOUT,
        task_type=LLMTaskType.DISCOVERY,
        provider=provider,
        model=model,
        effort=binding.effort,
        prompt_sha256=prompt_sha256,
        response_sha256=None,
        prompt_tokens=0,
        completion_tokens=0,
        estimated_cost_usd=0.0,
        latency_ms=0.0,
        attempts=0 if budget else 1,
        fallback_depth=0,
        status=LLMRunStatus.BUDGET_EXCEEDED if budget else LLMRunStatus.FAILED,
        error_detail=sanitize_error_detail(f"{type(exc).__name__}: {exc}"),
    )


def sanitize_error_detail(detail: str) -> str:
    """Fits ``ck_llm_runs_error_detail_length`` and keeps credentials out of the row."""
    text = " ".join(_CONTROL.sub(" ", redact_secrets(detail)).split())
    return text[:ERROR_DETAIL_MAX_CHARS] or "llm call failed"


def _clean_text(value: str) -> str:
    return " ".join(_CONTROL.sub(" ", value).split())


__all__ = [
    "DEFAULT_MAX_QUERIES",
    "MAX_QUERY_CHARS",
    "PROPOSAL_SCHEMA",
    "LLMRunAudit",
    "ProposedQuery",
    "QueryProposalResponse",
    "QueryProposalResult",
    "clean_watch_terms",
    "fallback_queries",
    "propose_queries",
    "sanitize_error_detail",
    "validate_queries",
]
