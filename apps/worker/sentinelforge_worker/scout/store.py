"""Scout persistence: watch terms and approved onion sources in, llm_runs and candidates out.

A candidate row an analyst has decided on (approved, rejected, quarantined) is never
rewritten by discovery: the upsert's ``WHERE`` leaves it untouched and its id is read
back instead. A candidate already in the review queue is not demoted by a lower score.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, Final, Protocol

from sentinelforge_shared.schemas import CandidateStatus, NetworkTier

from ..crawler.state import asyncpg_dsn
from .query_proposer import LLMRunAudit, sanitize_error_detail
from .scorer import ADMISSION_THRESHOLD, ScoredCandidate

REASONING_MAX_CHARS: Final = 8000
DISCOVERY_QUERY_MAX_CHARS: Final = 1024
CANONICAL_MAX_CHARS: Final = 2048
MODEL_MAX_CHARS: Final = 256

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")
_OPEN_STATUSES: Final = frozenset({CandidateStatus.DISCOVERED, CandidateStatus.PENDING_REVIEW})


class ScoutStore(Protocol):
    async def load_watch_terms(self, tenant_id: str) -> list[str]: ...

    async def load_approved_onion_sources(self, tenant_id: str) -> list[tuple[str, str]]:
        """``(source_id, canonical_url_or_handle)`` of every enabled ``tor_onion`` source."""
        ...

    async def record_llm_run(self, tenant_id: str, audit: LLMRunAudit) -> str: ...

    async def upsert_candidate(self, tenant_id: str, candidate: ScoredCandidate) -> str: ...

    async def close(self) -> None: ...


def _tenant_uuid(tenant_id: str) -> uuid.UUID:
    try:
        return uuid.UUID(tenant_id)
    except (ValueError, AttributeError, TypeError) as exc:
        raise ValueError("tenant_id must be a UUID") from exc


def _optional_uuid(value: str | None) -> uuid.UUID | None:
    if value is None:
        return None
    try:
        return uuid.UUID(value)
    except (ValueError, AttributeError, TypeError) as exc:
        raise ValueError("llm_run_id must be a UUID") from exc


def _text(value: str, limit: int) -> str:
    return " ".join(_CONTROL.sub(" ", value).split())[:limit]


@dataclass(frozen=True, slots=True)
class CandidateRow:
    """The columns discovery writes, already fitted to every ``source_candidates`` CHECK."""

    source_type: str
    network_tier: str
    canonical_url_or_handle: str
    discovered_via: str
    discovery_query: str | None
    reasoning: str
    watch_term_hit_rate: float
    freshness_score: float
    link_centrality_score: float
    composite_score: float
    status: str
    tor_circuit_isolation_required: bool
    evidence_doc_ids: list[str]
    llm_run_id: str | None
    auto_scrape_eligible: bool = False
    admission_threshold: float = ADMISSION_THRESHOLD

    @classmethod
    def from_scored(cls, scored: ScoredCandidate) -> CandidateRow:
        candidate = scored.candidate
        canonical = candidate.canonical_url_or_handle.strip()
        if not canonical or any(ch.isspace() for ch in canonical):
            raise ValueError("canonical_url_or_handle must be non-empty without whitespace")
        if len(canonical) > CANONICAL_MAX_CHARS:
            raise ValueError("canonical_url_or_handle is longer than 2048 characters")
        if scored.status not in _OPEN_STATUSES:
            raise ValueError("discovery writes only discovered or pending_review candidates")
        query = _text(candidate.discovery_query or "", DISCOVERY_QUERY_MAX_CHARS) or None
        if candidate.discovered_via == "query" and query is None:
            raise ValueError("a query-discovered candidate needs its discovery_query")
        reasoning = _text(candidate.reasoning, REASONING_MAX_CHARS) or "Discovered by scout"
        score = scored.score
        return cls(
            source_type=candidate.source_type.value,
            network_tier=candidate.network_tier.value,
            canonical_url_or_handle=canonical,
            discovered_via=candidate.discovered_via,
            discovery_query=query,
            reasoning=reasoning,
            watch_term_hit_rate=score.watch_term_hit_rate,
            freshness_score=score.freshness_score,
            link_centrality_score=score.link_centrality_score,
            composite_score=score.composite_score,
            status=scored.status.value,
            tor_circuit_isolation_required=candidate.network_tier is NetworkTier.TOR_ONION,
            evidence_doc_ids=list(
                dict.fromkeys(d for d in candidate.evidence_doc_ids if _UUID.fullmatch(d))
            ),
            llm_run_id=scored.llm_run_id,
        )


@dataclass(frozen=True, slots=True)
class LLMRunRow:
    role: str
    task_type: str
    provider: str
    model: str
    effort: str
    prompt_sha256: str
    response_sha256: str | None
    prompt_tokens: int
    completion_tokens: int
    estimated_cost_usd: float
    latency_ms: float
    attempts: int
    fallback_depth: int
    status: str
    error_detail: str | None

    @classmethod
    def from_audit(cls, audit: LLMRunAudit) -> LLMRunRow:
        """Fits the ``ck_llm_runs_*`` constraints, including the status consistency rule."""
        model = audit.model.strip()
        if not model or len(model) > MODEL_MAX_CHARS:
            raise ValueError("model must be 1-256 characters")
        succeeded = audit.status.value == "succeeded"
        if succeeded and audit.response_sha256 is None:
            raise ValueError("a succeeded run must carry response_sha256")
        error = None if succeeded else sanitize_error_detail(audit.error_detail or "")
        return cls(
            role=audit.role.value,
            task_type=audit.task_type.value,
            provider=audit.provider.value,
            model=model,
            effort=audit.effort.value,
            prompt_sha256=audit.prompt_sha256,
            response_sha256=audit.response_sha256,
            prompt_tokens=max(0, audit.prompt_tokens),
            completion_tokens=max(0, audit.completion_tokens),
            estimated_cost_usd=max(0.0, audit.estimated_cost_usd),
            latency_ms=max(0.0, audit.latency_ms),
            attempts=max(1 if succeeded else 0, audit.attempts),
            fallback_depth=max(0, audit.fallback_depth),
            status=audit.status.value,
            error_detail=error,
        )


_LOAD_WATCH_TERMS: Final = """
SELECT normalized_value
  FROM watchlist
 WHERE tenant_id = $1 AND enabled
 ORDER BY created_at, normalized_value
"""

_LOAD_ONION_SOURCES: Final = """
SELECT id::text AS id, canonical_url_or_handle
  FROM sources
 WHERE tenant_id = $1 AND enabled AND network_tier = 'tor_onion'
 ORDER BY created_at, id
"""

_INSERT_LLM_RUN: Final = """
INSERT INTO llm_runs (
  tenant_id, role, task_type, provider, model, effort, prompt_sha256, response_sha256,
  prompt_tokens, completion_tokens, estimated_cost_usd, latency_ms, attempts,
  fallback_depth, status, error_detail
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
RETURNING id::text AS id
"""

# auto_scrape_eligible and admission_threshold are written as literals, never as
# parameters, and are absent from the update: discovery cannot make a source scrapable.
_UPSERT_CANDIDATE: Final = """
INSERT INTO source_candidates (
  tenant_id, source_type, network_tier, canonical_url_or_handle, discovered_via,
  discovery_query, reasoning, watch_term_hit_rate, freshness_score, link_centrality_score,
  composite_score, admission_threshold, auto_scrape_eligible, status,
  tor_circuit_isolation_required, evidence_doc_ids, llm_run_id
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 0.5, FALSE, $12, $13, $14::jsonb, $15)
ON CONFLICT (tenant_id, canonical_url_or_handle) DO UPDATE SET
  reasoning = EXCLUDED.reasoning,
  watch_term_hit_rate = EXCLUDED.watch_term_hit_rate,
  freshness_score = EXCLUDED.freshness_score,
  link_centrality_score = EXCLUDED.link_centrality_score,
  composite_score = EXCLUDED.composite_score,
  evidence_doc_ids = EXCLUDED.evidence_doc_ids,
  llm_run_id = COALESCE(EXCLUDED.llm_run_id, source_candidates.llm_run_id),
  status = CASE WHEN source_candidates.status = 'pending_review'
                  OR EXCLUDED.status = 'pending_review'
                THEN 'pending_review' ELSE 'discovered' END
WHERE source_candidates.status IN ('discovered', 'pending_review')
RETURNING id::text AS id
"""

_CANDIDATE_ID: Final = """
SELECT id::text AS id
  FROM source_candidates
 WHERE tenant_id = $1 AND canonical_url_or_handle = $2
"""


class PostgresScoutStore:
    """Over one lazily opened asyncpg connection."""

    def __init__(self, database_url: str, *, connect: Callable[[str], Any] | None = None) -> None:
        self._dsn = asyncpg_dsn(database_url)
        self._connect = connect
        self._conn: Any = None

    async def _connection(self) -> Any:
        if self._conn is None:
            if self._connect is None:
                import asyncpg

                self._conn = await asyncpg.connect(self._dsn)
            else:
                self._conn = await self._connect(self._dsn)
        return self._conn

    async def load_watch_terms(self, tenant_id: str) -> list[str]:
        tenant = _tenant_uuid(tenant_id)
        conn = await self._connection()
        rows = await conn.fetch(_LOAD_WATCH_TERMS, tenant)
        return [str(row["normalized_value"]) for row in rows if str(row["normalized_value"])]

    async def load_approved_onion_sources(self, tenant_id: str) -> list[tuple[str, str]]:
        tenant = _tenant_uuid(tenant_id)
        conn = await self._connection()
        rows = await conn.fetch(_LOAD_ONION_SOURCES, tenant)
        return [(str(row["id"]), str(row["canonical_url_or_handle"])) for row in rows]

    async def record_llm_run(self, tenant_id: str, audit: LLMRunAudit) -> str:
        tenant = _tenant_uuid(tenant_id)
        row = LLMRunRow.from_audit(audit)
        conn = await self._connection()
        record = await conn.fetchrow(
            _INSERT_LLM_RUN,
            tenant,
            row.role,
            row.task_type,
            row.provider,
            row.model,
            row.effort,
            row.prompt_sha256,
            row.response_sha256,
            row.prompt_tokens,
            row.completion_tokens,
            Decimal(str(round(row.estimated_cost_usd, 6))),
            row.latency_ms,
            row.attempts,
            row.fallback_depth,
            row.status,
            row.error_detail,
        )
        return str(record["id"])

    async def upsert_candidate(self, tenant_id: str, candidate: ScoredCandidate) -> str:
        tenant = _tenant_uuid(tenant_id)
        row = CandidateRow.from_scored(candidate)
        llm_run = _optional_uuid(row.llm_run_id)
        conn = await self._connection()
        record = await conn.fetchrow(
            _UPSERT_CANDIDATE,
            tenant,
            row.source_type,
            row.network_tier,
            row.canonical_url_or_handle,
            row.discovered_via,
            row.discovery_query,
            row.reasoning,
            row.watch_term_hit_rate,
            row.freshness_score,
            row.link_centrality_score,
            row.composite_score,
            row.status,
            row.tor_circuit_isolation_required,
            json.dumps(row.evidence_doc_ids),
            llm_run,
        )
        if record is None:
            record = await conn.fetchrow(_CANDIDATE_ID, tenant, row.canonical_url_or_handle)
        if record is None:
            raise RuntimeError("source candidate vanished during upsert")
        return str(record["id"])

    async def close(self) -> None:
        if self._conn is not None:
            conn, self._conn = self._conn, None
            await conn.close()


@dataclass(slots=True)
class StoredCandidate:
    id: str
    row: CandidateRow
    status: CandidateStatus
    auto_scrape_eligible: bool = False


@dataclass(slots=True)
class InMemoryScoutStore:
    """Same semantics as the Postgres store, for tests and a worker without a database."""

    watch_terms: dict[str, list[str]] = field(default_factory=dict)
    onion_sources: dict[str, list[tuple[str, str]]] = field(default_factory=dict)
    llm_runs: dict[str, tuple[str, LLMRunRow]] = field(default_factory=dict)
    candidates: dict[tuple[str, str], StoredCandidate] = field(default_factory=dict)
    closed: bool = False

    async def load_watch_terms(self, tenant_id: str) -> list[str]:
        return list(self.watch_terms.get(tenant_id, []))

    async def load_approved_onion_sources(self, tenant_id: str) -> list[tuple[str, str]]:
        return list(self.onion_sources.get(tenant_id, []))

    async def record_llm_run(self, tenant_id: str, audit: LLMRunAudit) -> str:
        run_id = str(uuid.uuid4())
        self.llm_runs[run_id] = (tenant_id, LLMRunRow.from_audit(audit))
        return run_id

    async def upsert_candidate(self, tenant_id: str, candidate: ScoredCandidate) -> str:
        row = CandidateRow.from_scored(candidate)
        if row.llm_run_id is not None:
            _optional_uuid(row.llm_run_id)
            owner = self.llm_runs.get(row.llm_run_id)
            if owner is None or owner[0] != tenant_id:
                raise ValueError("llm_run_id does not name an llm run of this tenant")
        key = (tenant_id, row.canonical_url_or_handle)
        existing = self.candidates.get(key)
        if existing is None:
            stored = StoredCandidate(str(uuid.uuid4()), row, CandidateStatus(row.status))
            self.candidates[key] = stored
            return stored.id
        if existing.status not in _OPEN_STATUSES:
            return existing.id
        queued = CandidateStatus.PENDING_REVIEW in (existing.status, CandidateStatus(row.status))
        status = CandidateStatus.PENDING_REVIEW if queued else CandidateStatus.DISCOVERED
        previous = existing.row
        existing.row = CandidateRow(
            source_type=previous.source_type,
            network_tier=previous.network_tier,
            canonical_url_or_handle=previous.canonical_url_or_handle,
            discovered_via=previous.discovered_via,
            discovery_query=previous.discovery_query,
            reasoning=row.reasoning,
            watch_term_hit_rate=row.watch_term_hit_rate,
            freshness_score=row.freshness_score,
            link_centrality_score=row.link_centrality_score,
            composite_score=row.composite_score,
            status=status.value,
            tor_circuit_isolation_required=previous.tor_circuit_isolation_required,
            evidence_doc_ids=row.evidence_doc_ids,
            llm_run_id=row.llm_run_id or previous.llm_run_id,
        )
        existing.status = status
        return existing.id

    async def close(self) -> None:
        self.closed = True


__all__ = [
    "CandidateRow",
    "InMemoryScoutStore",
    "LLMRunRow",
    "PostgresScoutStore",
    "ScoutStore",
    "StoredCandidate",
]
