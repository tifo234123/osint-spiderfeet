"""Deterministic candidate scoring. No model is consulted: the same evidence, the same score.

A candidate at or above ``ADMISSION_THRESHOLD`` enters the review queue; nothing scored
here is ever eligible to be scraped, because only an analyst's approval makes it so
(``ck_source_candidates_auto_scrape_requires_approval``).
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final

from sentinelforge_shared.schemas import CandidateStatus

from .gatherer import DiscoveredCandidate

ADMISSION_THRESHOLD: Final = 0.5
WATCH_TERM_WEIGHT: Final = 0.5
FRESHNESS_WEIGHT: Final = 0.25
CENTRALITY_WEIGHT: Final = 0.25
DEFAULT_HALF_LIFE_DAYS: Final = 14


@dataclass(frozen=True, slots=True)
class ScoreBreakdown:
    watch_term_hit_rate: float
    freshness_score: float
    link_centrality_score: float
    composite_score: float


@dataclass(frozen=True, slots=True)
class ScoredCandidate:
    candidate: DiscoveredCandidate
    score: ScoreBreakdown
    status: CandidateStatus
    llm_run_id: str | None = None

    @property
    def auto_scrape_eligible(self) -> bool:
        return False


def _unit(value: float) -> float:
    return min(1.0, max(0.0, value))


def _floor4(value: float) -> float:
    """Truncated to 4 decimals so a score just under the threshold never rounds up onto it.

    The epsilon absorbs only float noise, e.g. 0.29 * 10_000 == 2899.9999999999995."""
    return math.floor(value * 10_000 + 1e-9) / 10_000


def watch_term_hit_rate(sample_texts: Sequence[str], watch_terms: Sequence[str]) -> float:
    terms = [t.casefold() for t in (term.strip() for term in watch_terms) if t]
    samples = [text.casefold() for text in sample_texts if text and text.strip()]
    if not samples or not terms:
        return 0.0
    hits = sum(1 for text in samples if any(term in text for term in terms))
    return _unit(hits / len(samples))


def freshness_score(
    newest_observed_at: datetime | None,
    *,
    half_life_days: int = DEFAULT_HALF_LIFE_DAYS,
    now: datetime | None = None,
) -> float:
    if newest_observed_at is None:
        return 0.0
    if half_life_days <= 0:
        raise ValueError("half_life_days must be > 0")
    observed = (
        newest_observed_at.replace(tzinfo=UTC)
        if newest_observed_at.tzinfo is None
        else newest_observed_at
    )
    reference = now or datetime.now(UTC)
    reference = reference.replace(tzinfo=UTC) if reference.tzinfo is None else reference
    age_days = (reference - observed).total_seconds() / 86_400
    return _unit(math.exp(-math.log(2) * max(0.0, age_days) / half_life_days))


def link_centrality_score(link_graph_in_degree: int, max_in_degree: int) -> float:
    if link_graph_in_degree <= 0:
        return 0.0
    return _unit(min(1.0, link_graph_in_degree / max(1, max_in_degree)))


def score_candidate(
    sample_texts: Sequence[str],
    watch_terms: Sequence[str],
    newest_observed_at: datetime | None,
    link_graph_in_degree: int,
    max_in_degree: int,
    *,
    half_life_days: int = DEFAULT_HALF_LIFE_DAYS,
    now: datetime | None = None,
) -> ScoreBreakdown:
    hit = watch_term_hit_rate(sample_texts, watch_terms)
    fresh = freshness_score(newest_observed_at, half_life_days=half_life_days, now=now)
    centrality = link_centrality_score(link_graph_in_degree, max_in_degree)
    raw = _unit(WATCH_TERM_WEIGHT * hit + FRESHNESS_WEIGHT * fresh + CENTRALITY_WEIGHT * centrality)
    composite = _floor4(raw)
    return ScoreBreakdown(
        watch_term_hit_rate=hit,
        freshness_score=fresh,
        link_centrality_score=centrality,
        composite_score=composite,
    )


def candidate_status_for_score(composite_score: float) -> CandidateStatus:
    if composite_score >= ADMISSION_THRESHOLD:
        return CandidateStatus.PENDING_REVIEW
    return CandidateStatus.DISCOVERED


def score_candidates(
    candidates: Sequence[DiscoveredCandidate],
    watch_terms: Sequence[str],
    *,
    half_life_days: int = DEFAULT_HALF_LIFE_DAYS,
    now: datetime | None = None,
    llm_run_id: str | None = None,
) -> list[ScoredCandidate]:
    """Highest composite first, ties by URL, so a run's cut-off is reproducible."""
    max_in_degree = max((c.in_degree for c in candidates), default=0)
    scored: list[ScoredCandidate] = []
    for candidate in candidates:
        score = score_candidate(
            candidate.sample_texts,
            watch_terms,
            candidate.observed_at,
            candidate.in_degree,
            max_in_degree,
            half_life_days=half_life_days,
            now=now,
        )
        scored.append(
            ScoredCandidate(
                candidate=candidate,
                score=score,
                status=candidate_status_for_score(score.composite_score),
                llm_run_id=llm_run_id if candidate.discovered_via == "query" else None,
            )
        )
    scored.sort(key=lambda s: (-s.score.composite_score, s.candidate.canonical_url_or_handle))
    return scored


__all__ = [
    "ADMISSION_THRESHOLD",
    "CENTRALITY_WEIGHT",
    "FRESHNESS_WEIGHT",
    "WATCH_TERM_WEIGHT",
    "ScoreBreakdown",
    "ScoredCandidate",
    "candidate_status_for_score",
    "freshness_score",
    "link_centrality_score",
    "score_candidate",
    "score_candidates",
    "watch_term_hit_rate",
]
