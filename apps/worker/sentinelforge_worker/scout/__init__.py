"""Source discovery: proposes candidate sources for analyst review, never crawls them."""

from .gatherer import (
    AhmiaSearcher,
    DiscoveredCandidate,
    LinkGraphCrawler,
    merge_candidates,
    normalize_v3_onion_url,
    parse_ahmia_results,
    seed_candidates,
)
from .query_proposer import (
    PROPOSAL_SCHEMA,
    LLMRunAudit,
    ProposedQuery,
    QueryProposalResponse,
    QueryProposalResult,
    fallback_queries,
    propose_queries,
    validate_queries,
)
from .scorer import (
    ADMISSION_THRESHOLD,
    ScoreBreakdown,
    ScoredCandidate,
    candidate_status_for_score,
    score_candidate,
    score_candidates,
)
from .seeds import AHMIA_SEED, CLEARNET_SEEDS, ONION_SEEDS, SeedSource, all_seeds
from .store import InMemoryScoutStore, PostgresScoutStore, ScoutStore

__all__ = [
    "ADMISSION_THRESHOLD",
    "AHMIA_SEED",
    "CLEARNET_SEEDS",
    "ONION_SEEDS",
    "PROPOSAL_SCHEMA",
    "AhmiaSearcher",
    "DiscoveredCandidate",
    "InMemoryScoutStore",
    "LLMRunAudit",
    "LinkGraphCrawler",
    "PostgresScoutStore",
    "ProposedQuery",
    "QueryProposalResponse",
    "QueryProposalResult",
    "ScoreBreakdown",
    "ScoredCandidate",
    "ScoutStore",
    "SeedSource",
    "all_seeds",
    "candidate_status_for_score",
    "fallback_queries",
    "merge_candidates",
    "normalize_v3_onion_url",
    "parse_ahmia_results",
    "propose_queries",
    "score_candidate",
    "score_candidates",
    "seed_candidates",
    "validate_queries",
]
