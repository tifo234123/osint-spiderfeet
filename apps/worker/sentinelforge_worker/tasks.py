"""Worker tasks. Every argument and result is JSON-serializable."""

from __future__ import annotations

import asyncio
import hashlib
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import asdict
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any, Final, Literal
from urllib.parse import quote

import httpx
import structlog
from sentinelforge_shared.breach_normalize import classify_lookup_query, compute_exposure_risk
from sentinelforge_shared.config import SharedSettings, get_settings
from sentinelforge_shared.llm_router import LLMRouter
from sentinelforge_shared.schemas import (
    BreachHit,
    BreachLookupResponse,
    BreachSourceProvider,
    FindingType,
    LLMProvider,
    NetworkTier,
    ProviderLookupState,
    ProviderLookupStatus,
    StealerExposure,
)
from sentinelforge_shared.tor import (
    CircuitManager,
    TorHttpClient,
    check_tor_health,
    is_onion,
    socks_proxy_url,
    target_host,
    validate_source_id,
)

from .celery_app import app
from .crawler import (
    CheckpointStore,
    CrawlBudget,
    CrawlCheckpoint,
    CrawlEngine,
    CrawlJobStateStore,
    CrawlResult,
    InMemoryCheckpointStore,
    InMemoryPolitenessStore,
    NoopCrawlJobStateStore,
    PerHostPolitenessLimiter,
    PolitenessStore,
    PostgresCrawlJobStateStore,
    RedisCheckpointStore,
    RedisPolitenessStore,
    RobotsPolicy,
    archive_warc_to_minio,
)
from .crawler.runner import CheckpointHook, PageFetcher
from .crawler.state import checkpoint_key
from .crawler.warc_writer import ObjectWriter
from .parser import DocumentParser, InMemoryParserStore, ParserStore, PostgresParserStore
from .parser.store import ObjectReader
from .scout import (
    AhmiaSearcher,
    DiscoveredCandidate,
    InMemoryScoutStore,
    LinkGraphCrawler,
    PostgresScoutStore,
    ScoredCandidate,
    ScoutStore,
    all_seeds,
    merge_candidates,
    propose_queries,
    score_candidates,
    seed_candidates,
)
from .scout.query_proposer import DEFAULT_MAX_QUERIES

log = structlog.get_logger(__name__)


def build_router(settings: SharedSettings) -> LLMRouter:
    return LLMRouter(settings=settings)


@app.task(name="sentinelforge.ping")
def ping() -> dict[str, str]:
    settings = get_settings()
    return {
        "status": "ok",
        "service": "worker",
        "version": settings.app_version.strip() or "0.0.0",
        "timestamp": datetime.now(UTC).isoformat(),
    }


@app.task(name="sentinelforge.llm_probe")
def llm_probe(provider: str) -> dict[str, Any]:
    """Checks one provider's credential and model with a minimal call.

    Unconfigured providers answer ``unconfigured`` without any network traffic."""
    try:
        target = LLMProvider(provider.strip().lower())
    except ValueError as exc:
        known = ", ".join(p.value for p in LLMProvider)
        raise ValueError(f"unknown provider {provider!r}; expected one of {known}") from exc
    settings = get_settings()
    check = asyncio.run(_probe(settings, target))
    log.info("llm_probe", provider=target.value, status=check["status"])
    return {"provider": target.value, **check, "timestamp": datetime.now(UTC).isoformat()}


async def _probe(settings: SharedSettings, provider: LLMProvider) -> dict[str, Any]:
    async with build_router(settings) as router:
        result = await router.probe(provider)
    return result.model_dump(mode="json")


@lru_cache(maxsize=1)
def circuit_manager() -> CircuitManager:
    """One manager per worker process, so cooldown and backoff state outlive a single task."""
    return CircuitManager.from_settings(get_settings())


@app.task(name="sentinelforge.tor_health")
def tor_health() -> dict[str, Any]:
    """Tor bootstrap and circuit state as seen from the worker; never the control password."""
    status = asyncio.run(check_tor_health(get_settings(), circuit_manager()))
    log.info("tor_health", status=status.status, bootstrap_progress=status.bootstrap_progress)
    return {**status.model_dump(mode="json"), "timestamp": datetime.now(UTC).isoformat()}


# ---------------------------------------------------------------- crawl

CRAWL_TIERS: Final = frozenset({NetworkTier.CLEARNET, NetworkTier.TOR_ONION})
ROBOTS_MAX_BYTES: Final = 524_288
ROBOTS_MAX_REDIRECTS: Final = 5
SUCCESS_STOPS: Final = frozenset({"completed", "max_pages", "max_bytes"})


def build_crawl_fetcher(settings: SharedSettings, source_id: str) -> PageFetcher:
    """Every crawl fetch, clearnet included, rides the source's own Tor circuit."""
    return TorHttpClient(settings, circuit_manager(), source_id)


def build_politeness_store(settings: SharedSettings) -> PolitenessStore:
    if not settings.redis_url:
        log.warning("crawl_politeness_process_local", reason="REDIS_URL is not set")
        return InMemoryPolitenessStore()
    import redis.asyncio as redis_asyncio

    return RedisPolitenessStore(redis_asyncio.Redis.from_url(settings.redis_url))


def build_checkpoint_store(settings: SharedSettings) -> CheckpointStore:
    if not settings.redis_url:
        log.warning("crawl_checkpoint_process_local", reason="REDIS_URL is not set")
        return InMemoryCheckpointStore()
    import redis.asyncio as redis_asyncio

    return RedisCheckpointStore(redis_asyncio.Redis.from_url(settings.redis_url))


def build_job_state_store(settings: SharedSettings) -> CrawlJobStateStore:
    if not settings.database_url:
        log.warning("crawl_job_state_not_persisted", reason="DATABASE_URL is not set")
        return NoopCrawlJobStateStore()
    return PostgresCrawlJobStateStore(settings.database_url)


def build_object_writer(settings: SharedSettings) -> ObjectWriter:
    if not settings.minio_endpoint:
        raise RuntimeError("MINIO_ENDPOINT is not set; crawl captures cannot be archived")
    from minio import Minio

    secret = settings.minio_root_password
    return Minio(
        settings.minio_endpoint,
        access_key=settings.minio_root_user,
        secret_key=secret.get_secret_value() if secret is not None else "",
        secure=settings.minio_secure,
    )


def crawl_circuit_id(source_id: str) -> str | None:
    """The SOCKS username of the source's circuit, recorded on the job; None if unknown."""
    try:
        return circuit_manager().credentials(source_id).username
    except Exception as exc:
        log.warning("crawl_circuit_id_unavailable", error=type(exc).__name__)
        return None


def _check_tier(urls: list[str], tier: NetworkTier, what: str) -> None:
    for url in urls:
        if is_onion(url) != (tier is NetworkTier.TOR_ONION):
            raise ValueError(f"{what} host {target_host(url)!r} does not match tier {tier.value}")


def _parse_checkpoint(checkpoint: dict[str, Any]) -> CrawlCheckpoint:
    try:
        return CrawlCheckpoint.from_dict(checkpoint)
    except (TypeError, KeyError) as exc:
        raise ValueError(f"malformed crawl checkpoint ({type(exc).__name__})") from exc


async def _record_failure(
    job_state: CrawlJobStateStore,
    tenant_id: str,
    job_id: str,
    source_id: str,
    detail: str,
    checkpoint: CrawlCheckpoint | None = None,
) -> None:
    """Best effort: a failing state write must not mask the error that ended the crawl."""
    try:
        await job_state.mark_finished(
            tenant_id,
            job_id,
            source_id=source_id,
            status="failed",
            pages_fetched=checkpoint.pages_fetched if checkpoint is not None else 0,
            bytes_archived=checkpoint.bytes_archived if checkpoint is not None else 0,
            error_detail=detail,
        )
    except Exception as exc:
        log.warning("crawl_job_state_write_failed", job_id=job_id, error=type(exc).__name__)


async def _reject(
    settings: SharedSettings, tenant_id: str, job_id: str, source_id: str, detail: str
) -> None:
    job_state = build_job_state_store(settings)
    try:
        await _record_failure(job_state, tenant_id, job_id, source_id, detail)
    finally:
        await job_state.aclose()


@app.task(name="sentinelforge.crawl_source")
def crawl_source(
    source_id: str,
    seed_urls: list[str],
    network_tier: str,
    politeness_delay_seconds: float = 10.0,
    max_pages: int = 1000,
    max_bytes: int = 50_000_000,
    max_depth: int = 2,
    checkpoint: dict[str, Any] | None = None,
    tenant_id: str = "default",
    job_id: str | None = None,
) -> dict[str, Any]:
    """One crawl pass of a source; resume a stopped pass by passing back ``next_checkpoint``.

    With a ``job_id`` the pass also resumes by itself from the checkpoint the job's previous
    run left in the checkpoint store, and keeps the job row up to date. ``next_checkpoint``
    is null once the frontier is exhausted; ``status`` is ``skipped`` for a job that is no
    longer queued or running."""
    settings = get_settings()
    try:
        tier = NetworkTier(network_tier.strip().lower())
        if tier not in CRAWL_TIERS:
            raise ValueError(f"network tier {tier.value!r} is not crawled over HTTP")
        validate_source_id(source_id)
        if job_id is not None:
            checkpoint_key(tenant_id, job_id)
        resume = _parse_checkpoint(checkpoint) if checkpoint is not None else None
        if resume is None:
            _check_tier(seed_urls, tier, "seed")
            CrawlEngine.seed_checkpoint(seed_urls)
        else:
            _check_tier([url for url, _ in resume.frontier], tier, "frontier")
        budget = CrawlBudget(max_pages=max_pages, max_bytes=max_bytes, max_depth=max_depth)
    except ValueError as exc:
        if job_id is not None:
            asyncio.run(_reject(settings, tenant_id, job_id, source_id, str(exc)))
        raise
    result = asyncio.run(
        _crawl(
            settings,
            tenant_id,
            source_id,
            tier,
            seed_urls,
            politeness_delay_seconds,
            budget,
            resume,
            job_id,
        )
    )
    timestamp = datetime.now(UTC).isoformat()
    if result is None:
        log.info("crawl_source_skipped", job_id=job_id, source_id=source_id)
        return {
            "job_id": job_id,
            "source_id": source_id,
            "network_tier": tier.value,
            "status": "skipped",
            "stop_reason": None,
            "detail": "job is not queued or running",
            "pages_fetched": 0,
            "bytes_archived": 0,
            "duplicates_skipped": 0,
            "robots_blocked": 0,
            "http_errors": 0,
            "truncated_pages": 0,
            "warc_keys": [],
            "documents": [],
            "next_checkpoint": None,
            "timestamp": timestamp,
        }
    state = result.checkpoint
    log.info(
        "crawl_source",
        job_id=job_id,
        source_id=source_id,
        network_tier=tier.value,
        stop_reason=result.stop_reason,
        pages_fetched=state.pages_fetched,
        bytes_archived=state.bytes_archived,
    )
    return {
        "job_id": job_id,
        "source_id": source_id,
        "network_tier": tier.value,
        "status": "completed" if result.finished else "stopped",
        "stop_reason": result.stop_reason,
        "detail": result.detail,
        "pages_fetched": state.pages_fetched,
        "bytes_archived": state.bytes_archived,
        "duplicates_skipped": state.duplicates_skipped,
        "robots_blocked": state.robots_blocked,
        "http_errors": state.http_errors,
        "truncated_pages": state.truncated_pages,
        "warc_keys": list(state.warc_keys),
        "documents": [asdict(doc) for doc in result.documents],
        "next_checkpoint": None if result.finished else state.to_dict(),
        "timestamp": timestamp,
    }


async def _crawl(
    settings: SharedSettings,
    tenant_id: str,
    source_id: str,
    tier: NetworkTier,
    seed_urls: list[str],
    politeness_delay_seconds: float,
    budget: CrawlBudget,
    checkpoint: CrawlCheckpoint | None,
    job_id: str | None = None,
) -> CrawlResult | None:
    """None when the job may not run; the job row and checkpoint store are settled here."""
    checkpoint_store = build_checkpoint_store(settings)
    job_state = build_job_state_store(settings)
    try:
        if job_id is None:
            return await _run_engine(
                settings,
                tenant_id,
                source_id,
                seed_urls,
                politeness_delay_seconds,
                budget,
                checkpoint,
                None,
            )
        if not await job_state.mark_running(
            tenant_id, job_id, tor_circuit_id=crawl_circuit_id(source_id)
        ):
            return None
        try:
            if checkpoint is None:
                checkpoint = await checkpoint_store.load(tenant_id, job_id)
                if checkpoint is not None:
                    log.info("crawl_resumed", job_id=job_id, pages_fetched=checkpoint.pages_fetched)
            if checkpoint is not None:
                _check_tier([url for url, _ in checkpoint.frontier], tier, "frontier")
        except ValueError as exc:
            await _record_failure(job_state, tenant_id, job_id, source_id, str(exc))
            raise

        job = job_id
        progress: list[CrawlCheckpoint | None] = [checkpoint]

        async def persist(state: CrawlCheckpoint) -> None:
            progress[0] = state
            await checkpoint_store.save(tenant_id, job, state)
            await job_state.update_progress(
                tenant_id,
                job,
                pages_fetched=state.pages_fetched,
                bytes_archived=state.bytes_archived,
            )

        # Exception, not BaseException: a worker shut down or cancelled mid-crawl leaves the
        # job running, so the redelivered task resumes it from the checkpoint store.
        try:
            result = await _run_engine(
                settings,
                tenant_id,
                source_id,
                seed_urls,
                politeness_delay_seconds,
                budget,
                checkpoint,
                persist,
            )
        except Exception as exc:
            await _record_failure(
                job_state,
                tenant_id,
                job_id,
                source_id,
                f"{type(exc).__name__}: crawl aborted",
                progress[0],
            )
            raise

        state = result.checkpoint
        if result.stop_reason in SUCCESS_STOPS:
            if result.finished:
                await checkpoint_store.delete(tenant_id, job_id)
            else:
                await checkpoint_store.save(tenant_id, job_id, state)
            await job_state.mark_finished(
                tenant_id,
                job_id,
                source_id=source_id,
                status="succeeded",
                pages_fetched=state.pages_fetched,
                bytes_archived=state.bytes_archived,
                error_detail=None,
            )
        else:
            await checkpoint_store.save(tenant_id, job_id, state)
            await job_state.mark_finished(
                tenant_id,
                job_id,
                source_id=source_id,
                status="failed",
                pages_fetched=state.pages_fetched,
                bytes_archived=state.bytes_archived,
                error_detail=f"{result.stop_reason}: {result.detail or 'crawl stopped'}",
            )
        return result
    finally:
        await checkpoint_store.aclose()
        await job_state.aclose()


async def _run_engine(
    settings: SharedSettings,
    tenant_id: str,
    source_id: str,
    seed_urls: list[str],
    politeness_delay_seconds: float,
    budget: CrawlBudget,
    checkpoint: CrawlCheckpoint | None,
    on_checkpoint: CheckpointHook | None,
) -> CrawlResult:
    writer = build_object_writer(settings)
    store = build_politeness_store(settings)
    fetcher = build_crawl_fetcher(settings, source_id)
    limiter = PerHostPolitenessLimiter(
        store, politeness_delay_seconds, namespace=f"{tenant_id}:{source_id}"
    )

    async def fetch_robots(url: str) -> tuple[int, str]:
        """Redirects only within the host, so robots.txt never steers the circuit elsewhere.

        A refused or endless redirect answers 403, which RFC 9309 reads as no rules."""
        host = httpx.URL(url).host
        target = httpx.URL(url)
        for _ in range(ROBOTS_MAX_REDIRECTS + 1):
            await limiter.acquire(str(target))
            response = await fetcher.get(str(target), follow_redirects=False)
            if not response.is_redirect:
                body = response.content[:ROBOTS_MAX_BYTES]
                return response.status_code, body.decode("utf-8", errors="replace")
            target = target.join(response.headers["location"])
            if target.host != host or target.scheme not in ("http", "https"):
                log.info("crawl_robots_redirect_refused", reason="cross_host")
                return 403, ""
        return 403, ""

    async def archive(content_sha256: str, warc: bytes) -> str:
        return await asyncio.to_thread(
            archive_warc_to_minio,
            writer,
            settings.minio_bucket_warc,
            tenant_id,
            content_sha256,
            warc,
        )

    engine = CrawlEngine(
        fetcher=fetcher,
        archive=archive,
        limiter=limiter,
        robots=RobotsPolicy(fetch_robots, user_agent=settings.hibp_user_agent),
        budget=budget,
        on_checkpoint=on_checkpoint,
    )
    try:
        return await engine.run(seed_urls, checkpoint)
    finally:
        await fetcher.aclose()
        await store.aclose()


# ---------------------------------------------------------------- breach lookup
#
# The worker image carries only the shared package, not the api, so this is a lean
# read-only lookup: no cache and no persistence, which stay with the api service.

QueryType = Literal["email", "domain"]
LookupOutcome = tuple[list[BreachHit], list[StealerExposure], bool] | tuple[str, str | None]
ProviderAnswer = tuple[ProviderLookupStatus, list[BreachHit], list[StealerExposure], bool]

BREACH_PROVIDER_ORDER: Final = (
    BreachSourceProvider.XPOSEDORNOT,
    BreachSourceProvider.LEAKCHECK,
    BreachSourceProvider.HUDSONROCK,
    BreachSourceProvider.HIBP,
)
_PLAINTEXT_RISKS: Final = frozenset({"plaintext", "easytocrack"})
_STEALER_CLASSES: Final = ("Email addresses", "Passwords", "Device information")
_SKIP_DOMAIN: Final = ("skipped", "domain queries not supported")


def build_breach_client(settings: SharedSettings) -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=settings.breach_lookup_timeout_seconds, follow_redirects=False)


@app.task(name="sentinelforge.breach_lookup")
def breach_lookup(query: str, providers: list[str] | None = None) -> dict[str, Any]:
    """Aggregated breach and infostealer lookup for one email or domain.

    The result never carries the HIBP key or a stealer's captured credentials."""
    selected = [BreachSourceProvider(p.strip().lower()) for p in providers or []]
    response = asyncio.run(_breach_lookup(get_settings(), query, selected))
    log.info(
        "breach_lookup",
        query_sha256=hashlib.sha256(response.query.encode("utf-8")).hexdigest(),
        breach_count=response.breach_count,
        stealer_count=response.stealer_count,
        providers={p.provider.value: p.status for p in response.providers},
    )
    return response.model_dump(mode="json")


async def _breach_lookup(
    settings: SharedSettings, raw_query: str, selected: list[BreachSourceProvider]
) -> BreachLookupResponse:
    query_type, query = classify_lookup_query(raw_query)
    order = list(dict.fromkeys(selected)) if selected else list(BREACH_PROVIDER_ORDER)
    order = [p for p in order if p in _BREACH_LOOKUPS]
    async with build_breach_client(settings) as client:
        answers = await asyncio.gather(
            *(_guarded(p, settings, client, query_type, query) for p in order)
        )
    breaches: list[BreachHit] = []
    seen: set[tuple[str, str]] = set()
    stealers: list[StealerExposure] = []
    plaintext = False
    for _status, hits, found_stealers, risky in answers:
        plaintext = plaintext or risky
        stealers.extend(found_stealers)
        for hit in hits:
            if (hit.source_provider.value, hit.external_key) not in seen:
                seen.add((hit.source_provider.value, hit.external_key))
                breaches.append(hit)
    # "Adobe" from one provider and "Adobe.com" from another are one breach.
    identities = {
        "".join(ch for ch in hit.name.lower().split(".")[0] if ch.isalnum())
        for hit in breaches
        if hit.finding_type is not FindingType.STEALER_LOG
    }
    classes = sorted({dc for hit in breaches for dc in hit.data_classes}, key=str.lower)
    score, label, breakdown = compute_exposure_risk(
        len(identities), len(stealers), classes, plaintext
    )
    return BreachLookupResponse(
        query=query,
        query_type=query_type,
        breached=bool(identities) or bool(stealers),
        breach_count=len(identities),
        stealer_count=len(stealers),
        risk_score=score,
        risk_label=label,
        risk_breakdown=breakdown,
        exposed_data_classes=classes,
        breaches=breaches,
        stealers=stealers,
        providers=[answer[0] for answer in answers],
        persisted=False,
        checked_at=datetime.now(UTC),
    )


async def _guarded(
    provider: BreachSourceProvider,
    settings: SharedSettings,
    client: httpx.AsyncClient,
    query_type: QueryType,
    query: str,
) -> ProviderAnswer:
    started = time.perf_counter()

    def answer(
        state: ProviderLookupState,
        detail: str | None = None,
        hits: list[BreachHit] | None = None,
        found: list[StealerExposure] | None = None,
        risky: bool = False,
    ) -> ProviderAnswer:
        status = ProviderLookupStatus(
            provider=provider,
            status=state,
            breach_count=len(hits or []),
            latency_ms=round(max(0.0, (time.perf_counter() - started) * 1000), 1),
            detail=detail,
        )
        return status, hits or [], found or [], risky

    try:
        outcome = await _BREACH_LOOKUPS[provider](settings, client, query_type, query)
    except httpx.TimeoutException:
        return answer("timeout", "provider did not answer in time")
    except httpx.HTTPError as exc:
        # Never the exception text: it carries the request URL and so the query.
        return answer("error", f"network error ({type(exc).__name__})")
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        return answer("error", f"unexpected response ({type(exc).__name__})")
    if len(outcome) == 2:
        state, detail = outcome
        return answer(_STATES[state], detail)
    hits, found, risky = outcome
    if not hits and not found:
        return answer("not_found")
    return answer("ok", None, hits, found, risky)


_STATES: Final[dict[str, ProviderLookupState]] = {
    "not_found": "not_found",
    "unconfigured": "unconfigured",
    "rate_limited": "rate_limited",
    "error": "error",
    "skipped": "skipped",
}


def _failure(response: httpx.Response) -> tuple[str, str | None] | None:
    if response.status_code == 404:
        return ("not_found", None)
    if response.status_code == 429:
        return ("rate_limited", "rate limited")
    if not response.is_success:
        return ("error", f"HTTP {response.status_code}")
    return None


def _headers(settings: SharedSettings) -> dict[str, str]:
    return {"user-agent": settings.hibp_user_agent, "accept": "application/json"}


def _int(value: Any) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def _str(value: Any) -> str | None:
    text = str(value).strip() if value is not None else ""
    return text[:512] or None


def _unique(values: Any) -> list[str]:
    return list(dict.fromkeys(str(v).strip() for v in values if str(v).strip()))


def _redact_host(value: Any) -> str | None:
    host = _str(value)
    if host is None:
        return None
    if len(host) > 12:
        return host[:12] + "***"
    return host if "*" in host else host[: max(1, len(host) // 2)] + "***"


async def _hibp(
    settings: SharedSettings, client: httpx.AsyncClient, query_type: QueryType, query: str
) -> LookupOutcome:
    if query_type != "email":
        return _SKIP_DOMAIN
    if settings.hibp_api_key is None:
        return ("unconfigured", "HIBP_API_KEY is not set")
    response = await client.get(
        f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(query, safe='')}",
        params={"truncateResponse": "false"},
        headers={**_headers(settings), "hibp-api-key": settings.hibp_api_key.get_secret_value()},
    )
    if response.status_code in (401, 403):
        return ("error", "HIBP API key rejected")
    failure = _failure(response)
    if failure:
        return failure
    hits = [
        BreachHit(
            source_provider=BreachSourceProvider.HIBP,
            external_key=str(item["Name"])[:256],
            name=str(item["Name"])[:512],
            title=_str(item.get("Title")) or str(item["Name"])[:512],
            domain=_str(item.get("Domain")),
            breach_date=_str(item.get("BreachDate")),
            added_date=_str(item.get("AddedDate")),
            pwn_count=_int(item.get("PwnCount")),
            description=str(item.get("Description") or "")[:65536],
            data_classes=_unique(item.get("DataClasses") or []),
            is_verified=bool(item.get("IsVerified")),
            is_sensitive=bool(item.get("IsSensitive")),
        )
        for item in response.json()
        if isinstance(item, dict) and item.get("Name")
    ]
    return hits, [], False


async def _xposedornot(
    settings: SharedSettings, client: httpx.AsyncClient, query_type: QueryType, query: str
) -> LookupOutcome:
    if query_type != "email":
        return _SKIP_DOMAIN
    response = await client.get(
        "https://api.xposedornot.com/v1/breach-analytics",
        params={"email": query},
        headers=_headers(settings),
    )
    failure = _failure(response)
    if failure:
        return failure
    payload = response.json()
    exposed = payload.get("ExposedBreaches") if isinstance(payload, dict) else None
    details = exposed.get("breaches_details") if isinstance(exposed, dict) else None
    hits: list[BreachHit] = []
    plaintext = False
    for item in details if isinstance(details, list) else []:
        name = _str(item.get("breach")) if isinstance(item, dict) else None
        if name is None:
            continue
        risk = _str(item.get("password_risk"))
        plaintext = plaintext or (risk or "").lower() in _PLAINTEXT_RISKS
        references = item.get("references")
        hits.append(
            BreachHit(
                source_provider=BreachSourceProvider.XPOSEDORNOT,
                external_key=name[:256],
                name=name,
                title=name,
                domain=_str(item.get("domain")),
                breach_date=_str(item.get("xposed_date")),
                added_date=_str(item.get("added")),
                pwn_count=_int(item.get("xposed_records")),
                description=str(item.get("details") or "")[:65536],
                data_classes=_unique(str(item.get("xposed_data") or "").split(";")),
                is_verified=str(item.get("verified", "")).lower() == "yes",
                industry=_str(item.get("industry")),
                password_risk=risk,
                references=_unique(
                    [references] if isinstance(references, str) else references or []
                ),
            )
        )
    return hits, [], plaintext


async def _leakcheck(
    settings: SharedSettings, client: httpx.AsyncClient, query_type: QueryType, query: str
) -> LookupOutcome:
    if query_type != "email":
        return _SKIP_DOMAIN
    response = await client.get(
        "https://leakcheck.io/api/public", params={"check": query}, headers=_headers(settings)
    )
    failure = _failure(response)
    if failure:
        return failure
    payload = response.json()
    if payload.get("success") is not True:
        if "not found" in str(payload.get("error", "")).lower():
            return ("not_found", None)
        return ("error", "LeakCheck reported a failure")
    fields = (str(f).replace("_", " ").capitalize() for f in payload.get("fields") or [])
    classes = _unique(["Email addresses", *fields])
    hits = [
        BreachHit(
            source_provider=BreachSourceProvider.LEAKCHECK,
            external_key=str(source["name"])[:256],
            name=str(source["name"])[:512],
            title=str(source["name"])[:512],
            breach_date=_str(source.get("date")),
            data_classes=classes,
        )
        for source in payload.get("sources") or []
        if isinstance(source, dict) and _str(source.get("name"))
    ]
    return hits, [], False


async def _hudsonrock(
    settings: SharedSettings, client: httpx.AsyncClient, query_type: QueryType, query: str
) -> LookupOutcome:
    endpoint = "search-by-email" if query_type == "email" else "search-by-domain"
    response = await client.get(
        f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/{endpoint}",
        params={query_type: query},
        headers=_headers(settings),
    )
    failure = _failure(response)
    if failure:
        return failure
    payload = response.json()
    # Allowlisted fields only: top_passwords, top_logins and the like are never read.
    stealers = [
        StealerExposure(
            date_compromised=_str(item.get("date_compromised")),
            operating_system=_str(item.get("operating_system")),
            computer_name_redacted=_redact_host(item.get("computer_name")),
            total_corporate_services=_int(item.get("total_corporate_services")),
            total_user_services=_int(item.get("total_user_services")),
            antiviruses=_unique(item.get("antiviruses") or []),
        )
        for item in payload.get("stealers") or []
        if isinstance(item, dict)
    ]
    hits = [
        BreachHit(
            source_provider=BreachSourceProvider.HUDSONROCK,
            external_key="stealer:"
            + hashlib.sha256(
                f"{s.date_compromised}|{s.computer_name_redacted}|{s.operating_system}".encode()
            ).hexdigest()[:16],
            name="Infostealer infection",
            title=f"Infostealer infection ({s.date_compromised or 'unknown date'})",
            breach_date=s.date_compromised,
            pwn_count=s.total_corporate_services + s.total_user_services,
            data_classes=list(_STEALER_CLASSES),
            is_verified=True,
            is_sensitive=True,
            finding_type=FindingType.STEALER_LOG,
        )
        for s in stealers
    ]
    return hits, stealers, False


_BREACH_LOOKUPS: Final[
    dict[
        BreachSourceProvider,
        Callable[[SharedSettings, httpx.AsyncClient, QueryType, str], Awaitable[LookupOutcome]],
    ]
] = {
    BreachSourceProvider.XPOSEDORNOT: _xposedornot,
    BreachSourceProvider.LEAKCHECK: _leakcheck,
    BreachSourceProvider.HUDSONROCK: _hudsonrock,
    BreachSourceProvider.HIBP: _hibp,
}


# ---------------------------------------------------------------- source discovery

SCOUT_AHMIA_SOURCE_ID: Final = "scout-ahmia"
SCOUT_MAX_CANDIDATES: Final = 200


def build_scout_store(settings: SharedSettings) -> ScoutStore:
    if not settings.database_url:
        log.warning("scout_store_process_local", reason="DATABASE_URL is not set")
        return InMemoryScoutStore()
    return PostgresScoutStore(settings.database_url)


def build_ahmia_client(settings: SharedSettings) -> httpx.AsyncClient:
    """Over Tor when enabled, so the index never sees the worker ask about a tenant's terms."""
    proxy = (
        socks_proxy_url(settings, circuit_manager().credentials(SCOUT_AHMIA_SOURCE_ID))
        if settings.tor_enabled
        else None
    )
    return httpx.AsyncClient(proxy=proxy, timeout=30.0, follow_redirects=False, trust_env=False)


def build_scout_tor_fetcher(settings: SharedSettings, source_id: str) -> PageFetcher:
    return TorHttpClient(settings, circuit_manager(), source_id)


@app.task(name="sentinelforge.scout_discover")
def scout_discover(
    tenant_id: str, max_candidates: int | None = None, include_seeds: bool = False
) -> dict[str, Any]:
    """Proposes candidate sources for review; nothing it writes is eligible to be crawled."""
    settings = get_settings()
    limit = settings.scout_max_candidates_per_run if max_candidates is None else max_candidates
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 1 <= limit <= SCOUT_MAX_CANDIDATES
    ):
        raise ValueError(f"max_candidates must be an integer between 1 and {SCOUT_MAX_CANDIDATES}")
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValueError("tenant_id must be a non-empty string")
    summary = asyncio.run(_scout_discover(settings, tenant_id, limit, bool(include_seeds)))
    log.info(
        "scout_discover",
        status=summary["status"],
        queries_proposed=summary["queries_proposed"],
        candidates_discovered=summary["candidates_discovered"],
        candidates_upserted=summary["candidates_upserted"],
        candidates_skipped=summary["candidates_skipped"],
        pending_review_count=summary["pending_review_count"],
    )
    return summary


async def _scout_discover(
    settings: SharedSettings, tenant_id: str, limit: int, include_seeds: bool
) -> dict[str, Any]:
    store = build_scout_store(settings)
    try:
        watch_terms = await store.load_watch_terms(tenant_id)
        if not watch_terms and not include_seeds:
            return _scout_summary(tenant_id, "no_watch_terms")

        queries: list[str] = []
        query_source = "none"
        llm_run_id: str | None = None
        if watch_terms:
            async with build_router(settings) as router:
                proposal = await propose_queries(
                    router, watch_terms, max_queries=DEFAULT_MAX_QUERIES
                )
            queries = [q.query for q in proposal.queries]
            query_source = proposal.source
            if proposal.llm_run is not None:
                llm_run_id = await store.record_llm_run(tenant_id, proposal.llm_run)

        found: list[DiscoveredCandidate] = []
        if queries:
            found.extend(await _search_ahmia(settings, queries))
        if watch_terms:
            crawler = LinkGraphCrawler(
                lambda source_id: build_scout_tor_fetcher(settings, source_id),
                max_depth=settings.scout_link_graph_max_depth,
                max_pages_per_seed=settings.scout_link_graph_max_pages_per_seed,
            )
            found.extend(await crawler.crawl(await store.load_approved_onion_sources(tenant_id)))
        if include_seeds:
            found.extend(seed_candidates(all_seeds()))

        candidates = merge_candidates(found)
        scored = score_candidates(
            candidates,
            watch_terms,
            half_life_days=settings.scout_freshness_half_life_days,
            llm_run_id=llm_run_id if query_source == "llm" else None,
        )[:limit]
        upserted: list[ScoredCandidate] = []
        skipped = 0
        for candidate in scored:
            try:
                await store.upsert_candidate(tenant_id, candidate)
            except ValueError as exc:
                skipped += 1
                log.warning("scout_candidate_skipped", error=type(exc).__name__)
                continue
            upserted.append(candidate)
        return _scout_summary(
            tenant_id,
            "completed",
            queries_proposed=len(queries),
            query_source=query_source,
            candidates_discovered=len(candidates),
            candidates_upserted=len(upserted),
            candidates_skipped=skipped,
            pending_review_count=sum(1 for c in upserted if c.status.value == "pending_review"),
            llm_run_id=llm_run_id,
        )
    finally:
        await store.close()


async def _search_ahmia(settings: SharedSettings, queries: list[str]) -> list[DiscoveredCandidate]:
    found: list[DiscoveredCandidate] = []
    async with build_ahmia_client(settings) as client:
        searcher = AhmiaSearcher(client, max_results=settings.scout_max_query_results)
        for query in queries:
            try:
                found.extend(await searcher.search(query))
            except httpx.HTTPError as exc:
                # Never the exception text: it carries the request URL and so the query.
                log.warning("scout_ahmia_failed", error=type(exc).__name__)
    return found


def _scout_summary(
    tenant_id: str,
    status: str,
    *,
    queries_proposed: int = 0,
    query_source: str = "none",
    candidates_discovered: int = 0,
    candidates_upserted: int = 0,
    candidates_skipped: int = 0,
    pending_review_count: int = 0,
    llm_run_id: str | None = None,
) -> dict[str, Any]:
    return {
        "tenant_id": tenant_id,
        "status": status,
        "queries_proposed": queries_proposed,
        "query_source": query_source,
        "candidates_discovered": candidates_discovered,
        "candidates_upserted": candidates_upserted,
        "candidates_skipped": candidates_skipped,
        "pending_review_count": pending_review_count,
        "llm_run_id": llm_run_id,
        "timestamp": datetime.now(UTC).isoformat(),
    }


# ---------------------------------------------------------------- document parsing


def build_parser_store(settings: SharedSettings) -> ParserStore:
    if not settings.database_url:
        log.warning("parser_store_process_local", reason="DATABASE_URL is not set")
        return InMemoryParserStore()
    return PostgresParserStore(settings.database_url, minio=build_text_reader(settings))


def build_text_reader(settings: SharedSettings) -> ObjectReader | None:
    """None without MinIO: the store then parses the excerpt kept on the document row."""
    if not settings.minio_endpoint:
        log.warning("parser_full_text_unavailable", reason="MINIO_ENDPOINT is not set")
        return None
    from minio import Minio

    secret = settings.minio_root_password
    return Minio(
        settings.minio_endpoint,
        access_key=settings.minio_root_user,
        secret_key=secret.get_secret_value() if secret is not None else "",
        secure=settings.minio_secure,
    )


def _canonical_uuid(value: str, what: str) -> str:
    try:
        return str(uuid.UUID(value))
    except (ValueError, AttributeError, TypeError) as exc:
        raise ValueError(f"{what} must be a UUID") from exc


@app.task(name="sentinelforge.parse_document")
def parse_document(
    tenant_id: str, document_id: str, force_deterministic: bool = False
) -> dict[str, Any]:
    """Extracts grounded findings from one text-bearing raw document and stores them.

    ``status`` is ``not_found`` for a document that does not exist for the tenant or has
    no normalized text. Re-parsing a document adds no duplicate finding."""
    tenant = _canonical_uuid(tenant_id, "tenant_id")
    document = _canonical_uuid(document_id, "document_id")
    summary = asyncio.run(
        _parse_document(get_settings(), tenant, document, bool(force_deterministic))
    )
    log.info(
        "parse_document",
        status=summary["status"],
        extraction_mode=summary["extraction_mode"],
        chunks_processed=summary["chunks_processed"],
        findings_upserted=summary["findings_upserted"],
        dropped_unverified_records=summary["dropped_unverified_records"],
    )
    return summary


async def _parse_document(
    settings: SharedSettings, tenant_id: str, document_id: str, force_deterministic: bool
) -> dict[str, Any]:
    store = build_parser_store(settings)
    try:
        document = await store.load_document(tenant_id, document_id)
        if document is None:
            return _parse_summary(tenant_id, document_id, "not_found")
        if force_deterministic:
            result = await DocumentParser.from_settings(None, settings).parse(
                document_id, document.text, force_deterministic=True
            )
        else:
            async with build_router(settings) as router:
                result = await DocumentParser.from_settings(router, settings).parse(
                    document_id, document.text
                )
        run_ids = [await store.record_llm_run(tenant_id, audit) for audit in result.llm_runs]
        succeeded = next(
            (
                run_id
                for run_id, audit in zip(run_ids, result.llm_runs, strict=True)
                if audit.status.value == "succeeded"
            ),
            None,
        )
        entities, findings = await store.persist_findings(
            tenant_id, document_id, result.findings, succeeded
        )
        return _parse_summary(
            tenant_id,
            document_id,
            "completed",
            extraction_mode=result.extraction_mode,
            text_source=document.source,
            chunks_processed=result.chunks_processed,
            chunks_truncated=result.chunks_truncated,
            entities_upserted=entities,
            findings_upserted=findings,
            dropped_unverified_records=result.dropped_unverified_records,
            llm_run_ids=run_ids,
        )
    finally:
        await store.close()


def _parse_summary(
    tenant_id: str,
    document_id: str,
    status: str,
    *,
    extraction_mode: str | None = None,
    text_source: str | None = None,
    chunks_processed: int = 0,
    chunks_truncated: bool = False,
    entities_upserted: int = 0,
    findings_upserted: int = 0,
    dropped_unverified_records: int = 0,
    llm_run_ids: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "tenant_id": tenant_id,
        "document_id": document_id,
        "status": status,
        "extraction_mode": extraction_mode,
        "text_source": text_source,
        "chunks_processed": chunks_processed,
        "chunks_truncated": chunks_truncated,
        "entities_upserted": entities_upserted,
        "findings_upserted": findings_upserted,
        "dropped_unverified_records": dropped_unverified_records,
        "llm_run_ids": list(llm_run_ids or []),
        "timestamp": datetime.now(UTC).isoformat(),
    }
