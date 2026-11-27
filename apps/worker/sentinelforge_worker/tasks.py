"""Worker tasks. Every argument and result is JSON-serializable."""

from __future__ import annotations

import asyncio
import hashlib
import time
from collections.abc import Awaitable, Callable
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
    ProviderLookupState,
    ProviderLookupStatus,
    StealerExposure,
)
from sentinelforge_shared.tor import CircuitManager, check_tor_health

from .celery_app import app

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
