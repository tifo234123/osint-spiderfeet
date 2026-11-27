"""HTTP clients for the breach and infostealer lookup providers.

Every client degrades to a ``ProviderLookupStatus`` instead of raising: one provider
failing never aborts an aggregated lookup. Details are built from fixed strings and
status codes only, never from exception text, because an httpx error message carries
the request URL and therefore the queried email.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, ClassVar, Final, Literal
from urllib.parse import quote

import httpx
from pydantic import SecretStr
from sentinelforge_shared.config import SharedSettings
from sentinelforge_shared.schemas import (
    BreachHit,
    BreachSourceProvider,
    FindingType,
    ProviderLookupState,
    ProviderLookupStatus,
    PwnedPasswordResponse,
    StealerExposure,
)

from ..logging import get_logger

QueryType = Literal["email", "domain"]

HIBP_BASE_URL: Final = "https://haveibeenpwned.com/api/v3"
PWNED_PASSWORDS_BASE_URL: Final = "https://api.pwnedpasswords.com"
XPOSEDORNOT_BASE_URL: Final = "https://api.xposedornot.com/v1"
LEAKCHECK_BASE_URL: Final = "https://leakcheck.io/api"
HUDSONROCK_BASE_URL: Final = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"

DESCRIPTION_LIMIT: Final = 65536
NAME_LIMIT: Final = 512
EXTERNAL_KEY_LIMIT: Final = 256
DATA_CLASS_LIMIT: Final = 128
COMPUTER_NAME_KEEP: Final = 12
PLAINTEXT_PASSWORD_RISKS: Final = frozenset({"plaintext", "easytocrack"})
STEALER_DATA_CLASSES: Final = ("Email addresses", "Passwords", "Device information")

_SHA1_HEX = re.compile(r"^[0-9A-F]{40}$")
_RANGE_LINE = re.compile(r"^([0-9A-F]{35}):(\d+)$")

log = get_logger(__name__)

LEAKCHECK_FIELD_CLASSES: Final[dict[str, str]] = {
    "address": "Physical addresses",
    "city": "Geographic locations",
    "country": "Geographic locations",
    "dob": "Dates of birth",
    "email": "Email addresses",
    "first_name": "Names",
    "ip": "IP addresses",
    "last_name": "Names",
    "name": "Names",
    "origin": "Website URLs",
    "password": "Passwords",
    "phone": "Phone numbers",
    "state": "Geographic locations",
    "username": "Usernames",
    "zip": "Physical addresses",
}


class ProviderUnavailableError(Exception):
    """Raised only by the Pwned Passwords client, whose caller needs an answer or an error."""

    def __init__(self, status: ProviderLookupState, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


@dataclass(slots=True)
class ProviderResult:
    """One provider's answer. ``evidence`` is the redacted, JSON-safe payload that is
    archived as the raw document; it never holds a password or an API key."""

    status: ProviderLookupStatus
    breaches: list[BreachHit] = field(default_factory=list)
    stealers: list[StealerExposure] = field(default_factory=list)
    has_plaintext_risk: bool = False
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_cache(self) -> dict[str, Any]:
        return {
            "status": self.status.model_dump(mode="json"),
            "breaches": [hit.model_dump(mode="json") for hit in self.breaches],
            "stealers": [s.model_dump(mode="json") for s in self.stealers],
            "has_plaintext_risk": self.has_plaintext_risk,
            "evidence": self.evidence,
        }

    @classmethod
    def from_cache(cls, data: dict[str, Any]) -> ProviderResult:
        status = ProviderLookupStatus.model_validate(data["status"])
        return cls(
            status=status.model_copy(update={"cached": True, "latency_ms": 0.0}),
            breaches=[BreachHit.model_validate(hit) for hit in data.get("breaches", [])],
            stealers=[StealerExposure.model_validate(s) for s in data.get("stealers", [])],
            has_plaintext_risk=bool(data.get("has_plaintext_risk", False)),
            evidence=dict(data.get("evidence", {})),
        )


class MinIntervalLimiter:
    """Spaces calls at least ``interval`` seconds apart across concurrent callers."""

    def __init__(
        self,
        interval: float,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.interval = interval
        self._clock = clock
        self._sleep = sleep
        self._next_allowed: float | None = None
        self._lock: asyncio.Lock | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

    def _current_lock(self) -> asyncio.Lock:
        # A Celery task runs each lookup under its own asyncio.run(); a lock bound to a
        # closed loop would fail on the next contended acquire.
        loop = asyncio.get_running_loop()
        if self._lock is None or self._loop is not loop:
            self._lock = asyncio.Lock()
            self._loop = loop
        return self._lock

    async def wait(self) -> None:
        async with self._current_lock():
            now = self._clock()
            if self._next_allowed is not None and now < self._next_allowed:
                await self._sleep(self._next_allowed - now)
                now = self._clock()
            self._next_allowed = now + self.interval


class BreachProvider:
    provider: ClassVar[BreachSourceProvider]
    supported_query_types: ClassVar[frozenset[str]] = frozenset({"email"})

    def __init__(self, settings: SharedSettings, client: httpx.AsyncClient | None = None) -> None:
        self.settings = settings
        self._client = client

    @asynccontextmanager
    async def _http(self) -> AsyncIterator[httpx.AsyncClient]:
        if self._client is not None:
            yield self._client
            return
        async with httpx.AsyncClient(
            timeout=self.settings.breach_lookup_timeout_seconds, follow_redirects=False
        ) as client:
            yield client

    def _headers(self) -> dict[str, str]:
        return {"user-agent": self.settings.hibp_user_agent, "accept": "application/json"}

    def _status(
        self,
        status: ProviderLookupState,
        started: float,
        *,
        breach_count: int = 0,
        detail: str | None = None,
    ) -> ProviderLookupStatus:
        return ProviderLookupStatus(
            provider=self.provider,
            status=status,
            breach_count=breach_count,
            latency_ms=_elapsed_ms(started),
            detail=detail,
        )

    def _result(self, status: ProviderLookupState, started: float, **kwargs: Any) -> ProviderResult:
        detail = kwargs.pop("detail", None)
        result = ProviderResult(status=self._status(status, started, detail=detail), **kwargs)
        if status == "ok":
            count = len(result.breaches) or len(result.stealers)
            result.status = self._status(status, started, breach_count=count, detail=detail)
        return result

    async def lookup(self, query_type: QueryType, query: str) -> ProviderResult:
        started = time.perf_counter()
        if query_type not in self.supported_query_types:
            return self._result("skipped", started, detail=f"{query_type} queries not supported")
        try:
            result = await self._lookup(query_type, query, started)
        except httpx.TimeoutException:
            result = self._result(
                "timeout",
                started,
                detail=f"no answer within {self.settings.breach_lookup_timeout_seconds}s",
            )
        except httpx.HTTPError as exc:
            result = self._result("error", started, detail=f"network error ({type(exc).__name__})")
        except (ValueError, KeyError, TypeError) as exc:
            result = self._result(
                "error", started, detail=f"unexpected response ({type(exc).__name__})"
            )
        log.info(
            "breach_provider_lookup",
            provider=self.provider.value,
            status=result.status.status,
            breach_count=result.status.breach_count,
            latency_ms=result.status.latency_ms,
        )
        return result

    async def _lookup(self, query_type: QueryType, query: str, started: float) -> ProviderResult:
        raise NotImplementedError

    def _http_failure(self, response: httpx.Response, started: float) -> ProviderResult | None:
        """The shared mapping of non-2xx answers, or ``None`` for a 2xx."""
        if response.status_code == 429:
            return self._result("rate_limited", started, detail=_retry_after_detail(response))
        if response.is_success:
            return None
        return self._result("error", started, detail=f"HTTP {response.status_code}")


# ---------------------------------------------------------------- HIBP


class HIBPClient(BreachProvider):
    provider = BreachSourceProvider.HIBP

    def __init__(
        self,
        settings: SharedSettings,
        client: httpx.AsyncClient | None = None,
        *,
        limiter: MinIntervalLimiter | None = None,
    ) -> None:
        super().__init__(settings, client)
        self.limiter = limiter or MinIntervalLimiter(settings.hibp_rate_limit_seconds)

    @property
    def configured(self) -> bool:
        return self.settings.hibp_api_key is not None

    async def lookup(self, query_type: QueryType, query: str) -> ProviderResult:
        if query_type == "email" and not self.configured:
            return self._result(
                "unconfigured", time.perf_counter(), detail="HIBP_API_KEY is not set"
            )
        return await super().lookup(query_type, query)

    async def _lookup(self, query_type: QueryType, query: str, started: float) -> ProviderResult:
        key = self.settings.hibp_api_key
        assert key is not None  # noqa: S101 - guarded by lookup()
        headers = {**self._headers(), "hibp-api-key": key.get_secret_value()}
        await self.limiter.wait()
        async with self._http() as http:
            response = await http.get(
                f"{HIBP_BASE_URL}/breachedaccount/{quote(query, safe='')}",
                params={"truncateResponse": "false"},
                headers=headers,
            )
        if response.status_code == 404:
            return self._result("not_found", started)
        if response.status_code in (401, 403):
            return self._result("error", started, detail="HIBP API key rejected")
        failure = self._http_failure(response, started)
        if failure is not None:
            return failure
        payload = response.json()
        if not isinstance(payload, list):
            raise TypeError("breachedaccount answer is not a list")
        hits = [self._hit(item) for item in payload if isinstance(item, dict) and item.get("Name")]
        if not hits:
            return self._result("not_found", started)
        evidence = {"breaches": [hit_evidence(hit) for hit in hits]}
        return self._result("ok", started, breaches=hits, evidence=evidence)

    def _hit(self, item: dict[str, Any]) -> BreachHit:
        name = _text(item.get("Name"), NAME_LIMIT)
        return BreachHit(
            source_provider=self.provider,
            external_key=_text(name, EXTERNAL_KEY_LIMIT),
            name=name,
            title=_text(item.get("Title"), NAME_LIMIT) or name,
            domain=_optional_text(item.get("Domain")),
            breach_date=_optional_text(item.get("BreachDate")),
            added_date=_optional_text(item.get("AddedDate")),
            pwn_count=_non_negative_int(item.get("PwnCount")),
            description=_text(item.get("Description"), DESCRIPTION_LIMIT),
            data_classes=clean_data_classes(_string_list(item.get("DataClasses"))),
            is_verified=bool(item.get("IsVerified", False)),
            is_sensitive=bool(item.get("IsSensitive", False)),
        )


# ---------------------------------------------------------------- Pwned Passwords


@dataclass(frozen=True, slots=True)
class _Sha1Split:
    prefix: str
    suffix: str = field(repr=False)


class PwnedPasswordsClient:
    """k-anonymity range lookup: only the five-character SHA-1 prefix leaves the process."""

    def __init__(self, settings: SharedSettings, client: httpx.AsyncClient | None = None) -> None:
        self.settings = settings
        self._client = client

    @staticmethod
    def split_hash(
        *,
        sha1_prefix: str | None = None,
        sha1_suffix: str | None = None,
        password: SecretStr | None = None,
    ) -> _Sha1Split:
        if sha1_prefix is not None and sha1_suffix is not None:
            digest = (sha1_prefix + sha1_suffix).upper()
        elif password is not None and password.get_secret_value():
            # SHA-1 is what the Pwned Passwords corpus is keyed by, not a storage hash.
            digest = (
                hashlib.sha1(password.get_secret_value().encode("utf-8"), usedforsecurity=False)
                .hexdigest()
                .upper()
            )
        else:
            raise ValueError("either sha1_prefix and sha1_suffix or password must be provided")
        if not _SHA1_HEX.fullmatch(digest):
            raise ValueError("SHA-1 prefix and suffix must form 40 hex characters")
        return _Sha1Split(prefix=digest[:5], suffix=digest[5:])

    async def check(
        self,
        *,
        sha1_prefix: str | None = None,
        sha1_suffix: str | None = None,
        password: SecretStr | None = None,
    ) -> PwnedPasswordResponse:
        split = self.split_hash(sha1_prefix=sha1_prefix, sha1_suffix=sha1_suffix, password=password)
        started = time.perf_counter()
        try:
            text = await self._fetch_range(split.prefix)
        except httpx.TimeoutException as exc:
            raise ProviderUnavailableError("timeout", "Pwned Passwords did not answer") from exc
        except httpx.HTTPError as exc:
            raise ProviderUnavailableError(
                "error", f"Pwned Passwords unreachable ({type(exc).__name__})"
            ) from exc
        count = parse_range_response(text, split.suffix)
        log.info(
            "pwned_password_check",
            prefix=split.prefix,
            pwned=count > 0,
            latency_ms=_elapsed_ms(started),
        )
        return PwnedPasswordResponse(pwned=count > 0, count=count, checked_prefix=split.prefix)

    async def fetch_range(self, sha1_prefix: str) -> dict[str, int]:
        """Return ``{SUFFIX: count}`` for a 5-char SHA-1 prefix so browser clients
        can complete true end-to-end k-anonymity matching locally without ever
        sending the 35-char suffix to SentinelForge."""
        prefix = sha1_prefix.strip().upper()
        if not re.fullmatch(r"[0-9A-F]{5}", prefix):
            raise ValueError("sha1_prefix must be exactly 5 hex characters")
        started = time.perf_counter()
        try:
            text = await self._fetch_range(prefix)
        except httpx.TimeoutException as exc:
            raise ProviderUnavailableError("timeout", "Pwned Passwords did not answer") from exc
        except httpx.HTTPError as exc:
            raise ProviderUnavailableError(
                "error", f"Pwned Passwords unreachable ({type(exc).__name__})"
            ) from exc
        suffix_counts: dict[str, int] = {}
        for line in text.splitlines():
            match = _RANGE_LINE.fullmatch(line.strip().upper())
            if match is None:
                continue
            count = int(match.group(2))
            if count > 0:
                suffix_counts[match.group(1)] = count
        log.info(
            "pwned_password_range",
            prefix=prefix,
            entries=len(suffix_counts),
            latency_ms=_elapsed_ms(started),
        )
        return suffix_counts

    async def _fetch_range(self, prefix: str) -> str:
        headers = {"user-agent": self.settings.hibp_user_agent, "Add-Padding": "true"}
        url = f"{PWNED_PASSWORDS_BASE_URL}/range/{prefix}"
        if self._client is not None:
            response = await self._client.get(url, headers=headers)
        else:
            async with httpx.AsyncClient(
                timeout=self.settings.breach_lookup_timeout_seconds
            ) as client:
                response = await client.get(url, headers=headers)
        if response.status_code == 429:
            raise ProviderUnavailableError("rate_limited", _retry_after_detail(response))
        if not response.is_success:
            raise ProviderUnavailableError("error", f"HTTP {response.status_code}")
        return response.text


def parse_range_response(text: str, suffix: str) -> int:
    """Count for ``suffix`` in a range answer; padding lines carry a count of 0."""
    wanted = suffix.upper()
    for line in text.splitlines():
        match = _RANGE_LINE.fullmatch(line.strip().upper())
        if match is None:
            continue
        count = int(match.group(2))
        if count > 0 and match.group(1) == wanted:
            return count
    return 0


# ---------------------------------------------------------------- XposedOrNot


class XposedOrNotClient(BreachProvider):
    provider = BreachSourceProvider.XPOSEDORNOT

    async def _lookup(self, query_type: QueryType, query: str, started: float) -> ProviderResult:
        async with self._http() as http:
            response = await http.get(
                f"{XPOSEDORNOT_BASE_URL}/breach-analytics",
                params={"email": query},
                headers=self._headers(),
            )
            if response.status_code == 404:
                return await self._check_email(http, query, started)
            failure = self._http_failure(response, started)
            if failure is not None:
                return failure
            payload = response.json()
            if not isinstance(payload, dict):
                raise TypeError("breach-analytics answer is not an object")
            hits, plaintext = self._breach_hits(payload)
            pastes = self._paste_hits(payload)
            if not hits and not pastes:
                return await self._check_email(http, query, started)
        breaches = [*hits, *pastes]
        evidence = {"breaches": [hit_evidence(hit) for hit in breaches]}
        return self._result(
            "ok", started, breaches=breaches, has_plaintext_risk=plaintext, evidence=evidence
        )

    async def _check_email(
        self, http: httpx.AsyncClient, query: str, started: float
    ) -> ProviderResult:
        response = await http.get(
            f"{XPOSEDORNOT_BASE_URL}/check-email/{quote(query, safe='')}",
            headers=self._headers(),
        )
        if response.status_code == 404:
            return self._result("not_found", started)
        failure = self._http_failure(response, started)
        if failure is not None:
            return failure
        payload = response.json()
        names: list[str] = []
        raw = payload.get("breaches") if isinstance(payload, dict) else None
        for group in raw if isinstance(raw, list) else []:
            for name in group if isinstance(group, list) else [group]:
                text = _text(name, NAME_LIMIT)
                if text and text not in names:
                    names.append(text)
        if not names:
            return self._result("not_found", started)
        hits = [
            BreachHit(
                source_provider=self.provider,
                external_key=_text(name, EXTERNAL_KEY_LIMIT),
                name=name,
                title=name,
            )
            for name in names
        ]
        evidence = {"breaches": [hit_evidence(hit) for hit in hits]}
        return self._result("ok", started, breaches=hits, evidence=evidence)

    def _breach_hits(self, payload: dict[str, Any]) -> tuple[list[BreachHit], bool]:
        if payload.get("Error"):
            return [], False
        exposed = payload.get("ExposedBreaches")
        details = exposed.get("breaches_details") if isinstance(exposed, dict) else None
        hits: list[BreachHit] = []
        plaintext = False
        seen: set[str] = set()
        for item in details if isinstance(details, list) else []:
            if not isinstance(item, dict):
                continue
            name = _text(item.get("breach"), NAME_LIMIT)
            if not name or name in seen:
                continue
            seen.add(name)
            risk = _optional_text(item.get("password_risk"))
            if risk is not None and risk.lower() in PLAINTEXT_PASSWORD_RISKS:
                plaintext = True
            hits.append(
                BreachHit(
                    source_provider=self.provider,
                    external_key=_text(name, EXTERNAL_KEY_LIMIT),
                    name=name,
                    title=name,
                    domain=_optional_text(item.get("domain")),
                    breach_date=_optional_text(item.get("xposed_date")),
                    added_date=_optional_text(item.get("added")),
                    pwn_count=_non_negative_int(item.get("xposed_records")),
                    description=_text(item.get("details"), DESCRIPTION_LIMIT),
                    data_classes=clean_data_classes(
                        _text(part, DATA_CLASS_LIMIT)
                        for part in str(item.get("xposed_data") or "").split(";")
                    ),
                    is_verified=str(item.get("verified", "")).strip().lower() == "yes",
                    industry=_optional_text(item.get("industry")),
                    password_risk=risk,
                    references=_references(item.get("references")),
                )
            )
        return hits, plaintext

    def _paste_hits(self, payload: dict[str, Any]) -> list[BreachHit]:
        summary = payload.get("PastesSummary")
        count = _non_negative_int(summary.get("cnt")) if isinstance(summary, dict) else 0
        pastes = payload.get("ExposedPastes")
        if isinstance(pastes, list):
            count = max(count, len(pastes))
        if count == 0:
            return []
        return [
            BreachHit(
                source_provider=self.provider,
                external_key="pastes",
                name="Pastes",
                title="Exposure in public pastes",
                pwn_count=count,
                data_classes=["Email addresses"],
                finding_type=FindingType.PASTE_LEAK,
            )
        ]


# ---------------------------------------------------------------- LeakCheck


class LeakCheckPublicClient(BreachProvider):
    provider = BreachSourceProvider.LEAKCHECK

    async def _lookup(self, query_type: QueryType, query: str, started: float) -> ProviderResult:
        async with self._http() as http:
            response = await http.get(
                f"{LEAKCHECK_BASE_URL}/public", params={"check": query}, headers=self._headers()
            )
        if response.status_code == 404:
            return self._result("not_found", started)
        failure = self._http_failure(response, started)
        if failure is not None:
            return failure
        payload = response.json()
        if not isinstance(payload, dict):
            raise TypeError("leakcheck answer is not an object")
        if payload.get("success") is not True:
            error = str(payload.get("error") or "").strip().lower()
            if "not found" in error:
                return self._result("not_found", started)
            if "limit" in error:
                return self._result("rate_limited", started, detail="LeakCheck limit reached")
            return self._result("error", started, detail="LeakCheck reported a failure")
        sources = payload.get("sources")
        if _non_negative_int(payload.get("found")) == 0 or not isinstance(sources, list):
            return self._result("not_found", started)
        classes = clean_data_classes(
            ["Email addresses", *(_leakcheck_class(f) for f in _string_list(payload.get("fields")))]
        )
        hits: list[BreachHit] = []
        seen: set[str] = set()
        for source in sources:
            if not isinstance(source, dict):
                continue
            name = _text(source.get("name"), NAME_LIMIT)
            if not name or name in seen:
                continue
            seen.add(name)
            hits.append(
                BreachHit(
                    source_provider=self.provider,
                    external_key=_text(name, EXTERNAL_KEY_LIMIT),
                    name=name,
                    title=name,
                    breach_date=_optional_text(source.get("date")),
                    data_classes=list(classes),
                )
            )
        if not hits:
            return self._result("not_found", started)
        evidence = {"breaches": [hit_evidence(hit) for hit in hits]}
        return self._result("ok", started, breaches=hits, evidence=evidence)


def _leakcheck_class(field_name: str) -> str:
    key = field_name.strip().lower()
    return LEAKCHECK_FIELD_CLASSES.get(key, key.replace("_", " ").capitalize())


# ---------------------------------------------------------------- Hudson Rock


class HudsonRockClient(BreachProvider):
    """Infostealer exposure. Only an allowlist of fields is read from each stealer
    record, so credentials the API returns (``top_passwords``, ``top_logins``) are
    dropped before anything is cached, persisted or returned."""

    provider = BreachSourceProvider.HUDSONROCK
    supported_query_types = frozenset({"email", "domain"})

    async def _lookup(self, query_type: QueryType, query: str, started: float) -> ProviderResult:
        endpoint, param = (
            ("search-by-email", "email")
            if query_type == "email"
            else ("search-by-domain", "domain")
        )
        async with self._http() as http:
            response = await http.get(
                f"{HUDSONROCK_BASE_URL}/{endpoint}", params={param: query}, headers=self._headers()
            )
        if response.status_code == 404:
            return self._result("not_found", started)
        failure = self._http_failure(response, started)
        if failure is not None:
            return failure
        payload = response.json()
        if not isinstance(payload, dict):
            raise TypeError("hudsonrock answer is not an object")
        raw_stealers = payload.get("stealers")
        stealers = [
            redact_stealer(item)
            for item in (raw_stealers if isinstance(raw_stealers, list) else [])
            if isinstance(item, dict)
        ]
        hits = [self._stealer_hit(s) for s in stealers]
        if not stealers and query_type == "domain":
            domain_hit = self._domain_hit(payload)
            if domain_hit is not None:
                hits.append(domain_hit)
        if not hits:
            return self._result("not_found", started)
        evidence = {
            "stealers": [s.model_dump(mode="json") for s in stealers],
            "breaches": [hit_evidence(hit) for hit in hits],
        }
        return self._result("ok", started, breaches=hits, stealers=stealers, evidence=evidence)

    def _stealer_hit(self, stealer: StealerExposure) -> BreachHit:
        fingerprint = hashlib.sha256(
            "|".join(
                [
                    stealer.date_compromised or "",
                    stealer.computer_name_redacted or "",
                    stealer.operating_system or "",
                ]
            ).encode("utf-8")
        ).hexdigest()[:16]
        when = stealer.date_compromised or "unknown date"
        services = stealer.total_corporate_services + stealer.total_user_services
        return BreachHit(
            source_provider=self.provider,
            external_key=f"stealer:{fingerprint}",
            name="Infostealer infection",
            title=f"Infostealer infection ({when})",
            breach_date=stealer.date_compromised,
            pwn_count=services,
            description=(
                f"A device running {stealer.operating_system or 'an unknown OS'} was infected "
                f"by an infostealer; {services} service credentials were captured."
            ),
            data_classes=list(STEALER_DATA_CLASSES),
            is_verified=True,
            is_sensitive=True,
            finding_type=FindingType.STEALER_LOG,
        )

    def _domain_hit(self, payload: dict[str, Any]) -> BreachHit | None:
        employees = _non_negative_int(payload.get("employees"))
        users = _non_negative_int(payload.get("users"))
        third_parties = _non_negative_int(payload.get("third_parties"))
        total = employees + users + third_parties
        if total == 0:
            return None
        return BreachHit(
            source_provider=self.provider,
            external_key="domain-stealers",
            name="Infostealer exposure",
            title="Infostealer infections touching this domain",
            pwn_count=total,
            description=(
                f"{employees} employee, {users} user and {third_parties} third-party "
                "infostealer infections reference this domain."
            ),
            data_classes=list(STEALER_DATA_CLASSES),
            is_verified=True,
            is_sensitive=True,
            finding_type=FindingType.STEALER_LOG,
        )


def redact_stealer(item: dict[str, Any]) -> StealerExposure:
    return StealerExposure(
        date_compromised=_optional_text(item.get("date_compromised")),
        operating_system=_optional_text(item.get("operating_system")),
        computer_name_redacted=redact_computer_name(item.get("computer_name")),
        total_corporate_services=_non_negative_int(item.get("total_corporate_services")),
        total_user_services=_non_negative_int(item.get("total_user_services")),
        antiviruses=clean_data_classes(_string_list(item.get("antiviruses"))),
    )


def redact_computer_name(value: Any) -> str | None:
    name = _optional_text(value)
    if name is None:
        return None
    if len(name) > COMPUTER_NAME_KEEP:
        return name[:COMPUTER_NAME_KEEP] + "***"
    if "*" in name:
        return name  # already masked by the provider
    return name[: max(1, len(name) // 2)] + "***"


# ---------------------------------------------------------------- registry


DEFAULT_PROVIDER_ORDER: Final = (
    BreachSourceProvider.XPOSEDORNOT,
    BreachSourceProvider.LEAKCHECK,
    BreachSourceProvider.HUDSONROCK,
    BreachSourceProvider.HIBP,
)


def build_providers(
    settings: SharedSettings, client: httpx.AsyncClient | None = None
) -> dict[BreachSourceProvider, BreachProvider]:
    return {
        BreachSourceProvider.XPOSEDORNOT: XposedOrNotClient(settings, client),
        BreachSourceProvider.LEAKCHECK: LeakCheckPublicClient(settings, client),
        BreachSourceProvider.HUDSONROCK: HudsonRockClient(settings, client),
        BreachSourceProvider.HIBP: HIBPClient(settings, client),
    }


# ---------------------------------------------------------------- helpers


def clean_data_classes(values: Iterable[str]) -> list[str]:
    """Trimmed, case-insensitively unique, at most 128 characters: the shape the
    ``data_classes`` check of ``breach_events`` and ``breach_accounts`` accepts."""
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        text = " ".join(str(value).split())[:DATA_CLASS_LIMIT].strip()
        if text and text.lower() not in seen:
            seen.add(text.lower())
            result.append(text)
    return result


def hit_evidence(hit: BreachHit) -> dict[str, Any]:
    """The JSON form of a hit as it is archived; evidence spans point into it."""
    return hit.model_dump(
        mode="json", exclude={"evidence_document_id", "finding_id"}, exclude_defaults=False
    )


def _references(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    return [ref for ref in _string_list(value) if ref]


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [
        str(item).strip() for item in value if isinstance(item, str | int) and str(item).strip()
    ]


def _text(value: Any, limit: int) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _optional_text(value: Any) -> str | None:
    text = _text(value, NAME_LIMIT)
    return text or None


def _non_negative_int(value: Any) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return 0
    return max(0, number)


def _retry_after_detail(response: httpx.Response) -> str:
    raw = response.headers.get("retry-after", "").strip()
    if raw.isdigit():
        return f"rate limited; retry after {int(raw)}s"
    return "rate limited"


def _elapsed_ms(started: float) -> float:
    return round(max(0.0, (time.perf_counter() - started) * 1000), 1)


__all__ = [
    "DEFAULT_PROVIDER_ORDER",
    "BreachProvider",
    "HIBPClient",
    "HudsonRockClient",
    "LeakCheckPublicClient",
    "MinIntervalLimiter",
    "ProviderResult",
    "ProviderUnavailableError",
    "PwnedPasswordsClient",
    "QueryType",
    "XposedOrNotClient",
    "build_providers",
    "clean_data_classes",
    "hit_evidence",
    "parse_range_response",
    "redact_computer_name",
    "redact_stealer",
]
