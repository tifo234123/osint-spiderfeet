"""Aggregated breach lookup: provider fan-out, Redis cache, merge, risk and persistence.

Persistence is best effort. A lookup always answers from the providers; when the
database is unconfigured, unmigrated or down, the response says ``persisted=false``.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import re
import time
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any, Final, Protocol

import httpx
import redis.asyncio as aioredis
import sqlalchemy as sa
from minio import Minio
from minio.error import S3Error
from pydantic import SecretStr
from sentinelforge_shared.breach_normalize import (
    classify_lookup_query,
    compute_exposure_risk,
    normalize_domain,
    normalize_email,
)
from sentinelforge_shared.config import SharedSettings
from sentinelforge_shared.schemas import (
    AuditActorType,
    BreachEventSummary,
    BreachHit,
    BreachListResponse,
    BreachLookupRequest,
    BreachLookupResponse,
    BreachSourceProvider,
    EntityType,
    FindingStatus,
    FindingType,
    NetworkTier,
    ProviderLookupStatus,
    PwnedPasswordResponse,
    SourceType,
    StealerExposure,
)
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from ..db.models import AuditLog, BreachAccount, BreachEvent, Entity, Finding, RawDocument, Source
from ..db.session import create_engine, create_session_factory
from ..logging import get_logger
from ..probes import ErrorSanitizer
from ..seed import DEV_TENANT_ID, severity_for
from .providers import (
    DEFAULT_PROVIDER_ORDER,
    PLAINTEXT_PASSWORD_RISKS,
    BreachProvider,
    ProviderResult,
    PwnedPasswordsClient,
    QueryType,
    build_providers,
    clean_data_classes,
    hit_evidence,
)

CACHE_PREFIX: Final = "sf:breach:v1"
CACHEABLE_STATES: Final = frozenset({"ok", "not_found"})
# After a Redis failure the cache is bypassed for this long instead of paying the
# connect timeout on every lookup.
CACHE_RETRY_SECONDS: Final = 30.0
CACHE_SOCKET_TIMEOUT_SECONDS: Final = 0.5
SCORER_VERSION: Final = "breach-risk-1"
LIST_LIMIT_MAX: Final = 200
EVIDENCE_EXCERPT_LIMIT: Final = 4096
# Fixed namespace so a row's id depends only on the tenant and its natural key.
LOOKUP_NAMESPACE: Final = uuid.UUID("3b8f9a52-0d1e-4c7a-9f64-2a5e7c1d9b03")

PROVIDER_SOURCES: Final[dict[BreachSourceProvider, tuple[str, str]]] = {
    BreachSourceProvider.HIBP: ("Have I Been Pwned API v3", "https://haveibeenpwned.com/api/v3"),
    BreachSourceProvider.XPOSEDORNOT: ("XposedOrNot API", "https://api.xposedornot.com/v1"),
    BreachSourceProvider.LEAKCHECK: ("LeakCheck public API", "https://leakcheck.io/api/public"),
    BreachSourceProvider.HUDSONROCK: (
        "Hudson Rock Cavalier OSINT",
        "https://cavalier.hudsonrock.com/api/json/v2/osint-tools",
    ),
}

_DATE_PREFIX = re.compile(r"^(\d{4})(?:-(\d{1,2}))?(?:-(\d{1,2}))?")
_NAME_SUFFIX = re.compile(r"\.[a-z]{2,}$")
_NON_ALNUM = re.compile(r"[^a-z0-9]+")

log = get_logger(__name__)

EvidenceWriter = Callable[[str, str, bytes, str], Awaitable[None]]


class DatabaseUnavailableError(Exception):
    pass


# ---------------------------------------------------------------- cache


class BreachCache(Protocol):
    async def get(self, key: str) -> str | None: ...

    async def set(self, key: str, value: str, ttl_seconds: int) -> None: ...

    async def aclose(self) -> None: ...


def cache_key(provider: BreachSourceProvider, query_type: str, normalized_query: str) -> str:
    """Keys carry a digest of the query, never the email or domain itself."""
    digest = hashlib.sha256(normalized_query.encode("utf-8")).hexdigest()
    return f"{CACHE_PREFIX}:{provider.value}:{query_type}:{digest}"


class RedisBreachCache:
    def __init__(self, redis_url: str, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._url = redis_url
        self._clock = clock
        self._client: aioredis.Redis | None = None
        self._disabled_until = 0.0

    def _redis(self) -> aioredis.Redis | None:
        if self._clock() < self._disabled_until:
            return None
        if self._client is None:
            self._client = aioredis.from_url(
                self._url,
                socket_connect_timeout=CACHE_SOCKET_TIMEOUT_SECONDS,
                socket_timeout=CACHE_SOCKET_TIMEOUT_SECONDS,
                decode_responses=True,
            )
        return self._client

    def _failed(self, operation: str, exc: Exception) -> None:
        self._disabled_until = self._clock() + CACHE_RETRY_SECONDS
        log.warning("breach_cache_unavailable", operation=operation, error=type(exc).__name__)

    async def get(self, key: str) -> str | None:
        client = self._redis()
        if client is None:
            return None
        try:
            value = await client.get(key)
        except Exception as exc:
            self._failed("get", exc)
            return None
        return value if isinstance(value, str) else None

    async def set(self, key: str, value: str, ttl_seconds: int) -> None:
        client = self._redis()
        if client is None:
            return
        try:
            await client.set(key, value, ex=ttl_seconds)
        except Exception as exc:
            self._failed("set", exc)

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None


# ---------------------------------------------------------------- evidence objects


def minio_evidence_writer(settings: SharedSettings) -> EvidenceWriter | None:
    """Content-addressed PUT into the evidence bucket, or ``None`` without MinIO."""
    if not settings.minio_endpoint:
        return None
    password = settings.minio_root_password
    endpoint = settings.minio_endpoint.removeprefix("http://").removeprefix("https://")
    client = Minio(
        endpoint.rstrip("/"),
        access_key=settings.minio_root_user,
        secret_key=password.get_secret_value() if password else "",
        secure=settings.minio_secure,
    )

    def put(bucket: str, key: str, body: bytes, content_type: str) -> None:
        digest = hashlib.sha256(body).hexdigest()
        try:
            client.stat_object(bucket, key)
        except S3Error as exc:
            if exc.code != "NoSuchKey":
                raise
        else:
            return
        client.put_object(
            bucket,
            key,
            io.BytesIO(body),
            len(body),
            content_type=content_type,
            metadata={"sf-sha256": digest},
        )

    async def write(bucket: str, key: str, body: bytes, content_type: str) -> None:
        await asyncio.to_thread(put, bucket, key, body, content_type)

    return write


# ---------------------------------------------------------------- merge


@dataclass(frozen=True, slots=True)
class MergedLookup:
    breaches: list[BreachHit]
    stealers: list[StealerExposure]
    breach_count: int
    data_classes: list[str]
    has_plaintext_risk: bool


def breach_identity(hit: BreachHit) -> str:
    """Providers spell one breach differently ("Adobe", "Adobe.com", "adobe")."""
    name = _NAME_SUFFIX.sub("", hit.name.strip().lower())
    return _NON_ALNUM.sub("", name) or hit.external_key.lower()


def merge_results(results: Sequence[ProviderResult]) -> MergedLookup:
    """Keeps one hit per provider and breach, so provenance survives; ``breach_count``
    counts distinct breaches across providers, stealer infections excluded."""
    breaches: list[BreachHit] = []
    seen: set[tuple[str, str]] = set()
    stealers: list[StealerExposure] = []
    plaintext = False
    for result in results:
        plaintext = plaintext or result.has_plaintext_risk
        stealers.extend(result.stealers)
        for hit in result.breaches:
            key = (hit.source_provider.value, hit.external_key)
            if key in seen:
                continue
            seen.add(key)
            breaches.append(hit)
            if hit.password_risk and hit.password_risk.lower() in PLAINTEXT_PASSWORD_RISKS:
                plaintext = True
    breaches.sort(key=lambda h: (h.breach_date or "", h.source_provider.value), reverse=True)
    identities = {
        breach_identity(hit) for hit in breaches if hit.finding_type is not FindingType.STEALER_LOG
    }
    classes = sorted(
        clean_data_classes(dc for hit in breaches for dc in hit.data_classes), key=str.lower
    )
    return MergedLookup(
        breaches=breaches,
        stealers=stealers,
        breach_count=len(identities),
        data_classes=classes,
        has_plaintext_risk=plaintext,
    )


# ---------------------------------------------------------------- service


class BreachLookupService:
    def __init__(
        self,
        settings: SharedSettings,
        *,
        providers: dict[BreachSourceProvider, BreachProvider] | None = None,
        pwned_passwords: PwnedPasswordsClient | None = None,
        cache: BreachCache | None = None,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        evidence_writer: EvidenceWriter | None = None,
        tenant_id: uuid.UUID = DEV_TENANT_ID,
        http_client: httpx.AsyncClient | None = None,
        engine: AsyncEngine | None = None,
    ) -> None:
        self.settings = settings
        self.providers = providers if providers is not None else build_providers(settings)
        self.pwned_passwords = pwned_passwords or PwnedPasswordsClient(settings, http_client)
        self.cache = cache
        self.session_factory = session_factory
        self.evidence_writer = evidence_writer
        self.tenant_id = tenant_id
        self._sanitize = ErrorSanitizer(settings)
        self._owned_client = http_client
        self._engine = engine

    @classmethod
    def from_settings(cls, settings: SharedSettings) -> BreachLookupService:
        client = httpx.AsyncClient(
            timeout=settings.breach_lookup_timeout_seconds, follow_redirects=False
        )
        cache: BreachCache | None = None
        if settings.redis_url and settings.breach_cache_ttl_seconds > 0:
            cache = RedisBreachCache(settings.redis_url)
        engine: AsyncEngine | None = None
        factory: async_sessionmaker[AsyncSession] | None = None
        if settings.database_url:
            engine = create_engine(settings, pool_size=2, max_overflow=2)
            factory = create_session_factory(engine)
        return cls(
            settings,
            providers=build_providers(settings, client),
            cache=cache,
            session_factory=factory,
            evidence_writer=minio_evidence_writer(settings),
            http_client=client,
            engine=engine,
        )

    async def aclose(self) -> None:
        if self.cache is not None:
            await self.cache.aclose()
        if self._owned_client is not None:
            await self._owned_client.aclose()
        if self._engine is not None:
            await self._engine.dispose()

    # -------------------------------------------------------------- lookup

    def selected_providers(
        self, requested: Sequence[BreachSourceProvider] | None
    ) -> list[BreachSourceProvider]:
        order = list(dict.fromkeys(requested)) if requested else list(DEFAULT_PROVIDER_ORDER)
        return [p for p in order if p in self.providers]

    async def lookup(
        self,
        request: BreachLookupRequest,
        *,
        session: AsyncSession | None = None,
        request_id: str | None = None,
    ) -> BreachLookupResponse:
        """Raises ``ValueError`` when the query is neither an email nor a domain."""
        query_type, query = classify_lookup_query(request.query)
        checked_at = datetime.now(UTC)
        selected = self.selected_providers(request.providers)
        results = list(
            await asyncio.gather(
                *(
                    self._provider_lookup(p, query_type, query, request.bypass_cache)
                    for p in selected
                )
            )
        )
        merged = merge_results(results)
        score, label, breakdown = compute_exposure_risk(
            merged.breach_count,
            len(merged.stealers),
            merged.data_classes,
            merged.has_plaintext_risk,
        )
        response = BreachLookupResponse(
            query=query,
            query_type=query_type,
            breached=merged.breach_count > 0 or bool(merged.stealers),
            breach_count=merged.breach_count,
            stealer_count=len(merged.stealers),
            risk_score=score,
            risk_label=label,
            risk_breakdown=breakdown,
            exposed_data_classes=merged.data_classes,
            breaches=merged.breaches,
            stealers=merged.stealers,
            providers=[r.status for r in results],
            persisted=False,
            checked_at=checked_at,
        )
        if request.persist and (merged.breaches or merged.stealers):
            response = await self._persist(response, results, session, request_id)
        log.info(
            "breach_lookup",
            query_sha256=_sha256(query),
            query_type=query_type,
            breach_count=response.breach_count,
            stealer_count=response.stealer_count,
            risk_label=response.risk_label,
            persisted=response.persisted,
            providers={s.provider.value: s.status for s in response.providers},
        )
        return response

    async def _provider_lookup(
        self, provider: BreachSourceProvider, query_type: QueryType, query: str, bypass: bool
    ) -> ProviderResult:
        key = cache_key(provider, query_type, query)
        use_cache = self.cache is not None and self.settings.breach_cache_ttl_seconds > 0
        if use_cache and not bypass and self.cache is not None:
            cached = await self.cache.get(key)
            if cached is not None:
                try:
                    return ProviderResult.from_cache(json.loads(cached))
                except (ValueError, KeyError, TypeError):
                    log.warning("breach_cache_entry_invalid", provider=provider.value)
        try:
            result = await self.providers[provider].lookup(query_type, query)
        except Exception as exc:
            # A provider bug must not take the aggregated lookup down with it.
            log.error("breach_provider_failed", provider=provider.value, error=type(exc).__name__)
            result = ProviderResult(
                status=ProviderLookupStatus(
                    provider=provider, status="error", detail="provider failed unexpectedly"
                )
            )
        if use_cache and self.cache is not None and result.status.status in CACHEABLE_STATES:
            await self.cache.set(
                key, json.dumps(result.to_cache()), self.settings.breach_cache_ttl_seconds
            )
        return result

    async def _persist(
        self,
        response: BreachLookupResponse,
        results: Sequence[ProviderResult],
        session: AsyncSession | None,
        request_id: str | None,
    ) -> BreachLookupResponse:
        if session is None and self.session_factory is None:
            return response
        budget = max(5.0, self.settings.breach_lookup_timeout_seconds)
        try:
            if session is not None:
                async with session.begin_nested():
                    links = await asyncio.wait_for(
                        self._write(session, response, results, request_id), timeout=budget
                    )
            else:
                assert self.session_factory is not None  # noqa: S101 - checked above
                async with self.session_factory() as own, own.begin():
                    links = await asyncio.wait_for(
                        self._write(own, response, results, request_id), timeout=budget
                    )
        except Exception as exc:
            log.warning("breach_persist_failed", error=self._sanitize.describe(exc))
            return response
        breaches = [
            hit.model_copy(
                update={
                    "evidence_document_id": str(links[(hit.source_provider, hit.external_key)][0]),
                    "finding_id": str(links[(hit.source_provider, hit.external_key)][1]),
                }
            )
            if (hit.source_provider, hit.external_key) in links
            else hit
            for hit in response.breaches
        ]
        return response.model_copy(update={"breaches": breaches, "persisted": True})

    async def _write(
        self,
        session: AsyncSession,
        response: BreachLookupResponse,
        results: Sequence[ProviderResult],
        request_id: str | None,
    ) -> dict[tuple[BreachSourceProvider, str], tuple[uuid.UUID, uuid.UUID]]:
        return await persist_lookup(
            session,
            tenant_id=self.tenant_id,
            bucket=self.settings.minio_bucket_evidence,
            response=response,
            results=results,
            request_id=request_id,
            evidence_writer=self.evidence_writer,
        )

    # -------------------------------------------------------------- passwords

    async def check_password(
        self,
        *,
        sha1_prefix: str | None = None,
        sha1_suffix: str | None = None,
        password: SecretStr | None = None,
    ) -> PwnedPasswordResponse:
        return await self.pwned_passwords.check(
            sha1_prefix=sha1_prefix, sha1_suffix=sha1_suffix, password=password
        )

    async def fetch_password_range(self, sha1_prefix: str) -> dict[str, Any]:
        prefix = sha1_prefix.strip().upper()
        suffix_counts = await self.pwned_passwords.fetch_range(prefix)
        return {"checked_prefix": prefix, "suffix_counts": suffix_counts}

    # -------------------------------------------------------------- listing

    async def list_breaches(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        provider: BreachSourceProvider | None = None,
        query: str | None = None,
    ) -> BreachListResponse:
        if self.session_factory is None:
            raise DatabaseUnavailableError("DATABASE_URL is not set")
        try:
            async with self.session_factory() as session:
                return await list_breaches(
                    session,
                    limit=limit,
                    offset=offset,
                    provider=provider,
                    query=query,
                    tenant_id=self.tenant_id,
                )
        except Exception as exc:
            log.warning("breach_list_failed", error=self._sanitize.describe(exc))
            raise DatabaseUnavailableError("database unavailable") from exc


# ---------------------------------------------------------------- persistence


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def lookup_id(tenant_id: uuid.UUID, kind: str, key: str) -> uuid.UUID:
    return uuid.uuid5(LOOKUP_NAMESPACE, f"{tenant_id}|{kind}|{key}")


def parse_breach_date(value: str | None) -> date | None:
    """Providers report ``2020-05-17``, ``2020-05`` or just ``2020``."""
    if not value:
        return None
    match = _DATE_PREFIX.match(value.strip())
    if match is None:
        return None
    try:
        return date(int(match.group(1)), int(match.group(2) or 1), int(match.group(3) or 1))
    except ValueError:
        return None


def parse_added_date(value: str | None, default: datetime) -> datetime:
    if not value:
        return default
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        day = parse_breach_date(value)
        return datetime(day.year, day.month, day.day, tzinfo=UTC) if day else default
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def _domain_or_none(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return normalize_domain(value)
    except ValueError:
        return None


def evidence_document(
    provider: BreachSourceProvider, response: BreachLookupResponse, result: ProviderResult
) -> str:
    """No timestamp in the body: an unchanged answer maps to the same content digest."""
    return canonical_json(
        {
            "provider": provider.value,
            "query": response.query,
            "query_type": response.query_type,
            **result.evidence,
        }
    )


def evidence_span(text: str, document_id: uuid.UUID, hit: BreachHit) -> dict[str, Any]:
    fragment = canonical_json(hit_evidence(hit))
    start = text.find(fragment)
    if start < 0:
        start, end = 0, len(text)
    else:
        end = start + len(fragment)
    return {
        "document_id": str(document_id),
        "start_char": start,
        "end_char": end,
        "excerpt_sha256": _sha256(text[start:end]),
    }


async def persist_lookup(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    bucket: str,
    response: BreachLookupResponse,
    results: Sequence[ProviderResult],
    request_id: str | None = None,
    evidence_writer: EvidenceWriter | None = None,
) -> dict[tuple[BreachSourceProvider, str], tuple[uuid.UUID, uuid.UUID]]:
    """Writes sources, raw documents, the entity, breach events, accounts, findings and
    one audit row. Every write is an upsert, so repeating a lookup changes no row count.
    Returns ``(raw_document_id, finding_id)`` per ``(provider, external_key)``."""
    now = response.checked_at
    entity_type = EntityType.EMAIL if response.query_type == "email" else EntityType.DOMAIN
    entity_id = await _upsert_entity(session, tenant_id, entity_type, response.query, now)
    links: dict[tuple[BreachSourceProvider, str], tuple[uuid.UUID, uuid.UUID]] = {}
    document_ids: list[str] = []
    for result in results:
        if not result.breaches:
            continue
        provider = result.status.provider
        source_id = await _upsert_source(session, tenant_id, provider)
        text = evidence_document(provider, response, result)
        body = text.encode("utf-8")
        digest = hashlib.sha256(body).hexdigest()
        object_key = f"tenants/{tenant_id}/sha256/{digest}/raw"
        if evidence_writer is not None:
            # The object goes first: a raw_documents row never points at a missing object.
            await evidence_writer(bucket, object_key, body, "application/json")
        document_id = await _upsert_raw_document(
            session, tenant_id, source_id, bucket, object_key, digest, text, provider, now
        )
        document_ids.append(str(document_id))
        for hit in result.breaches:
            span = evidence_span(text, document_id, hit)
            event_id = await _upsert_breach_event(session, tenant_id, hit, document_id, now)
            await session.execute(
                insert(BreachAccount)
                .values(
                    id=lookup_id(tenant_id, "breach_account", f"{event_id}|{entity_id}"),
                    tenant_id=tenant_id,
                    breach_event_id=event_id,
                    entity_id=entity_id,
                    email_or_identifier=response.query,
                    data_classes=hit.data_classes,
                    evidence_spans=[span],
                    discovered_at=now,
                )
                .on_conflict_do_nothing(
                    index_elements=["tenant_id", "breach_event_id", "entity_id"]
                )
            )
            finding_id = await _upsert_finding(
                session, tenant_id, hit, response.query, entity_id, event_id, document_id, span, now
            )
            links[(hit.source_provider, hit.external_key)] = (document_id, finding_id)
    query_sha = _sha256(response.query)
    session.add(
        AuditLog(
            tenant_id=tenant_id,
            actor_user_id=None,
            actor_type=AuditActorType.SYSTEM.value,
            action="breach.lookup",
            resource_type="breach_lookup",
            resource_id=query_sha,
            details_json={
                "query_sha256": query_sha,
                "query_type": response.query_type,
                "breach_count": response.breach_count,
                "stealer_count": response.stealer_count,
                "risk_score": response.risk_score,
                "risk_label": response.risk_label,
                "providers": {s.provider.value: s.status for s in response.providers},
                "raw_document_ids": document_ids,
            },
            request_id=request_id or None,
        )
    )
    await session.flush()
    return links


async def _upsert_entity(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    entity_type: EntityType,
    value: str,
    now: datetime,
) -> uuid.UUID:
    stmt = insert(Entity).values(
        id=lookup_id(tenant_id, "entity", f"{entity_type.value}|{value}"),
        tenant_id=tenant_id,
        entity_type=entity_type,
        canonical_value=value,
        normalized_value=value,
        first_seen_at=now,
        last_seen_at=now,
    )
    upsert = stmt.on_conflict_do_update(
        index_elements=["tenant_id", "entity_type", "normalized_value"],
        set_={"last_seen_at": sa.func.greatest(Entity.last_seen_at, stmt.excluded.last_seen_at)},
    ).returning(Entity.id)
    return uuid.UUID(str((await session.execute(upsert)).scalar_one()))


async def _upsert_source(
    session: AsyncSession, tenant_id: uuid.UUID, provider: BreachSourceProvider
) -> uuid.UUID:
    name, handle = PROVIDER_SOURCES.get(provider, (provider.value, f"provider://{provider.value}"))
    stmt = insert(Source).values(
        id=lookup_id(tenant_id, "source", handle),
        tenant_id=tenant_id,
        name=name,
        source_type=SourceType.HIBP_FEED,
        network_tier=NetworkTier.CLEARNET,
        canonical_url_or_handle=handle,
        max_circuits_per_source=0,
        clearnet_fallback_allowed=False,
        tor_circuit_isolation_required=False,
        composite_score=1.0,
        enabled=False,
    )
    upsert = stmt.on_conflict_do_update(
        index_elements=["tenant_id", "canonical_url_or_handle"],
        set_={"name": stmt.excluded.name},
    ).returning(Source.id)
    return uuid.UUID(str((await session.execute(upsert)).scalar_one()))


async def _upsert_raw_document(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    source_id: uuid.UUID,
    bucket: str,
    object_key: str,
    digest: str,
    text: str,
    provider: BreachSourceProvider,
    now: datetime,
) -> uuid.UUID:
    inserted = await session.execute(
        insert(RawDocument)
        .values(
            id=lookup_id(tenant_id, "raw_document", digest),
            tenant_id=tenant_id,
            source_id=source_id,
            content_sha256=digest,
            content_type="application/json",
            byte_size=len(text.encode("utf-8")),
            minio_bucket=bucket,
            minio_object_key=object_key,
            normalized_text_sha256=digest,
            text_excerpt=text[:EVIDENCE_EXCERPT_LIMIT],
            metadata_json={
                "charset": "utf-8",
                "collector_version": SCORER_VERSION,
                "fetched_via": "clearnet",
                "provider": provider.value,
            },
            captured_at=now,
        )
        .on_conflict_do_nothing(index_elements=["tenant_id", "content_sha256"])
        .returning(RawDocument.id)
    )
    document_id = inserted.scalar_one_or_none()
    if document_id is None:
        document_id = await session.scalar(
            sa.select(RawDocument.id).where(
                RawDocument.tenant_id == tenant_id, RawDocument.content_sha256 == digest
            )
        )
    return uuid.UUID(str(document_id))


async def _upsert_breach_event(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    hit: BreachHit,
    document_id: uuid.UUID,
    now: datetime,
) -> uuid.UUID:
    stmt = insert(BreachEvent).values(
        id=lookup_id(tenant_id, "breach_event", f"{hit.source_provider.value}|{hit.external_key}"),
        tenant_id=tenant_id,
        external_key=hit.external_key,
        name=hit.name,
        title=hit.title or hit.name,
        domain=_domain_or_none(hit.domain),
        breach_date=parse_breach_date(hit.breach_date),
        added_date=parse_added_date(hit.added_date, now),
        pwn_count=hit.pwn_count,
        description=hit.description,
        data_classes=hit.data_classes,
        is_verified=hit.is_verified,
        is_sensitive=hit.is_sensitive,
        source_provider=hit.source_provider.value,
        raw_document_id=document_id,
    )
    excluded = stmt.excluded
    upsert = stmt.on_conflict_do_update(
        index_elements=["tenant_id", "source_provider", "external_key"],
        set_={
            "name": excluded.name,
            "title": excluded.title,
            "domain": excluded.domain,
            "breach_date": excluded.breach_date,
            "pwn_count": excluded.pwn_count,
            "description": excluded.description,
            "data_classes": excluded.data_classes,
            "is_verified": excluded.is_verified,
            "is_sensitive": excluded.is_sensitive,
            "raw_document_id": excluded.raw_document_id,
        },
    ).returning(BreachEvent.id)
    return uuid.UUID(str((await session.execute(upsert)).scalar_one()))


async def _upsert_finding(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    hit: BreachHit,
    query: str,
    entity_id: uuid.UUID,
    event_id: uuid.UUID,
    document_id: uuid.UUID,
    span: dict[str, Any],
    now: datetime,
) -> uuid.UUID:
    stealer = hit.finding_type is FindingType.STEALER_LOG
    plaintext = bool(hit.password_risk and hit.password_risk.lower() in PLAINTEXT_PASSWORD_RISKS)
    score, label, breakdown = compute_exposure_risk(
        0 if stealer else 1, 1 if stealer else 0, hit.data_classes, plaintext
    )
    confidence = 0.9 if hit.is_verified else 0.7
    # Keyed on the breach event, not the document: a changed provider answer updates
    # the same finding instead of opening a second one.
    fingerprint = _sha256(f"breach-lookup|{hit.finding_type.value}|{entity_id}|{event_id}")
    summary = hit.description.strip() or f"{query} appears in {hit.title or hit.name}."
    stmt = insert(Finding).values(
        id=lookup_id(tenant_id, "finding", fingerprint),
        tenant_id=tenant_id,
        finding_type=hit.finding_type,
        title=f"{hit.title or hit.name}: {query}"[:512],
        summary=summary[:16384],
        severity=severity_for(score),
        risk_score=score,
        risk_breakdown={**breakdown, "risk_label": label, "scorer_version": SCORER_VERSION},
        confidence=confidence,
        entity_id=entity_id,
        breach_event_id=event_id,
        raw_document_id=document_id,
        evidence_spans=[span],
        status=FindingStatus.OPEN,
        fingerprint=fingerprint,
        discovered_at=now,
    )
    excluded = stmt.excluded
    upsert = stmt.on_conflict_do_update(
        index_elements=["tenant_id", "fingerprint"],
        set_={
            "title": excluded.title,
            "summary": excluded.summary,
            "severity": excluded.severity,
            "risk_score": excluded.risk_score,
            "risk_breakdown": excluded.risk_breakdown,
            "confidence": excluded.confidence,
        },
    ).returning(Finding.id)
    return uuid.UUID(str((await session.execute(upsert)).scalar_one()))


# ---------------------------------------------------------------- listing


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


async def list_breaches(
    session: AsyncSession,
    limit: int = 50,
    offset: int = 0,
    provider: BreachSourceProvider | None = None,
    query: str | None = None,
    *,
    tenant_id: uuid.UUID = DEV_TENANT_ID,
) -> BreachListResponse:
    """Persisted breach events, newest first. A query with ``@`` selects the events an
    email appears in; any other query matches name, title or domain."""
    limit = max(1, min(limit, LIST_LIMIT_MAX))
    offset = max(0, offset)
    stmt = sa.select(BreachEvent).where(BreachEvent.tenant_id == tenant_id)
    if provider is not None:
        stmt = stmt.where(BreachEvent.source_provider == provider.value)
    if query and query.strip():
        needle = query.strip()
        if "@" in needle:
            try:
                email = normalize_email(needle)
            except ValueError:
                return BreachListResponse(total=0, items=[])
            stmt = stmt.where(
                BreachEvent.id.in_(
                    sa.select(BreachAccount.breach_event_id)
                    .join(
                        Entity,
                        sa.and_(
                            Entity.tenant_id == BreachAccount.tenant_id,
                            Entity.id == BreachAccount.entity_id,
                        ),
                    )
                    .where(
                        BreachAccount.tenant_id == tenant_id,
                        Entity.entity_type == EntityType.EMAIL,
                        Entity.normalized_value == email,
                    )
                )
            )
        else:
            pattern = f"%{_escape_like(needle.lower())}%"
            stmt = stmt.where(
                sa.or_(
                    sa.func.lower(BreachEvent.name).like(pattern, escape="\\"),
                    sa.func.lower(BreachEvent.title).like(pattern, escape="\\"),
                    sa.func.coalesce(BreachEvent.domain, "").like(pattern, escape="\\"),
                )
            )
    total = await session.scalar(sa.select(sa.func.count()).select_from(stmt.subquery()))
    rows = (
        await session.scalars(
            stmt.order_by(BreachEvent.added_date.desc(), BreachEvent.id).limit(limit).offset(offset)
        )
    ).all()
    return BreachListResponse(total=int(total or 0), items=[_summary(row) for row in rows])


def _summary(row: BreachEvent) -> BreachEventSummary:
    added = row.added_date if row.added_date.tzinfo else row.added_date.replace(tzinfo=UTC)
    return BreachEventSummary(
        id=str(row.id),
        source_provider=BreachSourceProvider(row.source_provider),
        external_key=row.external_key,
        name=row.name,
        title=row.title,
        domain=row.domain,
        breach_date=row.breach_date,
        added_date=added,
        pwn_count=row.pwn_count,
        data_classes=clean_data_classes(row.data_classes or []),
        is_verified=row.is_verified,
        is_sensitive=row.is_sensitive,
        raw_document_id=str(row.raw_document_id) if row.raw_document_id else None,
    )


__all__ = [
    "CACHE_PREFIX",
    "BreachCache",
    "BreachLookupService",
    "DatabaseUnavailableError",
    "MergedLookup",
    "RedisBreachCache",
    "breach_identity",
    "cache_key",
    "canonical_json",
    "evidence_document",
    "evidence_span",
    "list_breaches",
    "merge_results",
    "minio_evidence_writer",
    "parse_added_date",
    "parse_breach_date",
    "persist_lookup",
]
