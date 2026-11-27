"""Dependency probes for readiness and system status.

A probe is a raw async check that returns on success and raises on failure;
``run_probe`` turns it into a ``DependencyCheck`` with timing, a hard timeout and a
sanitized error, so a fake probe set in tests exercises the same reporting path.
"""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final, Protocol
from urllib.parse import unquote, urlsplit

import asyncpg
import redis.asyncio as aioredis
import urllib3
from celery import Celery
from minio import Minio
from minio.error import S3Error
from pydantic import SecretStr
from sentinelforge_shared.config import SharedSettings
from sentinelforge_shared.schemas import DependencyCheck

from .db.models import TABLE_NAMES
from .logging import get_logger

PROBE_TIMEOUT_SECONDS: Final = 2.0
# control.ping can wait its full timeout for a reply, so the outer bound needs headroom.
WORKER_PROBE_MARGIN_SECONDS: Final = 0.5
DETAIL_LIMIT: Final = 200
CORE_CHECKS: Final = ("postgres", "redis", "minio")
STATUS_CHECKS: Final = (*CORE_CHECKS, "worker")

_MASK: Final = "***"
_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/@\s]*@")
_CREDENTIAL_PAIR = re.compile(
    r"(?i)([\w.-]*(?:password|passwd|secret|key|token)[\w.-]*\s*=\s*)[^\s&;,'\"]+"
)
# S3 error codes meaning "another replica created it first": the bucket exists, which is enough.
_BUCKET_RACE_CODES: Final = frozenset({"BucketAlreadyOwnedByYou", "BucketAlreadyExists"})
_NO_LOCK_CONFIG: Final = "ObjectLockConfigurationNotFoundError"
# Shorter configured secrets are left alone: masking every "ab" in an error would
# mangle the message without hiding anything worth hiding.
_MIN_SECRET_LENGTH: Final = 4

log = get_logger(__name__)


class ProbeNotConfiguredError(Exception):
    """The dependency has no endpoint configured; reported as ``unconfigured``."""


class BucketMissingError(Exception):
    pass


class BucketObjectLockError(Exception):
    pass


class WorkerUnavailableError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class BucketState:
    """``object_lock`` is ``None`` for a bucket that is not meant to carry a lock."""

    name: str
    created: bool
    object_lock: bool | None


@dataclass(frozen=True, slots=True)
class SchemaSummary:
    alembic_revision: str | None
    tables: dict[str, int]


class ProbeSet(Protocol):
    async def postgres(self) -> None: ...

    async def redis(self) -> None: ...

    async def minio(self) -> None: ...

    async def worker(self, timeout_s: float) -> None: ...

    async def ensure_buckets(self) -> list[BucketState]: ...

    async def existing_buckets(self) -> list[str]: ...

    async def schema_summary(self) -> SchemaSummary: ...

    async def aclose(self) -> None: ...


# ---------------------------------------------------------------- sanitizing


class ErrorSanitizer:
    """Masks credentials in dependency errors before they reach a response or a log."""

    def __init__(self, settings: SharedSettings) -> None:
        self._secrets = sorted(_configured_secrets(settings), key=len, reverse=True)

    def __call__(self, text: str) -> str:
        for secret in self._secrets:
            text = text.replace(secret, _MASK)
        text = _USERINFO.sub(rf"\1{_MASK}@", text)
        text = _CREDENTIAL_PAIR.sub(rf"\1{_MASK}", text)
        return text[:DETAIL_LIMIT]

    def describe(self, exc: BaseException) -> str:
        message = str(exc).replace("\n", " ").strip()
        text = f"{type(exc).__name__}: {message}" if message else type(exc).__name__
        return self(text)


def _configured_secrets(settings: SharedSettings) -> set[str]:
    values: set[str] = set()
    for name in type(settings).model_fields:
        value: Any = getattr(settings, name)
        if isinstance(value, SecretStr):
            values.add(value.get_secret_value())
    for url in (
        settings.database_url,
        settings.redis_url,
        settings.celery_broker_url,
        settings.celery_result_backend,
    ):
        password = _url_password(url)
        if password:
            values.update({password, unquote(password)})
    return {v for v in values if len(v) >= _MIN_SECRET_LENGTH}


def _url_password(url: str) -> str | None:
    if not url:
        return None
    try:
        return urlsplit(url).password
    except ValueError:
        return None


# ---------------------------------------------------------------- running probes


async def run_probe(
    check: Callable[[], Awaitable[None]],
    *,
    timeout_s: float,
    sanitize: ErrorSanitizer,
) -> DependencyCheck:
    started = time.perf_counter()
    try:
        await asyncio.wait_for(check(), timeout=timeout_s)
    except TimeoutError:
        return DependencyCheck(
            status="error",
            latency_ms=round(timeout_s * 1000, 1),
            detail=f"timeout after {timeout_s}s",
        )
    except ProbeNotConfiguredError as exc:
        return DependencyCheck(status="unconfigured", detail=sanitize(str(exc)))
    except Exception as exc:
        return DependencyCheck(
            status="error", latency_ms=_elapsed_ms(started), detail=sanitize.describe(exc)
        )
    return DependencyCheck(status="ok", latency_ms=_elapsed_ms(started))


async def run_checks(
    probes: ProbeSet,
    names: tuple[str, ...],
    *,
    timeout_s: float,
    sanitize: ErrorSanitizer,
) -> dict[str, DependencyCheck]:
    """Runs the named probes concurrently; total wall time is bounded by the slowest."""
    calls: Mapping[str, tuple[Callable[[], Awaitable[None]], float]] = {
        "postgres": (probes.postgres, timeout_s),
        "redis": (probes.redis, timeout_s),
        "minio": (probes.minio, timeout_s),
        "worker": (lambda: probes.worker(timeout_s), timeout_s + WORKER_PROBE_MARGIN_SECONDS),
    }
    results = await asyncio.gather(
        *(run_probe(calls[n][0], timeout_s=calls[n][1], sanitize=sanitize) for n in names)
    )
    checks = dict(zip(names, results, strict=True))
    for name, result in checks.items():
        if result.status != "ok":
            log.warning(
                "dependency_check_failed", check=name, status=result.status, detail=result.detail
            )
    return checks


def _elapsed_ms(started: float) -> float:
    return round(max(0.0, (time.perf_counter() - started) * 1000), 1)


# ---------------------------------------------------------------- real probes


def asyncpg_dsn(url: str) -> str:
    """asyncpg rejects SQLAlchemy driver suffixes such as ``postgresql+asyncpg://``."""
    return re.sub(r"^postgres(?:ql)?\+[\w]+://", "postgresql://", url)


class DependencyProbes:
    """Probes against the real datastores. Clients are created lazily and reused."""

    def __init__(self, settings: SharedSettings, *, timeout: float = PROBE_TIMEOUT_SECONDS) -> None:
        self._settings = settings
        self._timeout = timeout
        self._pg_pool: Any = None
        self._pg_lock = asyncio.Lock()
        self._redis: aioredis.Redis | None = None
        self._minio: Minio | None = None
        self._celery: Any = None

    async def postgres(self) -> None:
        if not self._settings.database_url:
            raise ProbeNotConfiguredError("DATABASE_URL is not set")
        pool = await self._postgres_pool()
        async with pool.acquire() as conn:
            value = await conn.fetchval("SELECT 1")
        if value != 1:
            raise RuntimeError(f"SELECT 1 returned {value!r}")

    async def _postgres_pool(self) -> Any:
        async with self._pg_lock:
            if self._pg_pool is None:
                self._pg_pool = await asyncpg.create_pool(
                    asyncpg_dsn(self._settings.database_url),
                    min_size=0,
                    max_size=2,
                    timeout=self._timeout,
                    command_timeout=self._timeout,
                )
            return self._pg_pool

    async def redis(self) -> None:
        if not self._settings.redis_url:
            raise ProbeNotConfiguredError("REDIS_URL is not set")
        if self._redis is None:
            self._redis = aioredis.Redis.from_url(
                self._settings.redis_url,
                socket_connect_timeout=self._timeout,
                socket_timeout=self._timeout,
            )
        if not await self._redis.ping():
            raise RuntimeError("PING did not return PONG")

    def _minio_client(self) -> Minio:
        if not self._settings.minio_endpoint:
            raise ProbeNotConfiguredError("MINIO_ENDPOINT is not set")
        if self._minio is None:
            password = self._settings.minio_root_password
            self._minio = Minio(
                re.sub(r"^https?://", "", self._settings.minio_endpoint).rstrip("/"),
                access_key=self._settings.minio_root_user,
                secret_key=password.get_secret_value() if password else "",
                secure=self._settings.minio_secure,
                http_client=urllib3.PoolManager(
                    timeout=urllib3.Timeout(connect=self._timeout, read=self._timeout),
                    retries=urllib3.Retry(total=0),
                ),
            )
        return self._minio

    def _locked_buckets(self) -> frozenset[str]:
        # MinIO cannot turn object lock on for an existing bucket, so it is requested at creation.
        return frozenset(
            {
                self._settings.minio_bucket_evidence,
                self._settings.minio_bucket_warc,
                self._settings.minio_bucket_screenshots,
            }
        )

    async def minio(self) -> None:
        present = await self.existing_buckets()
        missing = [bucket for bucket in self._settings.minio_buckets if bucket not in present]
        if missing:
            raise BucketMissingError(f"bucket(s) {', '.join(missing)} do not exist")
        client = self._minio_client()
        locked = self._locked_buckets()
        unlocked = [
            bucket
            for bucket in self._settings.minio_buckets
            if bucket in locked and not await self._has_object_lock(client, bucket)
        ]
        if unlocked:
            raise BucketObjectLockError(
                f"bucket(s) {', '.join(unlocked)} lack object lock configuration"
            )

    async def existing_buckets(self) -> list[str]:
        client = self._minio_client()
        present = {b.name for b in await asyncio.to_thread(client.list_buckets)}
        return [bucket for bucket in self._settings.minio_buckets if bucket in present]

    async def ensure_buckets(self) -> list[BucketState]:
        client = self._minio_client()
        locked = self._locked_buckets()
        states: list[BucketState] = []
        for bucket in dict.fromkeys(self._settings.minio_buckets):
            wants_lock = bucket in locked
            created = False
            if not await asyncio.to_thread(client.bucket_exists, bucket):
                created = await self._make_bucket(client, bucket, object_lock=wants_lock)
            lock = await self._has_object_lock(client, bucket) if wants_lock else None
            states.append(BucketState(name=bucket, created=created, object_lock=lock))
        return states

    async def _make_bucket(self, client: Minio, bucket: str, *, object_lock: bool) -> bool:
        try:
            await asyncio.to_thread(client.make_bucket, bucket, object_lock=object_lock)
        except S3Error as exc:
            if exc.code in _BUCKET_RACE_CODES:
                return False
            raise
        return True

    @staticmethod
    async def _has_object_lock(client: Minio, bucket: str) -> bool:
        try:
            await asyncio.to_thread(client.get_object_lock_config, bucket)
        except S3Error as exc:
            if exc.code == _NO_LOCK_CONFIG:
                return False
            raise
        return True

    async def schema_summary(self) -> SchemaSummary:
        if not self._settings.database_url:
            raise ProbeNotConfiguredError("DATABASE_URL is not set")
        pool = await self._postgres_pool()
        async with pool.acquire() as conn:
            existing = {
                row["relname"]
                for row in await conn.fetch(
                    "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace"
                    " WHERE n.nspname = current_schema() AND c.relkind = 'r'"
                    " AND c.relname = ANY($1::text[])",
                    [*TABLE_NAMES, "alembic_version"],
                )
            }
            revision: str | None = None
            if "alembic_version" in existing:
                revision = await conn.fetchval("SELECT version_num FROM alembic_version LIMIT 1")
            tables: dict[str, int] = {}
            for table in TABLE_NAMES:
                if table in existing:
                    # Table names come from the ORM, never from the request.
                    tables[table] = await conn.fetchval(f"SELECT count(*) FROM {table}")  # noqa: S608
        return SchemaSummary(alembic_revision=revision, tables=tables)

    def _celery_app(self) -> Any:
        if not self._settings.celery_broker_url:
            raise ProbeNotConfiguredError("CELERY_BROKER_URL is not set")
        if self._celery is None:
            app = Celery(
                "sentinelforge-api-control",
                broker=self._settings.celery_broker_url,
                backend=self._settings.celery_result_backend or None,
                set_as_current=False,
            )
            app.conf.update(
                accept_content=["json"],
                task_serializer="json",
                result_serializer="json",
                broker_connection_retry=False,
                broker_connection_max_retries=1,
                broker_connection_timeout=self._timeout,
                broker_transport_options={
                    "socket_connect_timeout": self._timeout,
                    "socket_timeout": self._timeout,
                    "max_retries": 1,
                },
            )
            self._celery = app
        return self._celery

    async def worker(self, timeout_s: float) -> None:
        app = self._celery_app()
        # limit=1 returns on the first reply instead of collecting until the timeout.
        replies: list[dict[str, Any]] = await asyncio.to_thread(
            app.control.ping, timeout=timeout_s, limit=1
        )
        if not replies:
            raise WorkerUnavailableError(f"no worker replied within {timeout_s}s")

    async def aclose(self) -> None:
        if self._pg_pool is not None:
            await self._pg_pool.close()
            self._pg_pool = None
        if self._redis is not None:
            await self._redis.aclose()
            self._redis = None
        if self._celery is not None:
            self._celery.close()
            self._celery = None
