"""Durable crawl state: the resume checkpoint in Redis and the job row in Postgres.

The checkpoint is keyed by job, so a redelivered task (worker killed, ``acks_late``) resumes
where the dead worker stopped. The job row is the API's view of the crawl; every write here
is guarded on the current status, so a job the API cancelled is never revived.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Final, Literal, Protocol

import structlog

from .dedup import redact_secrets
from .runner import CrawlCheckpoint

log = structlog.get_logger(__name__)

CHECKPOINT_KEY_PREFIX: Final = "sf:crawl:checkpoint"
CHECKPOINT_TTL_SECONDS: Final = 604_800
ERROR_DETAIL_MAX_CHARS: Final = 2000

_SEGMENT = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_CIRCUIT_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")
_URL_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/@]+@")
_DRIVER_SUFFIX = re.compile(r"^(postgres(?:ql)?)\+[A-Za-z0-9_]+://")

JobOutcome = Literal["succeeded", "failed"]


def checkpoint_key(tenant_id: str, job_id: str) -> str:
    for name, value in (("tenant_id", tenant_id), ("job_id", job_id)):
        if not _SEGMENT.fullmatch(value) or ".." in value or not value.strip("."):
            raise ValueError(
                f"{name} must be 1-128 characters of letters, digits, '.', '_' or '-', "
                "not only dots and without '..'"
            )
    return f"{CHECKPOINT_KEY_PREFIX}:{tenant_id}:{job_id}"


class CheckpointStore(Protocol):
    async def save(self, tenant_id: str, job_id: str, checkpoint: CrawlCheckpoint) -> None: ...

    async def load(self, tenant_id: str, job_id: str) -> CrawlCheckpoint | None:
        """Raises ``ValueError`` on a stored payload that is not a crawl checkpoint."""
        ...

    async def delete(self, tenant_id: str, job_id: str) -> None: ...

    async def aclose(self) -> None: ...


class InMemoryCheckpointStore:
    """Process-local; a resume survives a crashed task, not a crashed process."""

    def __init__(self) -> None:
        self._items: dict[str, str] = {}

    async def save(self, tenant_id: str, job_id: str, checkpoint: CrawlCheckpoint) -> None:
        self._items[checkpoint_key(tenant_id, job_id)] = checkpoint.to_json()

    async def load(self, tenant_id: str, job_id: str) -> CrawlCheckpoint | None:
        raw = self._items.get(checkpoint_key(tenant_id, job_id))
        return CrawlCheckpoint.from_json(raw) if raw is not None else None

    async def delete(self, tenant_id: str, job_id: str) -> None:
        self._items.pop(checkpoint_key(tenant_id, job_id), None)

    async def aclose(self) -> None:
        return None


class RedisCheckpointStore:
    """Over ``redis.asyncio``; a checkpoint expires after a week without a write."""

    def __init__(self, redis_client: Any, *, ttl_seconds: int = CHECKPOINT_TTL_SECONDS) -> None:
        self._redis = redis_client
        self._ttl = ttl_seconds

    async def save(self, tenant_id: str, job_id: str, checkpoint: CrawlCheckpoint) -> None:
        await self._redis.set(checkpoint_key(tenant_id, job_id), checkpoint.to_json(), ex=self._ttl)

    async def load(self, tenant_id: str, job_id: str) -> CrawlCheckpoint | None:
        raw = await self._redis.get(checkpoint_key(tenant_id, job_id))
        if raw is None:
            return None
        text = raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)
        return CrawlCheckpoint.from_json(text)

    async def delete(self, tenant_id: str, job_id: str) -> None:
        await self._redis.delete(checkpoint_key(tenant_id, job_id))

    async def aclose(self) -> None:
        await self._redis.aclose()


class CrawlJobStateStore(Protocol):
    async def mark_running(
        self, tenant_id: str, job_id: str, *, tor_circuit_id: str | None = None
    ) -> bool:
        """False when the job is no longer queued or running, e.g. cancelled; do not crawl."""
        ...

    async def update_progress(
        self, tenant_id: str, job_id: str, *, pages_fetched: int, bytes_archived: int
    ) -> None: ...

    async def mark_finished(
        self,
        tenant_id: str,
        job_id: str,
        *,
        source_id: str,
        status: JobOutcome,
        pages_fetched: int,
        bytes_archived: int,
        error_detail: str | None = None,
    ) -> None: ...

    async def aclose(self) -> None: ...


class NoopCrawlJobStateStore:
    """For a worker without ``DATABASE_URL``: every job is runnable and nothing is written."""

    async def mark_running(
        self, tenant_id: str, job_id: str, *, tor_circuit_id: str | None = None
    ) -> bool:
        return True

    async def update_progress(
        self, tenant_id: str, job_id: str, *, pages_fetched: int, bytes_archived: int
    ) -> None:
        return None

    async def mark_finished(
        self,
        tenant_id: str,
        job_id: str,
        *,
        source_id: str,
        status: JobOutcome,
        pages_fetched: int,
        bytes_archived: int,
        error_detail: str | None = None,
    ) -> None:
        return None

    async def aclose(self) -> None:
        return None


def asyncpg_dsn(database_url: str) -> str:
    """asyncpg rejects SQLAlchemy's ``postgresql+asyncpg://`` driver suffix."""
    return _DRIVER_SUFFIX.sub(r"\1://", database_url.strip(), count=1)


def sanitize_error_detail(detail: str | None, status: JobOutcome) -> str | None:
    """Fits ``ck_crawl_jobs_error_when_failed`` and ``ck_crawl_jobs_error_detail_length``."""
    if status == "succeeded":
        return None
    text = _URL_USERINFO.sub(r"\1[REDACTED]@", detail or "")
    text = " ".join(_CONTROL.sub(" ", redact_secrets(text)).split())
    return text[:ERROR_DETAIL_MAX_CHARS] or "crawl failed"


def _uuid(value: str) -> uuid.UUID | None:
    try:
        return uuid.UUID(value)
    except (ValueError, AttributeError, TypeError):
        return None


def _counter(value: int) -> int:
    return max(0, int(value))


_MARK_RUNNING: Final = """
UPDATE crawl_jobs
   SET status = 'running',
       started_at = COALESCE(started_at, $3),
       tor_circuit_id = COALESCE($4, tor_circuit_id)
 WHERE id = $1 AND tenant_id = $2 AND status IN ('queued', 'running')
RETURNING id
"""

_UPDATE_PROGRESS: Final = """
UPDATE crawl_jobs
   SET pages_fetched = $3, bytes_archived = $4
 WHERE id = $1 AND tenant_id = $2 AND status = 'running'
"""

# started_at is filled for a job that fails before it ever ran, and finished_at is never
# earlier than started_at: both are CHECK constraints of crawl_jobs.
_MARK_FINISHED: Final = """
UPDATE crawl_jobs
   SET status = $3,
       pages_fetched = $4,
       bytes_archived = $5,
       error_detail = $6,
       started_at = COALESCE(started_at, $7),
       finished_at = GREATEST($7, COALESCE(started_at, $7))
 WHERE id = $1 AND tenant_id = $2 AND status IN ('queued', 'running')
RETURNING id
"""

_SOURCE_CRAWLED: Final = "UPDATE sources SET last_crawled_at = $3 WHERE id = $1 AND tenant_id = $2"


class PostgresCrawlJobStateStore:
    """Writes ``crawl_jobs`` over one lazily opened asyncpg connection.

    A ``tenant_id`` or ``job_id`` that is not a UUID cannot name a row, so the call is a
    no-op (``mark_running`` answers True): the task stays usable outside the API's jobs."""

    def __init__(
        self,
        database_url: str,
        *,
        connect: Callable[[str], Any] | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._dsn = asyncpg_dsn(database_url)
        self._connect = connect
        self._clock = clock
        self._conn: Any = None

    async def _connection(self) -> Any:
        if self._conn is None:
            if self._connect is None:
                import asyncpg

                self._conn = await asyncpg.connect(self._dsn)
            else:
                self._conn = await self._connect(self._dsn)
        return self._conn

    async def mark_running(
        self, tenant_id: str, job_id: str, *, tor_circuit_id: str | None = None
    ) -> bool:
        ids = _uuid(job_id), _uuid(tenant_id)
        if ids[0] is None or ids[1] is None:
            return True
        circuit = (
            tor_circuit_id if tor_circuit_id and _CIRCUIT_ID.fullmatch(tor_circuit_id) else None
        )
        conn = await self._connection()
        row = await conn.fetchrow(_MARK_RUNNING, ids[0], ids[1], self._clock(), circuit)
        return row is not None

    async def update_progress(
        self, tenant_id: str, job_id: str, *, pages_fetched: int, bytes_archived: int
    ) -> None:
        ids = _uuid(job_id), _uuid(tenant_id)
        if ids[0] is None or ids[1] is None:
            return
        conn = await self._connection()
        await conn.execute(
            _UPDATE_PROGRESS, ids[0], ids[1], _counter(pages_fetched), _counter(bytes_archived)
        )

    async def mark_finished(
        self,
        tenant_id: str,
        job_id: str,
        *,
        source_id: str,
        status: JobOutcome,
        pages_fetched: int,
        bytes_archived: int,
        error_detail: str | None = None,
    ) -> None:
        if status not in ("succeeded", "failed"):
            raise ValueError(f"a crawl job finishes as succeeded or failed, not {status!r}")
        job, tenant = _uuid(job_id), _uuid(tenant_id)
        if job is None or tenant is None:
            return
        now = self._clock()
        conn = await self._connection()
        row = await conn.fetchrow(
            _MARK_FINISHED,
            job,
            tenant,
            status,
            _counter(pages_fetched),
            _counter(bytes_archived),
            sanitize_error_detail(error_detail, status),
            now,
        )
        if row is None:
            log.info("crawl_job_finish_skipped", job_id=job_id, reason="not_active")
            return
        source = _uuid(source_id)
        if status == "succeeded" and source is not None:
            await conn.execute(_SOURCE_CRAWLED, source, tenant, now)

    async def aclose(self) -> None:
        if self._conn is not None:
            conn, self._conn = self._conn, None
            await conn.close()
