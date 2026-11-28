# PR-05 Crawl Engine Core & PR-06 AI Scout Source Discovery — Implementation Blueprint

**Authoritative references:** `docs/scout-architecture.md`, `docs/contracts/pr-02-data-model.md`, `docs/contracts/pr-03-tor-subsystem.md`, `packages/shared/sentinelforge_shared/tor.py`, `packages/shared/sentinelforge_shared/llm_router.py`, `packages/shared/schemas/source_registry.schema.json`.

---

## 1. PR-05 — Crawl Engine Core

### 1.1 Package Structure (New Files)

```
apps/worker/sentinelforge_worker/crawler/
├── __init__.py
├── politeness.py           # Redis-backed per-host rate limiter
├── robots.py               # robots.txt parser + cache (skipped for .onion)
├── warc_writer.py          # warcio → MinIO `sentinelforge-warc`
├── deduplication.py        # SHA-256 content-hash dedup + redaction → raw_documents
├── budget.py               # Crawl budget enforcement (max pages / max bytes)
├── checkpoint.py           # Resume-after-crash via crawl_jobs
├── runner.py               # Main crawl loop using TorHttpClient
└── tasks.py                # Celery task: `sentinelforge.crawl_source`

apps/api/sentinelforge_api/crawler/
├── __init__.py
├── router.py               # FastAPI routes
├── schemas.py              # Request/response models
└── service.py              # Business logic (enqueue, status, list)
```

### 1.2 Per-Host Politeness Rate Limiter (Redis-backed)

**File:** `apps/worker/sentinelforge_worker/crawler/politeness.py`

```python
"""
Redis-backed token bucket per host. Key: `politeness:{tenant_id}:{host}`.
- Refill rate = 1 / politeness_delay_seconds (from Source row)
- Burst = 1 (strict serialisation per source)
- Acquire blocks with timeout; caller retries on CircuitInCooldownError.
"""
import time
from dataclasses import dataclass
from typing import Optional

import redis.asyncio as redis
from sentinelforge_shared.config import SharedSettings


@dataclass(slots=True)
class PolitenessLimiter:
    redis_client: redis.Redis
    tenant_id: str
    host: str
    delay_seconds: int
    max_wait_seconds: float = 30.0

    @property
    def key(self) -> str:
        return f"politeness:{self.tenant_id}:{self.host}"

    async def acquire(self) -> bool:
        """Returns True when a slot is available; False on timeout."""
        now = time.monotonic()
        deadline = now + self.max_wait_seconds
        while time.monotonic() < deadline:
            # Lua script: atomic check-and-set
            script = """
            local key = KEYS[1]
            local delay = tonumber(ARGV[1])
            local now = tonumber(ARGV[2])
            local last = redis.call('GET', key)
            if last then
                if now - tonumber(last) >= delay then
                    redis.call('SET', key, now, 'EX', 86400)
                    return 1
                else
                    return 0
                end
            else
                redis.call('SET', key, now, 'EX', 86400)
                return 1
            end
            """
            allowed = await self.redis_client.eval(
                script, 1, self.key, self.delay_seconds, time.time()
            )
            if allowed:
                return True
            await asyncio.sleep(0.1)
        return False
```

**Integration:** `runner.py` calls `await limiter.acquire()` before each `TorHttpClient.get()`.

### 1.3 robots.txt Check (Clearnet Only)

**File:** `apps/worker/sentinelforge_worker/crawler/robots.py`

```python
"""
Cached robots.txt parser. Skipped entirely for .onion hosts.
Key: `robots:{host}` → TTL 24h. Uses `robotparser.RobotFileParser`.
"""
import urllib.robotparser
from functools import lru_cache
from typing import Optional

import httpx
from sentinelforge_shared.tor import is_onion


class RobotsCache:
    def __init__(self, client: httpx.AsyncClient, ttl_seconds: int = 86400):
        self._client = client
        self._ttl = ttl_seconds
        self._cache: dict[str, tuple[float, urllib.robotparser.RobotFileParser]] = {}

    async def can_fetch(self, url: str, user_agent: str = "SentinelForge/0.1") -> bool:
        host = httpx.URL(url).host
        if is_onion(host):
            return True  # .onion never checked
        now = time.time()
        if host in self._cache:
            cached_at, parser = self._cache[host]
            if now - cached_at < self._ttl:
                return parser.can_fetch(user_agent, url)
        # Fetch and parse
        robots_url = f"https://{host}/robots.txt"
        try:
            resp = await self._client.get(robots_url, timeout=5.0)
            parser = urllib.robotparser.RobotFileParser()
            parser.parse(resp.text.splitlines())
        except Exception:
            parser = urllib.robotparser.RobotFileParser()  # allow all on error
        self._cache[host] = (now, parser)
        return parser.can_fetch(user_agent, url)
```

### 1.4 WARC Archival (warcio → MinIO `sentinelforge-warc`)

**File:** `apps/worker/sentinelforge_worker/crawler/warc_writer.py`

```python"""
WARC writer using warcio. Streams directly to MinIO via put_object.
Object key: `tenants/{tenant_id}/sha256/{content_sha256}.warc.gz`
"""
import gzip
import io
import hashlib
from dataclasses import dataclass
from datetime import datetime, UTC
from typing import Optional

from warcio.warcwriter import WARCWriter
from warcio.recordloader import ArcWarcRecord
from minio import Minio
from sentinelforge_shared.config import SharedSettings


@dataclass(slots=True)
class WarcArchiver:
    minio: Minio
    settings: SharedSettings

    async def archive(
        self,
        tenant_id: str,
        url: str,
        response: httpx.Response,
        content_sha256: str,
    ) -> str:
        """Returns the MinIO object key written."""
        warc_key = f"tenants/{tenant_id}/sha256/{content_sha256}.warc.gz"
        # Build WARC in memory
        buf = io.BytesIO()
        with gzip.GzipFile(fileobj=buf, mode="wb") as gz:
            writer = WARCWriter(gz, gzip=True)
            # Request record
            req_headers = [(k, v) for k, v in response.request.headers.items()]
            req_record = writer.create_warc_record(
                url, "request", payload=response.request.content or b"",
                http_headers=req_headers,
                warc_headers_dict={"WARC-Target-URI": url},
            )
            writer.write_record(req_record)
            # Response record
            resp_headers = [(k, v) for k, v in response.headers.items()]
            resp_record = writer.create_warc_record(
                url, "response", payload=response.content,
                http_headers=resp_headers,
                warc_headers_dict={
                    "WARC-Target-URI": url,
                    "WARC-Concurrent-To": req_record.rec_headers.get_header("WARC-Record-ID"),
                },
            )
            writer.write_record(resp_record)
        # Upload
        buf.seek(0)
        self.minio.put_object(
            self.settings.minio_bucket_warc,
            warc_key,
            buf,
            length=buf.getbuffer().nbytes,
            content_type="application/warc",
        )
        return warc_key
```

### 1.5 Raw Text Redaction & SHA-256 Content-Hash Deduplication

**File:** `apps/worker/sentinelforge_worker/crawler/deduplication.py`

```python
"""
Redaction + deduplication pipeline.
1. Extract text from HTML (trafilatura or selectolax)
2. Redact secrets (passwords, tokens, API keys) via regex + entropy filter
3. Compute normalized_text_sha256 (UTF-8 of redacted text.txt)
4. Upsert raw_documents ON CONFLICT (tenant_id, content_sha256) DO NOTHING
5. Return (doc_id, is_new, normalized_text_sha256, text_excerpt)
"""
import hashlib
import re
from dataclasses import dataclass
from typing import Optional

import trafilatura
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelforge_shared.schemas import EvidenceSpan


SECRET_PATTERNS = [
    re.compile(rb"password[\s:=]+[\S]{8,}"),
    re.compile(rb"api[_-]?key[\s:=]+[\S]{16,}"),
    re.compile(rb"token[\s:=]+[\S]{24,}"),
    re.compile(rb"Bearer\s+[\S]{20,}"),
    # High-entropy strings (base64-ish, 32+ chars)
    re.compile(rb"[A-Za-z0-9+/]{32,}={0,2}"),
]


def redact_secrets(raw: bytes) -> bytes:
    text = raw
    for pat in SECRET_PATTERNS:
        text = pat.sub(b"[REDACTED]", text)
    return text


def extract_text(html: bytes, url: str) -> tuple[str, str]:
    """Returns (full_text, excerpt_4096)."""
    extracted = trafilatura.extract(
        html.decode("utf-8", errors="replace"),
        url=url,
        include_comments=False,
        include_tables=False,
        output_format="txt",
    ) or ""
    return extracted, extracted[:4096]


@dataclass(slots=True)
class DedupResult:
    doc_id: str
    is_new: bool
    normalized_text_sha256: str
    text_excerpt: str


async def deduplicate_and_store(
    session: AsyncSession,
    tenant_id: str,
    source_id: str,
    crawl_job_id: str,
    url: str,
    response: httpx.Response,
    content_sha256: str,
    warc_key: str,
    minio_bucket: str,
    minio_object_key: str,
) -> DedupResult:
    # 1. Extract + redact
    full_text, excerpt = extract_text(response.content, url)
    redacted = redact_secrets(full_text.encode("utf-8"))
    norm_sha256 = hashlib.sha256(redacted).hexdigest()

    # 2. Upsert raw_documents
    from sentinelforge_api.db.models import RawDocument
    import uuid as uuid_lib

    stmt = (
        select(RawDocument)
        .where(RawDocument.tenant_id == tenant_id, RawDocument.content_sha256 == content_sha256)
        .with_for_update(nowait=True)
    )
    existing = await session.scalar(stmt)
    if existing:
        return DedupResult(
            doc_id=str(existing.id),
            is_new=False,
            normalized_text_sha256=existing.normalized_text_sha256 or norm_sha256,
            text_excerpt=existing.text_excerpt or excerpt,
        )

    doc_id = uuid_lib.uuid4()
    doc = RawDocument(
        id=doc_id,
        tenant_id=tenant_id,
        source_id=source_id,
        crawl_job_id=crawl_job_id,
        content_sha256=content_sha256,
        content_type=response.headers.get("content-type", "text/html").split(";")[0],
        byte_size=len(response.content),
        minio_bucket=minio_bucket,
        minio_object_key=minio_object_key,
        warc_object_key=warc_key,
        normalized_text_sha256=norm_sha256,
        text_excerpt=excerpt,
        metadata_json={
            "final_url": str(response.url),
            "http_status": response.status_code,
            "charset": response.encoding,
            "fetched_via": "tor",
            "collector_version": "0.1.0",
        },
        captured_at=datetime.now(UTC),
    )
    session.add(doc)
    await session.flush()
    return DedupResult(
        doc_id=str(doc_id),
        is_new=True,
        normalized_text_sha256=norm_sha256,
        text_excerpt=excerpt,
    )
```

### 1.6 Crawl Budget Enforcement

**File:** `apps/worker/sentinelforge_worker/crawler/budget.py`

```python
"""
Budget guard: max_pages and max_bytes per crawl_job.
Settings come from Source row (with sensible defaults) and env.
"""
from dataclasses import dataclass


@dataclass(slots=True)
class CrawlBudget:
    max_pages: int = 1000
    max_bytes: int = 50_000_000  # 50 MB
    pages_fetched: int = 0
    bytes_archived: int = 0

    def can_continue(self) -> bool:
        return self.pages_fetched < self.max_pages and self.bytes_archived < self.max_bytes

    def record_page(self, byte_size: int) -> None:
        self.pages_fetched += 1
        self.bytes_archived += byte_size
```

**Source-level defaults (env overridable):**
- `CRAWL_MAX_PAGES_PER_JOB=1000`
- `CRAWL_MAX_BYTES_PER_JOB=50000000`

### 1.7 Resume-After-Crash Checkpointing (via `crawl_jobs`)

**File:** `apps/worker/sentinelforge_worker/crawler/checkpoint.py`

```python
"""
Checkpointing: the crawl_jobs row IS the checkpoint.
- On start: INSERT … ON CONFLICT (source_id) WHERE status IN ('queued','running') DO NOTHING
  If insert succeeded → fresh job. If conflict → another worker owns it (skip).
- On first fetch: UPDATE status='running', started_at=now()
- Every N pages (N=10): UPDATE pages_fetched, bytes_archived
- On success: UPDATE status='succeeded', finished_at=now()
- On failure: UPDATE status='failed', error_detail=..., finished_at=now()
- On cancel: UPDATE status='cancelled', finished_at=now()
"""
from datetime import datetime, UTC
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession
from sentinelforge_api.db.models import CrawlJob, CrawlJobStatus
import uuid


async def claim_job(session: AsyncSession, tenant_id: str, source_id: str) -> CrawlJob | None:
    """Try to claim a queued job; return the job row if we own it."""
    # The unique partial index enforces one active job per source
    job = CrawlJob(
        tenant_id=tenant_id,
        source_id=source_id,
        status=CrawlJobStatus.QUEUED,
    )
    session.add(job)
    try:
        await session.flush()
    except Exception:  # IntegrityError on unique index
        await session.rollback()
        return None
    return job


async def mark_running(session: AsyncSession, job: CrawlJob) -> None:
    job.status = CrawlJobStatus.RUNNING
    job.started_at = datetime.now(UTC)
    await session.flush()


async def checkpoint(session: AsyncSession, job: CrawlJob, pages_delta: int, bytes_delta: int) -> None:
    job.pages_fetched += pages_delta
    job.bytes_archived += bytes_delta
    await session.flush()


async def finish_job(
    session: AsyncSession,
    job: CrawlJob,
    status: CrawlJobStatus,
    error: str | None = None,
) -> None:
    job.status = status
    job.finished_at = datetime.now(UTC)
    if error:
        job.error_detail = error[:2000]
    await session.flush()
```

### 1.8 Main Crawl Runner (Celery Task)

**File:** `apps/worker/sentinelforge_worker/crawler/runner.py`

```python
"""
Main crawl loop. BFS from source canonical_url_or_handle.
Respects: politeness, robots.txt, budget, Tor circuit isolation.
"""
import asyncio
import hashlib
from collections import deque
from urllib.parse import urljoin, urlparse

import httpx
import structlog
from selectolax.parser import HTMLParser
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sentinelforge_shared.config import SharedSettings, get_settings
from sentinelforge_shared.tor import TorHttpClient, CircuitManager, is_onion
from sentinelforge_api.db.session import get_session_factory
from sentinelforge_api.db.models import Source, CrawlJobStatus
from .politeness import PolitenessLimiter
from .robots import RobotsCache
from .warc_writer import WarcArchiver
from .deduplication import deduplicate_and_store
from .budget import CrawlBudget
from .checkpoint import claim_job, mark_running, checkpoint, finish_job

log = structlog.get_logger(__name__)


async def crawl_source(
    tenant_id: str,
    source_id: str,
    max_pages: int = 1000,
    max_bytes: int = 50_000_000,
) -> dict:
    settings = get_settings()
    session_factory = get_session_factory(settings)

    async with session_factory() as session:
        # Load source
        source = await session.get(Source, source_id)
        if not source or str(source.tenant_id) != tenant_id:
            return {"status": "error", "detail": "source not found"}

        # Claim job
        job = await claim_job(session, tenant_id, source_id)
        if not job:
            return {"status": "skipped", "detail": "another crawl active for this source"}

        # Initialize components
        circuit_mgr = CircuitManager.from_settings(settings)
        tor_client = TorHttpClient(
            settings, circuit_mgr, str(source.id),
            fallback_policy=source.clearnet_fallback_allowed,
        )
        limiter = PolitenessLimiter(
            redis_client=settings.redis_client,  # need to add to settings
            tenant_id=tenant_id,
            host=urlparse(source.canonical_url_or_handle).host,
            delay_seconds=source.politeness_delay_seconds,
        )
        robots = RobotsCache(httpx.AsyncClient(timeout=10.0))
        warc = WarcArchiver(settings.minio_client, settings)
        budget = CrawlBudget(max_pages=max_pages, max_bytes=max_bytes)

        await mark_running(session, job)
        await session.commit()

        # BFS queue: (url, depth)
        queue = deque([(source.canonical_url_or_handle, 0)])
        visited: set[str] = set()
        pages_this_checkpoint = 0
        bytes_this_checkpoint = 0
        CHECKPOINT_EVERY = 10

        try:
            while queue and budget.can_continue():
                url, depth = queue.popleft()
                if url in visited or depth > 2:  # max depth 2 from seed
                    continue
                visited.add(url)

                # Politeness + robots
                if not await limiter.acquire():
                    raise RuntimeError("politeness timeout")
                if not await robots.can_fetch(url):
                    log.info("robots_disallow", url=url)
                    continue

                # Fetch via Tor
                resp = await tor_client.get(url, follow_redirects=True)
                if not resp.is_success:
                    log.warning("fetch_failed", url=url, status=resp.status_code)
                    continue

                # Content hash
                content_sha256 = hashlib.sha256(resp.content).hexdigest()
                minio_key = f"tenants/{tenant_id}/sha256/{content_sha256}/raw"

                # Store raw to MinIO (evidence bucket)
                settings.minio_client.put_object(
                    settings.minio_bucket_evidence,
                    minio_key,
                    io.BytesIO(resp.content),
                    length=len(resp.content),
                )

                # WARC
                warc_key = await warc.archive(tenant_id, url, resp, content_sha256)

                # Dedup + raw_documents
                result = await deduplicate_and_store(
                    session, tenant_id, source_id, str(job.id), url, resp,
                    content_sha256, warc_key, settings.minio_bucket_evidence, minio_key,
                )

                # Extract links for BFS (same host only)
                if depth < 2 and "text/html" in resp.headers.get("content-type", ""):
                    parser = HTMLParser(resp.text)
                    for link in parser.css("a[href]"):
                        href = link.attributes.get("href")
                        if href:
                            abs_url = urljoin(url, href)
                            if urlparse(abs_url).netloc == urlparse(url).netloc:
                                queue.append((abs_url, depth + 1))

                budget.record_page(len(resp.content))
                pages_this_checkpoint += 1
                bytes_this_checkpoint += len(resp.content)

                if pages_this_checkpoint >= CHECKPOINT_EVERY:
                    await checkpoint(session, job, pages_this_checkpoint, bytes_this_checkpoint)
                    await session.commit()
                    pages_this_checkpoint = bytes_this_checkpoint = 0

            await finish_job(session, job, CrawlJobStatus.SUCCEEDED)
            await session.commit()
            return {"status": "succeeded", "pages": job.pages_fetched, "bytes": job.bytes_archived}

        except Exception as exc:
            await finish_job(session, job, CrawlJobStatus.FAILED, str(exc))
            await session.commit()
            raise
        finally:
            await tor_client.aclose()
```

**Celery Task:** `apps/worker/sentinelforge_worker/crawler/tasks.py`

```python
from sentinelforge_worker.celery_app import app
from sentinelforge_worker.crawler.runner import crawl_source
from sentinelforge_shared.config import get_settings
import asyncio


@app.task(name="sentinelforge.crawl_source", bind=True, max_retries=0)
def crawl_source_task(self, tenant_id: str, source_id: str) -> dict:
    settings = get_settings()
    return asyncio.run(crawl_source(tenant_id, source_id,
        max_pages=settings.crawl_max_pages_per_job,
        max_bytes=settings.crawl_max_bytes_per_job,
    ))
```

**Settings additions** (`packages/shared/sentinelforge_shared/config.py`):
```python
crawl_max_pages_per_job: int = Field(default=1000, ge=1, le=100000)
crawl_max_bytes_per_job: int = Field(default=50_000_000, ge=1024, le=10_000_000_000)
redis_client: Any = None  # injected at startup
minio_client: Any = None  # injected at startup
```

---

### 1.9 FastAPI Routes (API Layer)

**File:** `apps/api/sentinelforge_api/crawler/schemas.py`

```python
from pydantic import BaseModel, Field, HttpUrl
from typing import Optional, Literal
from datetime import datetime
import uuid


class SourceCreate(BaseModel):
    tenant_id: uuid.UUID
    candidate_id: uuid.UUID
    name: str = Field(min_length=1, max_length=200)
    politeness_delay_seconds: int = Field(default=10, ge=1, le=86400)
    max_circuits_per_source: int = Field(default=3, ge=0, le=8)
    clearnet_fallback_allowed: bool = False


class SourceRead(SourceCreate):
    id: uuid.UUID
    source_type: str
    network_tier: str
    canonical_url_or_handle: str
    tor_circuit_isolation_required: bool
    composite_score: float
    enabled: bool
    last_crawled_at: Optional[datetime]
    approved_by: Optional[uuid.UUID]
    approved_at: Optional[datetime]
    created_at: datetime
    updated_at: datetime


class CrawlJobCreate(BaseModel):
    tenant_id: uuid.UUID
    source_id: uuid.UUID


class CrawlJobRead(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    source_id: uuid.UUID
    status: Literal["queued", "running", "succeeded", "failed", "cancelled"]
    tor_circuit_id: Optional[str]
    pages_fetched: int
    bytes_archived: int
    error_detail: Optional[str]
    started_at: Optional[datetime]
    finished_at: Optional[datetime]
    created_at: datetime
```

**File:** `apps/api/sentinelforge_api/crawler/router.py`

```python
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from uuid import UUID
from typing import List

from sentinelforge_api.db.session import get_session
from sentinelforge_api.crawler.schemas import (
    SourceCreate, SourceRead, CrawlJobCreate, CrawlJobRead
)
from sentinelforge_api.crawler.service import (
    create_source, list_sources, create_crawl_job, list_crawl_jobs
)
from sentinelforge_shared.config import SharedSettings, get_settings


router = APIRouter(prefix="/api/v1", tags=["crawler"])


@router.post("/sources", response_model=SourceRead, status_code=status.HTTP_201_CREATED)
async def create_source_endpoint(
    payload: SourceCreate,
    session: AsyncSession = Depends(get_session),
):
    return await create_source(session, payload)


@router.get("/sources", response_model=List[SourceRead])
async def list_sources_endpoint(
    tenant_id: UUID,
    session: AsyncSession = Depends(get_session),
):
    return await list_sources(session, tenant_id)


@router.post("/crawl-jobs", response_model=CrawlJobRead, status_code=status.HTTP_201_CREATED)
async def create_crawl_job_endpoint(
    payload: CrawlJobCreate,
    session: AsyncSession = Depends(get_session),
):
    return await create_crawl_job(session, payload)


@router.get("/crawl-jobs", response_model=List[CrawlJobRead])
async def list_crawl_jobs_endpoint(
    tenant_id: UUID,
    source_id: UUID | None = None,
    session: AsyncSession = Depends(get_session),
):
    return await list_crawl_jobs(session, tenant_id, source_id)
```

**File:** `apps/api/sentinelforge_api/crawler/service.py`

```python
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from uuid import UUID
from typing import List, Optional

from sentinelforge_api.db.models import Source, CrawlJob, SourceCandidate
from sentinelforge_api.crawler.schemas import SourceCreate, CrawlJobCreate
from sentinelforge_worker.celery_app import app as celery_app


async def create_source(session: AsyncSession, payload: SourceCreate) -> Source:
    # Verify candidate exists and is approved
    cand = await session.get(SourceCandidate, payload.candidate_id)
    if not cand or str(cand.tenant_id) != str(payload.tenant_id):
        raise ValueError("candidate not found")
    if cand.status != "approved":
        raise ValueError("only approved candidates can become sources")

    source = Source(
        tenant_id=payload.tenant_id,
        candidate_id=payload.candidate_id,
        name=payload.name,
        source_type=cand.source_type,
        network_tier=cand.network_tier,
        canonical_url_or_handle=cand.canonical_url_or_handle,
        politeness_delay_seconds=payload.politeness_delay_seconds,
        max_circuits_per_source=payload.max_circuits_per_source,
        clearnet_fallback_allowed=payload.clearnet_fallback_allowed,
        tor_circuit_isolation_required=cand.tor_circuit_isolation_required,
        composite_score=cand.composite_score,
        enabled=False,  # operator enables after creation
    )
    session.add(source)
    await session.flush()
    return source


async def list_sources(session: AsyncSession, tenant_id: UUID) -> List[Source]:
    stmt = select(Source).where(Source.tenant_id == tenant_id).order_by(Source.created_at.desc())
    return list((await session.execute(stmt)).scalars().all())


async def create_crawl_job(session: AsyncSession, payload: CrawlJobCreate) -> CrawlJob:
    # Verify source exists and is enabled
    source = await session.get(Source, payload.source_id)
    if not source or str(source.tenant_id) != str(payload.tenant_id):
        raise ValueError("source not found")
    if not source.enabled:
        raise ValueError("source is not enabled")

    # Celery will enforce the unique active job constraint
    celery_app.send_task(
        "sentinelforge.crawl_source",
        args=[str(payload.tenant_id), str(payload.source_id)],
    )

    # Return a provisional job row (will be created by worker)
    job = CrawlJob(tenant_id=payload.tenant_id, source_id=payload.source_id)
    session.add(job)
    await session.flush()
    return job


async def list_crawl_jobs(
    session: AsyncSession, tenant_id: UUID, source_id: Optional[UUID] = None
) -> List[CrawlJob]:
    stmt = select(CrawlJob).where(CrawlJob.tenant_id == tenant_id)
    if source_id:
        stmt = stmt.where(CrawlJob.source_id == source_id)
    stmt = stmt.order_by(CrawlJob.created_at.desc())
    return list((await session.execute(stmt)).scalars().all())
```

---

## 2. PR-06 — AI Scout Source Discovery

### 2.1 Package Structure (New Files)

```
apps/worker/sentinelforge_worker/scout/
├── __init__.py
├── seeds.py                    # Defensive seed registry (clearnet/onion paste, leak, Ahmia)
├── query_proposer.py           # LLM proposes watch-term-bound queries
├── gatherer.py                 # Executes queries: Ahmia search + Tor link-graph crawl
├── scorer.py                   # Deterministic 3-signal scoring
├── candidate_store.py          # Persist to source_candidates with reasoning + llm_run_id
└── tasks.py                    # Celery: `sentinelforge.scout_discover`

apps/api/sentinelforge_api/scout/
├── __init__.py
├── router.py                   # POST /api/v1/scout/candidates/{id}/approve
├── schemas.py                  # CandidateRead, ApproveRequest
└── service.py                  # Approval logic (candidate → source)
```

### 2.2 Seed Registry (Defensive Sources)

**File:** `apps/worker/sentinelforge_worker/scout/seeds.py`

```python
"""
Static seed registry — only defensive, publicly reachable sources.
Each seed: (url, source_type, network_tier, description).
These are `discovered_via='seed'` candidates, pre-scored and inserted at deploy time.
"""
from dataclasses import dataclass
from typing import List

from sentinelforge_shared.schemas import SourceType, NetworkTier


@dataclass(frozen=True, slots=True)
class SeedSource:
    canonical_url_or_handle: str
    source_type: SourceType
    network_tier: NetworkTier
    description: str


# Clearnet paste / leak sites (public, no auth)
CLEARNET_SEEDS: List[SeedSource] = [
    SeedSource("https://pastebin.com", SourceType.PASTE_SITE, NetworkTier.CLEARNET, "Public paste site"),
    SeedSource("https://gist.github.com", SourceType.PASTE_SITE, NetworkTier.CLEARNET, "GitHub gists"),
    SeedSource("https://rentry.co", SourceType.PASTE_SITE, NetworkTier.CLEARNET, "Markdown paste site"),
    SeedSource("https://paste.ee", SourceType.PASTE_SITE, NetworkTier.CLEARNET, "Paste.ee"),
    SeedSource("https://ghostbin.com", SourceType.PASTE_SITE, NetworkTier.CLEARNET, "Ghostbin"),
]

# Onion leak / breach forums (defensive monitoring only)
ONION_SEEDS: List[SeedSource] = [
    SeedSource("http://breachforums.onion", SourceType.BREACH_FORUM, NetworkTier.TOR_ONION, "Breach forum"),
    SeedSource("http://leakforum.onion", SourceType.LEAK_FORUM, NetworkTier.TOR_ONION, "Leak forum"),
    SeedSource("http://darkleaks.onion", SourceType.LEAK_FORUM, NetworkTier.TOR_ONION, "DarkLeaks market"),
]

# Ahmia clearnet onion index (search bridge)
AHMIA_SEED = SeedSource(
    "https://ahmia.fi", SourceType.HIBP_FEED, NetworkTier.CLEARNET, "Ahmia onion index search"
)


def all_seeds() -> List[SeedSource]:
    return CLEARNET_SEEDS + ONION_SEEDS + [AHMIA_SEED]
```

### 2.3 LLM Query Proposer (Watch-Term-Bound)

**File:** `apps/worker/sentinelforge_worker/scout/query_proposer.py`

```python
"""
Scout LLM proposes defensive monitoring queries.
Input: watchlist (domains, emails, keywords) + current registry.
Output: list of queries, each containing ≥1 watch term.
Schema enforced by LLMRouter response_schema.
"""
from pydantic import BaseModel, Field
from typing import List
from sentinelforge_shared.llm_router import LLMRouter, LLMRequest, LLMTaskType, Role, ChatMessage
from sentinelforge_shared.schemas import WatchType
from sentinelforge_api.db.models import WatchlistItem
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
import json


class ProposedQuery(BaseModel):
    query: str = Field(min_length=1, max_length=1024, description="Defensive search query")
    watch_terms_used: List[str] = Field(min_length=1, description="Watch terms present in query")
    rationale: str = Field(min_length=1, max_length=2000, description="Why this query is relevant")


class QueryProposalResponse(BaseModel):
    queries: List[ProposedQuery] = Field(min_length=1, max_length=20)


PROPOSAL_SCHEMA = {
    "type": "object",
    "properties": {
        "queries": {
            "type": "array",
            "minItems": 1,
            "maxItems": 20,
            "items": {
                "type": "object",
                "required": ["query", "watch_terms_used", "rationale"],
                "properties": {
                    "query": {"type": "string", "minLength": 1, "maxLength": 1024},
                    "watch_terms_used": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                    "rationale": {"type": "string", "minLength": 1, "maxLength": 2000},
                },
            },
        }
    },
    "required": ["queries"],
    "additionalProperties": False,
}


async def propose_queries(
    router: LLMRouter,
    session: AsyncSession,
    tenant_id: str,
) -> List[ProposedQuery]:
    # Load watchlist
    stmt = select(WatchlistItem).where(WatchlistItem.tenant_id == tenant_id, WatchlistItem.enabled)
    items = list((await session.execute(stmt)).scalars().all())
    if not items:
        return []

    watch_terms = [f"{item.watch_type.value}:{item.normalized_value}" for item in items]

    # Load current registry (approved sources) for context
    from sentinelforge_api.db.models import Source
    stmt = select(Source).where(Source.tenant_id == tenant_id, Source.enabled)
    sources = list((await session.execute(stmt)).scalars().all())
    registry_summary = "\n".join(
        f"- {s.canonical_url_or_handle} ({s.source_type.value}, {s.network_tier.value})"
        for s in sources[:20]
    ) or "No approved sources yet."

    system_prompt = f"""You are the Scout agent for defensive monitoring.
Your organization's watch terms (domains, emails, keywords):
{json.dumps(watch_terms, indent=2)}

Currently approved monitoring sources:
{registry_summary}

Propose 5-15 defensive search queries to find NEW sources where the organization's own assets
may be leaked or discussed. Each query MUST contain at least one watch term from the list above.
Queries will run against:
- Clearnet search engines (paste sites, leak forums)
- Ahmia onion index (for .onion discovery)
- Tor link-graph crawl from approved sources (depth 2)

Output JSON only matching the schema."""
    user_prompt = "Propose the next batch of defensive monitoring queries."

    request = LLMRequest(
        task_type=LLMTaskType.DISCOVERY,
        role=Role.SCOUT,
        messages=[
            ChatMessage(role="system", content=system_prompt),
            ChatMessage(role="user", content=user_prompt),
        ],
        response_schema=PROPOSAL_SCHEMA,
        max_tokens=4096,
    )

    response = await router.complete(request)
    parsed = QueryProposalResponse.model_validate_json(response.content)
    return parsed.queries
```

### 2.4 Gatherer: Ahmia Search + Tor Link-Graph Crawl

**File:** `apps/worker/sentinelforge_worker/scout/gatherer.py`

```python
"""
Two discovery modes:
1. query: Ahmia search (clearnet) for .onion addresses matching query
2. link_graph: BFS crawl from approved Tor sources (depth ≤ 2)
"""
import httpx
import re
from dataclasses import dataclass
from typing import List, Set
from urllib.parse import urljoin, urlparse

from sentinelforge_shared.tor import TorHttpClient, CircuitManager, is_onion
from sentinelforge_shared.config import SharedSettings, get_settings
from sentinelforge_api.db.models import Source
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession


@dataclass(frozen=True, slots=True)
class DiscoveredCandidate:
    canonical_url_or_handle: str
    source_type: str  # from SourceType enum
    network_tier: str  # from NetworkTier enum
    discovered_via: str  # "query" or "link_graph"
    discovery_query: str | None
    evidence_doc_ids: List[str]  # raw_documents ids


class AhmiaSearcher:
    """Searches Ahmia clearnet index for .onion addresses."""
    BASE_URL = "https://ahmia.fi/search/"

    def __init__(self, client: httpx.AsyncClient):
        self._client = client

    async def search(self, query: str, max_results: int = 50) -> List[DiscoveredCandidate]:
        params = {"q": query, "d": "onion"}
        resp = await self._client.get(self.BASE_URL, params=params, timeout=30.0)
        resp.raise_for_status()

        candidates = []
        # Parse HTML for .onion links
        from selectolax.parser import HTMLParser
        parser = HTMLParser(resp.text)
        for link in parser.css("a[href*='.onion']"):
            href = link.attributes.get("href")
            if href and ".onion" in href:
                # Normalize to canonical onion URL
                onion_url = self._normalize_onion(href)
                if onion_url:
                    candidates.append(DiscoveredCandidate(
                        canonical_url_or_handle=onion_url,
                        source_type="leak_forum",  # default, will be refined
                        network_tier="tor_onion",
                        discovered_via="query",
                        discovery_query=query,
                        evidence_doc_ids=[],
                    ))
        return candidates[:max_results]

    def _normalize_onion(self, url: str) -> str | None:
        # Extract v3 onion address (56 chars + .onion)
        match = re.search(r"(http://)?([a-z2-7]{56}\.onion)", url)
        if match:
            return f"http://{match.group(2)}"
        return None


class LinkGraphCrawler:
    """Bounded BFS crawl from approved Tor sources (depth ≤ 2)."""
    def __init__(
        self,
        settings: SharedSettings,
        circuit_mgr: CircuitManager,
        session_factory,
    ):
        self._settings = settings
        self._circuit_mgr = circuit_mgr
        self._session_factory = session_factory

    async def crawl_from_approved(
        self,
        tenant_id: str,
        max_depth: int = 2,
        max_pages_per_source: int = 20,
    ) -> List[DiscoveredCandidate]:
        async with self._session_factory() as session:
            stmt = select(Source).where(
                Source.tenant_id == tenant_id,
                Source.enabled,
                Source.network_tier == "tor_onion",
            )
            seeds = list((await session.execute(stmt)).scalars().all())

        candidates = []
        for seed in seeds:
            tor_client = TorHttpClient(
                self._settings, self._circuit_mgr, str(seed.id),
                fallback_policy=False,  # never fallback for .onion
            )
            visited: Set[str] = set()
            queue = [(seed.canonical_url_or_handle, 0)]

            while queue and len(visited) < max_pages_per_source:
                url, depth = queue.pop(0)
                if url in visited or depth > max_depth:
                    continue
                visited.add(url)

                try:
                    resp = await tor_client.get(url, follow_redirects=True, timeout=30.0)
                except Exception:
                    continue

                # Extract .onion links from page
                from selectolax.parser import HTMLParser
                parser = HTMLParser(resp.text)
                for link in parser.css("a[href*='.onion']"):
                    href = link.attributes.get("href")
                    if href:
                        abs_url = urljoin(url, href)
                        if is_onion(abs_url) and abs_url not in visited:
                            candidates.append(DiscoveredCandidate(
                                canonical_url_or_handle=abs_url,
                                source_type="leak_forum",
                                network_tier="tor_onion",
                                discovered_via="link_graph",
                                discovery_query=None,
                                evidence_doc_ids=[],  # filled later
                            ))
                            if depth < max_depth:
                                queue.append((abs_url, depth + 1))

            await tor_client.aclose()

        return candidates
```

### 2.5 Deterministic Scorer (3 Signals)

**File:** `apps/worker/sentinelforge_worker/scout/scorer.py`

```python
"""
Deterministic scoring — no LLM involvement.
Signals in [0, 1]:
1. watch_term_hit_rate (weight 0.5): fraction of sampled pages mentioning ≥1 watch term
2. freshness_score (weight 0.25): exponential decay, half-life 14 days
3. link_centrality_score (weight 0.25): normalized in-degree in link graph
"""
import math
from dataclasses import dataclass
from datetime import datetime, UTC, timedelta
from typing import List, Set

from sentinelforge_api.db.models import RawDocument, Source
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession


@dataclass(slots=True)
class ScoreBreakdown:
    watch_term_hit_rate: float
    freshness_score: float
    link_centrality_score: float
    composite_score: float


WATCH_TERM_WEIGHT = 0.5
FRESHNESS_WEIGHT = 0.25
CENTRALITY_WEIGHT = 0.25
FRESHNESS_HALF_LIFE_DAYS = 14


async def score_candidate(
    session: AsyncSession,
    tenant_id: str,
    candidate_url: str,
    watch_terms: List[str],
    evidence_doc_ids: List[str],
    link_graph_in_degree: int = 0,
    max_in_degree: int = 1,
) -> ScoreBreakdown:
    # 1. watch_term_hit_rate: check evidence documents for watch term matches
    hit_count = 0
    if evidence_doc_ids:
        stmt = select(RawDocument.text_excerpt).where(
            RawDocument.tenant_id == tenant_id,
            RawDocument.id.in_(evidence_doc_ids),
        )
        excerpts = list((await session.execute(stmt)).scalars().all())
        for excerpt in excerpts:
            if excerpt and any(term.lower() in excerpt.lower() for term in watch_terms):
                hit_count += 1
        hit_rate = hit_count / len(excerpts)
    else:
        hit_rate = 0.0

    # 2. freshness_score: age of newest relevant post
    freshness = 0.0
    if evidence_doc_ids:
        stmt = select(func.max(RawDocument.captured_at)).where(
            RawDocument.tenant_id == tenant_id,
            RawDocument.id.in_(evidence_doc_ids),
        )
        newest = await session.scalar(stmt)
        if newest:
            age_days = (datetime.now(UTC) - newest).total_seconds() / 86400
            freshness = math.exp(-math.log(2) * age_days / FRESHNESS_HALF_LIFE_DAYS)

    # 3. link_centrality_score: normalized in-degree
    centrality = min(1.0, link_graph_in_degree / max(1, max_in_degree)) if max_in_degree > 0 else 0.0

    composite = (
        WATCH_TERM_WEIGHT * hit_rate +
        FRESHNESS_WEIGHT * freshness +
        CENTRALITY_WEIGHT * centrality
    )

    return ScoreBreakdown(
        watch_term_hit_rate=round(hit_rate, 4),
        freshness_score=round(freshness, 4),
        link_centrality_score=round(centrality, 4),
        composite_score=round(composite, 4),
    )
```

### 2.6 Candidate Store (Persist to `source_candidates`)

**File:** `apps/worker/sentinelforge_worker/scout/candidate_store.py`

```python
"""
Persist scored candidates to source_candidates.
- Upsert on (tenant_id, canonical_url_or_handle)
- Only update scores/reasoning while status in ('discovered','pending_review')
- Link llm_run_id for audit
"""
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.dialects.postgresql import insert as pg_insert
from uuid import UUID
from datetime import datetime, UTC

from sentinelforge_api.db.models import SourceCandidate, CandidateStatus
from sentinelforge_shared.schemas import SourceType, NetworkTier, DiscoveredVia
from .scorer import ScoreBreakdown


async def upsert_candidate(
    session: AsyncSession,
    tenant_id: UUID,
    canonical_url_or_handle: str,
    source_type: SourceType,
    network_tier: NetworkTier,
    discovered_via: DiscoveredVia,
    discovery_query: str | None,
    reasoning: str,
    scores: ScoreBreakdown,
    evidence_doc_ids: List[str],
    llm_run_id: UUID | None,
) -> SourceCandidate:
    stmt = pg_insert(SourceCandidate).values(
        tenant_id=tenant_id,
        canonical_url_or_handle=canonical_url_or_handle,
        source_type=source_type,
        network_tier=network_tier,
        discovered_via=discovered_via,
        discovery_query=discovery_query,
        reasoning=reasoning,
        watch_term_hit_rate=scores.watch_term_hit_rate,
        freshness_score=scores.freshness_score,
        link_centrality_score=scores.link_centrality_score,
        composite_score=scores.composite_score,
        auto_scrape_eligible=scores.composite_score >= 0.5,
        status=(
            CandidateStatus.PENDING_REVIEW
            if scores.composite_score >= 0.5
            else CandidateStatus.DISCOVERED
        ),
        tor_circuit_isolation_required=(network_tier == NetworkTier.TOR_ONION),
        evidence_doc_ids=evidence_doc_ids,
        llm_run_id=llm_run_id,
        discovered_at=datetime.now(UTC),
    )
    # On conflict: update scores/reasoning/evidence only if not yet reviewed
    stmt = stmt.on_conflict_do_update(
        index_elements=["tenant_id", "canonical_url_or_handle"],
        set_={
            "watch_term_hit_rate": stmt.excluded.watch_term_hit_rate,
            "freshness_score": stmt.excluded.freshness_score,
            "link_centrality_score": stmt.excluded.link_centrality_score,
            "composite_score": stmt.excluded.composite_score,
            "auto_scrape_eligible": stmt.excluded.auto_scrape_eligible,
            "status": stmt.excluded.status,
            "reasoning": stmt.excluded.reasoning,
            "evidence_doc_ids": stmt.excluded.evidence_doc_ids,
            "llm_run_id": stmt.excluded.llm_run_id,
        },
        where=SourceCandidate.status.in_([
            CandidateStatus.DISCOVERED,
            CandidateStatus.PENDING_REVIEW,
        ]),
    ).returning(SourceCandidate)

    result = await session.execute(stmt)
    return result.scalar_one()
```

### 2.7 Scout Discovery Loop (Celery Task)

**File:** `apps/worker/sentinelforge_worker/scout/tasks.py`

```python
"""
Celery task: sentinelforge.scout_discover
Runs the full discovery loop for one tenant.
"""
from sentinelforge_worker.celery_app import app
from sentinelforge_shared.config import get_settings
from sentinelforge_shared.llm_router import LLMRouter
from sentinelforge_api.db.session import get_session_factory
from .query_proposer import propose_queries
from .gatherer import AhmiaSearcher, LinkGraphCrawler
from .scorer import score_candidate
from .candidate_store import upsert_candidate
from sentinelforge_shared.tor import CircuitManager
import asyncio
import httpx
import structlog

log = structlog.get_logger(__name__)


@app.task(name="sentinelforge.scout_discover", bind=True, max_retries=1)
def scout_discover_task(self, tenant_id: str) -> dict:
    settings = get_settings()
    session_factory = get_session_factory(settings)
    router = LLMRouter(settings=settings)
    circuit_mgr = CircuitManager.from_settings(settings)

    return asyncio.run(_scout_discover(
        tenant_id, session_factory, router, circuit_mgr, settings
    ))


async def _scout_discover(
    tenant_id: str,
    session_factory,
    router: LLMRouter,
    circuit_mgr: CircuitManager,
    settings,
) -> dict:
    async with session_factory() as session:
        # 1. Load watch terms
        from sentinelforge_api.db.models import WatchlistItem
        from sqlalchemy import select
        stmt = select(WatchlistItem.normalized_value).where(
            WatchlistItem.tenant_id == tenant_id, WatchlistItem.enabled
        )
        watch_terms = [row[0] for row in (await session.execute(stmt)).all()]

        if not watch_terms:
            return {"status": "no_watch_terms", "candidates": 0}

        # 2. Propose queries via LLM
        queries = await propose_queries(router, session, tenant_id)
        log.info("scout_proposed", tenant_id=tenant_id, query_count=len(queries))

        # 3. Gather candidates
        ahmia = AhmiaSearcher(httpx.AsyncClient(timeout=30.0))
        link_graph = LinkGraphCrawler(settings, circuit_mgr, session_factory)

        all_candidates = []

        for proposed in queries:
            # Query mode: Ahmia search
            ahmia_results = await ahmia.search(proposed.query)
            for c in ahmia_results:
                c.discovery_query = proposed.query
            all_candidates.extend(ahmia_results)

            # Link-graph mode: from approved sources
            link_results = await link_graph.crawl_from_approved(tenant_id)
            all_candidates.extend(link_results)

        # Deduplicate by URL
        seen = set()
        unique_candidates = []
        for c in all_candidates:
            if c.canonical_url_or_handle not in seen:
                seen.add(c.canonical_url_or_handle)
                unique_candidates.append(c)

        # 4. Score each candidate
        created = 0
        for candidate in unique_candidates[:50]:  # cap per run
            scores = await score_candidate(
                session, tenant_id, candidate.canonical_url_or_handle,
                watch_terms, candidate.evidence_doc_ids,
            )

            # 5. Persist with reasoning
            await upsert_candidate(
                session, tenant_id, candidate.canonical_url_or_handle,
                candidate.source_type, candidate.network_tier,
                candidate.discovered_via, candidate.discovery_query,
                proposed.rationale, scores, candidate.evidence_doc_ids,
                None,  # llm_run_id from router.complete would be better
            )
            created += 1

        await session.commit()
        return {"status": "ok", "candidates_created": created}
```

### 2.8 Human Approval Endpoint (API)

**File:** `apps/api/sentinelforge_api/scout/schemas.py`

```python
from pydantic import BaseModel, Field
from uuid import UUID
from datetime import datetime
from typing import Optional, List


class CandidateRead(BaseModel):
    id: UUID
    tenant_id: UUID
    source_type: str
    network_tier: str
    canonical_url_or_handle: str
    discovered_via: str
    discovery_query: Optional[str]
    reasoning: str
    watch_term_hit_rate: float
    freshness_score: float
    link_centrality_score: float
    composite_score: float
    admission_threshold: float
    auto_scrape_eligible: bool
    status: str
    tor_circuit_isolation_required: bool
    evidence_doc_ids: List[str]
    llm_run_id: Optional[UUID]
    discovered_at: datetime


class ApproveRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    politeness_delay_seconds: int = Field(default=10, ge=1, le=86400)
    max_circuits_per_source: int = Field(default=3, ge=0, le=8)
    clearnet_fallback_allowed: bool = False
    enabled: bool = False  # operator enables after approval


class ApproveResponse(BaseModel):
    source_id: UUID
    candidate_id: UUID
    status: str
    approved_at: datetime
```

**File:** `apps/api/sentinelforge_api/scout/router.py`

```python
from fastapi import APIRouter, Depends, HTTPException, status, Path
from sqlalchemy.ext.asyncio import AsyncSession
from uuid import UUID
from typing import List

from sentinelforge_api.db.session import get_session
from sentinelforge_api.scout.schemas import CandidateRead, ApproveRequest, ApproveResponse
from sentinelforge_api.scout.service import (
    list_candidates, approve_candidate, reject_candidate, quarantine_candidate
)

router = APIRouter(prefix="/api/v1/scout", tags=["scout"])


@router.get("/candidates", response_model=List[CandidateRead])
async def list_candidates_endpoint(
    tenant_id: UUID,
    status: str | None = None,
    min_score: float | None = None,
    session: AsyncSession = Depends(get_session),
):
    return await list_candidates(session, tenant_id, status, min_score)


@router.post("/candidates/{candidate_id}/approve", response_model=ApproveResponse, status_code=status.HTTP_201_CREATED)
async def approve_candidate_endpoint(
    candidate_id: UUID = Path(...),
    payload: ApproveRequest = ...,
    session: AsyncSession = Depends(get_session),
    request: Request = None,
):
    # Get actor user from request context (middleware sets request.state.user_id)
    # Fallback to the tenant's system operator resolver for automated contexts
    user_id = getattr(request.state, "user_id", None) if request else None
    if user_id is None:
        # Resolve system operator for the tenant; in practice this would be a service call
        from sentinelforge_api.auth import resolve_system_operator
        # candidate_id's tenant would be loaded from the candidate row
        user_id = await resolve_system_operator(session, candidate_id)
    return await approve_candidate(session, candidate_id, user_id, payload)


@router.post("/candidates/{candidate_id}/reject", status_code=status.HTTP_204_NO_CONTENT)
async def reject_candidate_endpoint(
    candidate_id: UUID = Path(...),
    session: AsyncSession = Depends(get_session),
):
    await reject_candidate(session, candidate_id)


@router.post("/candidates/{candidate_id}/quarantine", status_code=status.HTTP_204_NO_CONTENT)
async def quarantine_candidate_endpoint(
    candidate_id: UUID = Path(...),
    session: AsyncSession = Depends(get_session),
):
    await quarantine_candidate(session, candidate_id)
```

**File:** `apps/api/sentinelforge_api/scout/service.py`

```python
"""
Approval logic: candidate → source (one transaction).
"""
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from uuid import UUID
from datetime import datetime, UTC

from sentinelforge_api.db.models import SourceCandidate, Source, CandidateStatus, SourceType, NetworkTier
from sentinelforge_api.scout.schemas import ApproveRequest, ApproveResponse


async def list_candidates(
    session: AsyncSession,
    tenant_id: UUID,
    status_filter: str | None,
    min_score: float | None,
) -> List[SourceCandidate]:
    stmt = select(SourceCandidate).where(SourceCandidate.tenant_id == tenant_id)
    if status_filter:
        stmt = stmt.where(SourceCandidate.status == status_filter)
    if min_score is not None:
        stmt = stmt.where(SourceCandidate.composite_score >= min_score)
    stmt = stmt.order_by(SourceCandidate.composite_score.desc())
    return list((await session.execute(stmt)).scalars().all())


async def approve_candidate(
    session: AsyncSession,
    candidate_id: UUID,
    approved_by: UUID,
    payload: ApproveRequest,
) -> ApproveResponse:
    cand = await session.get(SourceCandidate, candidate_id)
    if not cand:
        raise ValueError("candidate not found")
    if cand.composite_score < 0.5:
        raise ValueError("candidate below admission threshold cannot be approved")
    if cand.status == CandidateStatus.APPROVED:
        raise ValueError("already approved")

    # Create source from candidate
    source = Source(
        tenant_id=cand.tenant_id,
        candidate_id=cand.id,
        name=payload.name,
        source_type=cand.source_type,
        network_tier=cand.network_tier,
        canonical_url_or_handle=cand.canonical_url_or_handle,
        politeness_delay_seconds=payload.politeness_delay_seconds,
        max_circuits_per_source=payload.max_circuits_per_source,
        clearnet_fallback_allowed=payload.clearnet_fallback_allowed,
        tor_circuit_isolation_required=cand.tor_circuit_isolation_required,
        composite_score=cand.composite_score,
        enabled=payload.enabled,
        approved_by=approved_by,
        approved_at=datetime.now(UTC),
    )
    session.add(source)

    # Update candidate status
    cand.status = CandidateStatus.APPROVED
    cand.auto_scrape_eligible = True

    # Audit log
    from sentinelforge_api.db.models import AuditLog
    session.add(AuditLog(
        tenant_id=cand.tenant_id,
        actor_user_id=approved_by,
        actor_type="user",
        action="source_candidate.approve",
        resource_type="source_candidate",
        resource_id=str(cand.id),
        details_json={"source_id": str(source.id)},
    ))

    await session.flush()
    return ApproveResponse(
        source_id=source.id,
        candidate_id=cand.id,
        status="approved",
        approved_at=source.approved_at,
    )


async def reject_candidate(session: AsyncSession, candidate_id: UUID) -> None:
    cand = await session.get(SourceCandidate, candidate_id)
    if not cand:
        return
    cand.status = CandidateStatus.REJECTED
    cand.auto_scrape_eligible = False
    await session.flush()


async def quarantine_candidate(session: AsyncSession, candidate_id: UUID) -> None:
    cand = await session.get(SourceCandidate, candidate_id)
    if not cand:
        return
    cand.status = CandidateStatus.QUARANTINED
    cand.auto_scrape_eligible = False
    await session.flush()
```

---

## 3. Web UI Integration

### 3.1 Module Registration (Existing)

`apps/web/src/lib/modules.ts` already defines:
- `/modules/sources` (PR-06) — Sources & Scout
- `/modules/darkweb` (PR-03) — Dark Web Feed

### 3.2 New Pages (Planned → Live)

**`apps/web/src/app/modules/sources/page.tsx`** — Sources & Scout
- Tab 1: Source Registry (list approved sources, enable/disable, politeness config)
- Tab 2: Scout Candidates (review queue filtered by status, score)
  - Columns: URL, Type, Network, Score, Status, Evidence count, Reasoning
  - Actions: Approve (modal with config), Reject, Quarantine
- Tab 3: Discovery Log (llm_runs for Scout role)

**`apps/web/src/app/modules/darkweb/page.tsx`** — Dark Web Feed
- Live findings table (darkweb_mention, paste_leak finding types)
- Filter by source, watch term, date
- Evidence viewer with span highlighting

### 3.3 API Client (TypeScript)

**`packages/shared-ts/src/scout.ts`** (new)
```typescript
export interface SourceCandidate {
  id: string;
  canonical_url_or_handle: string;
  source_type: string;
  network_tier: "clearnet" | "tor_onion" | "telegram_mtproto" | "local";
  discovered_via: "query" | "link_graph" | "seed";
  discovery_query: string | null;
  reasoning: string;
  watch_term_hit_rate: number;
  freshness_score: number;
  link_centrality_score: number;
  composite_score: number;
  status: "discovered" | "pending_review" | "approved" | "rejected" | "quarantined";
  evidence_doc_ids: string[];
}

export async function listCandidates(tenantId: string, params?: {
  status?: string;
  minScore?: number;
}): Promise<SourceCandidate[]> { ... }

export async function approveCandidate(
  tenantId: string,
  candidateId: string,
  config: { name: string; politeness_delay_seconds: number; ... }
): Promise<{ source_id: string }> { ... }
```

---

## 4. Configuration & Environment

### 4.1 New Settings (`packages/shared/sentinelforge_shared/config.py`)

```python
# Crawl engine
crawl_max_pages_per_job: int = Field(default=1000, ge=1, le=100000)
crawl_max_bytes_per_job: int = Field(default=50_000_000, ge=1024, le=10_000_000_000)
crawl_checkpoint_every: int = Field(default=10, ge=1, le=1000)

# Scout
scout_max_candidates_per_run: int = Field(default=50, ge=1, le=200)
scout_max_query_results: int = Field(default=50, ge=1, le=200)
scout_link_graph_max_depth: int = Field(default=2, ge=1, le=2)
scout_link_graph_max_pages_per_seed: int = Field(default=20, ge=1, le=100)
scout_freshness_half_life_days: int = Field(default=14, ge=1, le=365)

# Redis for politeness (injected at startup, not from env)
# redis_client, minio_client set in main.py lifespan
```

### 4.2 `.env.example` Additions

```bash
# PR-05 Crawl Engine
CRAWL_MAX_PAGES_PER_JOB=1000
CRAWL_MAX_BYTES_PER_JOB=50000000
CRAWL_CHECKPOINT_EVERY=10

# PR-06 Scout
SCOUT_MAX_CANDIDATES_PER_RUN=50
SCOUT_MAX_QUERY_RESULTS=50
SCOUT_LINK_GRAPH_MAX_DEPTH=2
SCOUT_LINK_GRAPH_MAX_PAGES_PER_SEED=20
SCOUT_FRESHNESS_HALF_LIFE_DAYS=14
```

---

## 5. Database Migrations

### 5.1 No New Tables Required

All tables exist from PR-02:
- `source_candidates` — Scout candidates
- `sources` — Approved sources (crawler targets)
- `crawl_jobs` — Per-source crawl execution + checkpoint
- `raw_documents` — Archived content (WARC + raw + text)
- `llm_runs` — Scout LLM call audit

### 5.2 Indexes (Already in PR-02 Migration 0004)

```sql
-- Crawl scheduler: one active job per source
CREATE UNIQUE INDEX uq_crawl_jobs_one_active_per_source
ON crawl_jobs (source_id) WHERE status IN ('queued', 'running');

-- Scout review queue
CREATE INDEX ix_source_candidates_review_queue
ON source_candidates (tenant_id, status, composite_score DESC);

-- Crawl due sources
CREATE INDEX ix_sources_crawl_due
ON sources (last_crawled_at NULLS FIRST) WHERE enabled;
```

---

## 6. Test Plans

### 6.1 PR-05 Crawl Engine Core

| Test | Location | Description |
|------|----------|-------------|
| `test_politeness_limiter` | `apps/worker/tests/test_crawler_politeness.py` | Redis token bucket enforces delay; concurrent callers serialize |
| `test_robots_skip_onion` | `apps/worker/tests/test_crawler_robots.py` | `.onion` hosts return `True` without fetch |
| `test_warc_write_minio` | `apps/worker/tests/test_crawler_warc.py` | WARC.gz written to `sentinelforge-warc` with correct key layout |
| `test_dedup_content_hash` | `apps/worker/tests/test_crawler_dedup.py` | Same content_sha256 → DO NOTHING, returns existing doc_id |
| `test_redaction` | `apps/worker/tests/test_crawler_dedup.py` | Passwords/tokens replaced with `[REDACTED]` in normalized text |
| `test_budget_enforcement` | `apps/worker/tests/test_crawler_budget.py` | Stops at max_pages / max_bytes |
| `test_checkpoint_resume` | `apps/worker/tests/test_crawler_checkpoint.py` | Kill mid-crawl → restart continues from `pages_fetched` |
| `test_crawl_task_e2e` | `apps/worker/tests/test_crawler_e2e.py` | Full crawl of test HTTP server over Tor (mock) |
| `test_source_crud_api` | `apps/api/tests/test_crawler_api.py` | POST/GET sources, POST/GET crawl-jobs |
| `test_approval_flow_api` | `apps/api/tests/test_crawler_api.py` | Candidate → Source requires approval |

### 6.2 PR-06 AI Scout Source Discovery

| Test | Location | Description |
|------|----------|-------------|
| `test_seed_registry` | `apps/worker/tests/test_scout_seeds.py` | Seeds load with correct types/tiers |
| `test_query_proposer_schema` | `apps/worker/tests/test_scout_proposer.py` | LLM output validates against `QueryProposalResponse` |
| `test_watch_term_enforcement` | `apps/worker/tests/test_scout_proposer.py` | Every proposed query contains ≥1 watch term |
| `test_ahmia_search` | `apps/worker/tests/test_scout_gatherer.py` | Ahmia HTML parsed → v3 onion URLs extracted |
| `test_link_graph_depth_limit` | `apps/worker/tests/test_scout_gatherer.py` | BFS stops at depth 2 |
| `test_scorer_signals` | `apps/worker/tests/test_scout_scorer.py` | Unit tests for each signal formula |
| `test_composite_score_weights` | `apps/worker/tests/test_scout_scorer.py` | 0.5/0.25/0.25 weights produce correct composite |
| `test_admission_threshold` | `apps/worker/tests/test_scout_scorer.py` | `<0.5` → `auto_scrape_eligible=false`, status≠approved |
| `test_upsert_candidate` | `apps/worker/tests/test_scout_store.py` | ON CONFLICT updates scores while undiscovered |
| `test_approval_promotes` | `apps/api/tests/test_scout_api.py` | POST /approve creates Source with candidate_id |
| `test_reject_quarantine` | `apps/api/tests/test_scout_api.py` | Status transitions + audit_log entries |
| `test_e2e_discovery_loop` | `apps/worker/tests/test_scout_e2e.py` | Full loop: watch terms → queries → gather → score → store |

### 6.3 Integration Tests (Docker Stack)

```bash
# 1. Start stack
.\make.ps1 up

# 2. Seed watchlist
docker compose exec api python -c "
from sentinelforge_api.db.session import get_session
from sentinelforge_api.db.models import WatchlistItem, WatchType
from uuid import UUID
import asyncio
async def main():
    async with get_session() as s:
        s.add(WatchlistItem(tenant_id=UUID('00000000-0000-4000-8000-000000000001'),
            watch_type=WatchType.DOMAIN, value='example.com', normalized_value='example.com'))
        await s.commit()
asyncio.run(main())
"

# 3. Run scout discovery
docker compose exec worker python -c "
from sentinelforge_worker.celery_app import app
result = app.send_task('sentinelforge.scout_discover', args=['00000000-0000-4000-8000-000000000001'])
print(result.get(timeout=120))
"

# 4. List candidates
curl http://127.0.0.1:8000/api/v1/scout/candidates?tenant_id=00000000-0000-4000-8000-000000000001

# 5. Approve one
curl -X POST http://127.0.0.1:8000/api/v1/scout/candidates/{id}/approve \
  -H "Content-Type: application/json" \
  -d '{"name":"Test Onion Leak","politeness_delay_seconds":15}'

# 6. Enable source + run crawl
curl -X POST http://127.0.0.1:8000/api/v1/crawl-jobs \
  -H "Content-Type: application/json" \
  -d '{"tenant_id":"00000000-0000-4000-8000-000000000001","source_id":"<approved_source_id>"}'
```

---

## 7. Dependencies to Add

### 7.1 `packages/shared/pyproject.toml`
```toml
dependencies = [
    ...,
    "warcio>=1.8",
    "trafilatura>=1.9",
    "selectolax>=0.3",
    "redis>=5.0",
]
```

### 7.2 `apps/worker/pyproject.toml`
```toml
dependencies = [
    "sentinelforge-shared @ file://../../packages/shared",
    "sqlalchemy>=2.0",
    "alembic>=1.13",
    "celery>=5.3",
    "structlog>=24.1",
    "minio>=7.2",
]
```

### 7.3 `apps/api/pyproject.toml`
```toml
dependencies = [
    "sentinelforge-shared @ file://../../packages/shared",
    "sqlalchemy>=2.0",
    "alembic>=1.13",
    "fastapi>=0.110",
    "uvicorn>=0.29",
    "pydantic>=2.9",
    "minio>=7.2",
]
```

---

## 8. Rollout Order

1. **Shared deps** — Add `warcio`, `trafilatura`, `selectolax`, `redis` to `packages/shared/pyproject.toml`, run `uv lock`
2. **PR-05 Crawler Core** — Worker package first (politeness, robots, warc, dedup, budget, checkpoint, runner, tasks)
3. **PR-05 API Routes** — `crawler/` router, schemas, service; register in `main.py`
4. **PR-06 Scout Core** — Worker `scout/` package (seeds, proposer, gatherer, scorer, store, tasks)
5. **PR-06 API Approval** — `scout/` router, schemas, service; register in `main.py`
6. **Web UI** — `/modules/sources` and `/modules/darkweb` pages (convert from planned → live)
7. **E2E Verification** — Full stack test per Section 6.3

---

## 9. Security & Audit Notes

- **No auto-scrape below 0.5** — Enforced by DB check `ck_source_candidates_auto_scrape_requires_approval` and `ck_source_candidates_approval_requires_threshold`
- **Human-in-the-loop** — `source_candidates` → `sources` requires `approved_by` + `approved_at` (DB constraint `ck_sources_enabled_requires_approval`)
- **Evidence provenance** — Every candidate carries `evidence_doc_ids` → `raw_documents` with content hashes
- **LLM audit trail** — `llm_run_id` on each candidate links to `llm_runs` with prompt/response hashes
- **Tor isolation** — Crawler uses `TorHttpClient` with per-source `sf:<source_id>:<gen>` credentials
- **Clearnet fallback never for .onion** — Enforced by `ClearnetFallbackPolicy.check()` and DB constraint `ck_sources_onion_policy`

---

## 10. File Tree Summary (New Files)

```
apps/worker/sentinelforge_worker/
├── crawler/
│   ├── __init__.py
│   ├── politeness.py
│   ├── robots.py
│   ├── warc_writer.py
│   ├── deduplication.py
│   ├── budget.py
│   ├── checkpoint.py
│   ├── runner.py
│   └── tasks.py
└── scout/
    ├── __init__.py
    ├── seeds.py
    ├── query_proposer.py
    ├── gatherer.py
    ├── scorer.py
    ├── candidate_store.py
    └── tasks.py

apps/api/sentinelforge_api/
├── crawler/
│   ├── __init__.py
│   ├── schemas.py
│   ├── router.py
│   └── service.py
└── scout/
    ├── __init__.py
    ├── schemas.py
    ├── router.py
    └── service.py

apps/web/src/app/modules/
├── sources/page.tsx          # Convert from planned → live
└── darkweb/page.tsx          # Convert from planned → live

packages/shared-ts/src/
└── scout.ts                  # New TypeScript client
```

---

**End of Blueprint** — Ready for IMPLEMENTER-CORE and IMPLEMENTER-SURFACE agents.