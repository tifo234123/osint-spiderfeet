"""Breadth-first crawl of one source over its isolated Tor circuit.

A URL leaves the frontier only after its page is fully processed and the checkpoint updated,
so a crash at any point resumes at that URL. A crash between archiving and the checkpoint
re-fetches one page at most, and its re-upload lands on the same content-addressed key.

Redirects are not followed by the client: a ``Location`` on the same host joins the frontier
like a link, and one to another host is dropped, so a redirect can never lead an onion crawl
off its host.
"""

from __future__ import annotations

import hashlib
import json
from collections import deque
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Final, Literal, Protocol

import httpx
import structlog
from sentinelforge_shared.tor import TorError, is_onion

from .dedup import ContentDeduplicator, normalize_and_redact_html, normalize_url
from .politeness import PerHostPolitenessLimiter, PolitenessTimeoutError
from .robots import RobotsPolicy
from .warc_writer import build_warc_record

log = structlog.get_logger(__name__)

CHECKPOINT_VERSION: Final = 1
_HTML_TYPES: Final = ("text/html", "application/xhtml+xml")

StopReason = Literal["completed", "max_pages", "max_bytes", "tor_unavailable", "politeness_timeout"]
# Stores a WARC capture and returns its object key.
WarcSink = Callable[[str, bytes], Awaitable[str]]
CheckpointHook = Callable[["CrawlCheckpoint"], Awaitable[None]]


class PageFetcher(Protocol):
    """``TorHttpClient`` satisfies this."""

    async def get(self, url: str, **kwargs: Any) -> httpx.Response: ...

    async def aclose(self) -> None: ...


@dataclass(frozen=True, slots=True)
class CrawlBudget:
    """Caps across the whole job, resumes included: the counters live in the checkpoint.

    ``max_page_bytes`` truncates a larger body before archiving; the record then carries
    ``WARC-Truncated: length``."""

    max_pages: int = 1000
    max_bytes: int = 50_000_000
    max_depth: int = 2
    max_page_bytes: int = 5_000_000

    def __post_init__(self) -> None:
        if self.max_pages < 1 or self.max_bytes < 1 or self.max_page_bytes < 1:
            raise ValueError("max_pages, max_bytes and max_page_bytes must be >= 1")
        if self.max_depth < 0:
            raise ValueError("max_depth must be >= 0")


@dataclass(slots=True)
class CrawlCheckpoint:
    frontier: list[tuple[str, int]] = field(default_factory=list)
    visited: list[str] = field(default_factory=list)
    seen_digests: list[str] = field(default_factory=list)
    warc_keys: list[str] = field(default_factory=list)
    pages_fetched: int = 0
    bytes_archived: int = 0
    duplicates_skipped: int = 0
    robots_blocked: int = 0
    http_errors: int = 0
    truncated_pages: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": CHECKPOINT_VERSION,
            "frontier": [[url, depth] for url, depth in self.frontier],
            "visited": list(self.visited),
            "seen_digests": list(self.seen_digests),
            "warc_keys": list(self.warc_keys),
            "pages_fetched": self.pages_fetched,
            "bytes_archived": self.bytes_archived,
            "duplicates_skipped": self.duplicates_skipped,
            "robots_blocked": self.robots_blocked,
            "http_errors": self.http_errors,
            "truncated_pages": self.truncated_pages,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CrawlCheckpoint:
        if data.get("version") != CHECKPOINT_VERSION:
            raise ValueError(f"unsupported crawl checkpoint version {data.get('version')!r}")
        frontier = [(str(url), int(depth)) for url, depth in data.get("frontier", [])]
        counters = {
            name: int(data.get(name, 0))
            for name in (
                "pages_fetched",
                "bytes_archived",
                "duplicates_skipped",
                "robots_blocked",
                "http_errors",
                "truncated_pages",
            )
        }
        if any(value < 0 for value in counters.values()):
            raise ValueError("crawl checkpoint counters must be >= 0")
        return cls(
            frontier=frontier,
            visited=[str(u) for u in data.get("visited", [])],
            seen_digests=[str(d) for d in data.get("seen_digests", [])],
            warc_keys=[str(k) for k in data.get("warc_keys", [])],
            **counters,
        )

    @classmethod
    def from_json(cls, text: str) -> CrawlCheckpoint:
        loaded = json.loads(text)
        if not isinstance(loaded, dict):
            raise ValueError("a crawl checkpoint is a JSON object")
        return cls.from_dict(loaded)


@dataclass(frozen=True, slots=True)
class CrawledDocument:
    url: str
    depth: int
    status_code: int
    content_type: str
    content_sha256: str
    normalized_text_sha256: str | None
    byte_size: int
    truncated: bool
    warc_key: str
    captured_at: str


@dataclass(slots=True)
class CrawlResult:
    stop_reason: StopReason
    checkpoint: CrawlCheckpoint
    documents: list[CrawledDocument]
    detail: str | None = None

    @property
    def finished(self) -> bool:
        return not self.checkpoint.frontier


def _is_html(content_type: str, body: bytes) -> bool:
    if content_type:
        return content_type.split(";", 1)[0].strip().lower() in _HTML_TYPES
    head = body[:1024].lstrip().lower()
    return head.startswith((b"<!doctype html", b"<html"))


class CrawlEngine:
    def __init__(
        self,
        *,
        fetcher: PageFetcher,
        archive: WarcSink,
        limiter: PerHostPolitenessLimiter,
        robots: RobotsPolicy,
        budget: CrawlBudget | None = None,
        on_checkpoint: CheckpointHook | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._fetcher = fetcher
        self._archive = archive
        self._limiter = limiter
        self._robots = robots
        self.budget = budget or CrawlBudget()
        self._on_checkpoint = on_checkpoint
        self._clock = clock

    @staticmethod
    def seed_checkpoint(seed_urls: Sequence[str]) -> CrawlCheckpoint:
        frontier: dict[str, None] = {}
        for seed in seed_urls:
            normalized = normalize_url(seed)
            if normalized is None:
                raise ValueError(f"seed {seed!r} is not an absolute http(s) URL")
            frontier.setdefault(normalized, None)
        if not frontier:
            raise ValueError("at least one seed URL is required")
        return CrawlCheckpoint(frontier=[(url, 0) for url in frontier])

    async def run(
        self, seed_urls: Sequence[str] = (), checkpoint: CrawlCheckpoint | None = None
    ) -> CrawlResult:
        """Crawls until the frontier empties or a cap or Tor stops it.

        Resuming takes the ``checkpoint`` and ignores ``seed_urls``. Any exception other than
        a Tor or politeness stop propagates with the checkpoint still consistent."""
        state = checkpoint if checkpoint is not None else self.seed_checkpoint(seed_urls)
        frontier = deque(state.frontier)
        visited = set(state.visited)
        queued = {url for url, _ in frontier}
        dedup = ContentDeduplicator(state.seen_digests)
        documents: list[CrawledDocument] = []

        def sync() -> None:
            state.frontier = list(frontier)
            state.visited = sorted(visited)
            state.seen_digests = dedup.digests()

        async def commit() -> None:
            sync()
            if self._on_checkpoint is not None:
                await self._on_checkpoint(state)

        def finish(reason: StopReason, detail: str | None = None) -> CrawlResult:
            sync()
            log.info(
                "crawl_stopped",
                stop_reason=reason,
                pages_fetched=state.pages_fetched,
                bytes_archived=state.bytes_archived,
                frontier=len(frontier),
            )
            return CrawlResult(reason, state, documents, detail)

        def enqueue(links: list[str], depth: int) -> None:
            if depth > self.budget.max_depth:
                return
            for link in links:
                if link not in visited and link not in queued:
                    frontier.append((link, depth))
                    queued.add(link)

        while frontier:
            url, depth = frontier[0]
            if url in visited or depth > self.budget.max_depth:
                frontier.popleft()
                queued.discard(url)
                continue
            if state.pages_fetched >= self.budget.max_pages:
                return finish("max_pages")
            if state.bytes_archived >= self.budget.max_bytes:
                return finish("max_bytes")

            try:
                allowed = await self._robots.allowed(url)
            except TorError as exc:
                return finish("tor_unavailable", f"{type(exc).__name__}: {exc}")
            if not allowed:
                state.robots_blocked += 1
                visited.add(url)
                frontier.popleft()
                queued.discard(url)
                await commit()
                continue

            try:
                await self._limiter.acquire(url)
                response = await self._fetcher.get(url, follow_redirects=False)
            except PolitenessTimeoutError as exc:
                return finish("politeness_timeout", str(exc))
            except TorError as exc:
                # The URL stays at the head of the frontier for the next run.
                return finish("tor_unavailable", f"{type(exc).__name__}: {exc}")
            except httpx.HTTPError as exc:
                log.warning("crawl_fetch_failed", url=url, error=type(exc).__name__)
                state.http_errors += 1
                visited.add(url)
                frontier.popleft()
                queued.discard(url)
                await commit()
                continue

            body = response.content
            payload = body[: self.budget.max_page_bytes]
            is_success = response.is_success
            if is_success and state.bytes_archived + len(payload) > self.budget.max_bytes:
                return finish("max_bytes")

            frontier.popleft()
            queued.discard(url)
            visited.add(url)
            state.pages_fetched += 1

            if response.is_redirect:
                location = response.headers.get("location", "")
                target = normalize_url(str(httpx.URL(url).join(location))) if location else None
                if target is not None and httpx.URL(target).host == httpx.URL(url).host:
                    enqueue([target], depth)
            elif not is_success:
                state.http_errors += 1
            elif hashlib.sha256(body).hexdigest() in dedup:
                state.duplicates_skipped += 1
            else:
                content_type = response.headers.get("content-type", "")
                page = (
                    normalize_and_redact_html(payload, url)
                    if _is_html(content_type, payload)
                    else None
                )
                text_sha256 = page.normalized_text_sha256 if page is not None else None
                document = await self._store(url, depth, response, body, payload, text_sha256)
                documents.append(document)
                dedup.add(document.content_sha256)
                state.warc_keys.append(document.warc_key)
                state.bytes_archived += document.byte_size
                state.truncated_pages += int(document.truncated)
                if page is not None:
                    enqueue(page.links, depth + 1)
            await commit()

        return finish("completed")

    async def _store(
        self,
        url: str,
        depth: int,
        response: httpx.Response,
        body: bytes,
        payload: bytes,
        normalized_text_sha256: str | None,
    ) -> CrawledDocument:
        content_sha256 = hashlib.sha256(body).hexdigest()
        truncated = len(payload) < len(body)
        captured_at = self._clock()
        warc = build_warc_record(
            url,
            response.status_code,
            response.headers.multi_items(),
            payload,
            captured_at,
            truncated=truncated,
        )
        key = await self._archive(content_sha256, warc)
        log.info(
            "crawl_page_archived",
            onion=is_onion(url),
            depth=depth,
            status=response.status_code,
            bytes=len(payload),
            truncated=truncated,
        )
        return CrawledDocument(
            url=url,
            depth=depth,
            status_code=response.status_code,
            content_type=response.headers.get("content-type", ""),
            content_sha256=content_sha256,
            normalized_text_sha256=normalized_text_sha256,
            byte_size=len(payload),
            truncated=truncated,
            warc_key=key,
            captured_at=captured_at.astimezone(UTC).isoformat(),
        )
