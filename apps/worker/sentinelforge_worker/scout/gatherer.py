"""Candidate gathering: the Ahmia onion index and a bounded onion link graph.

Neither gatherer ever contacts a candidate. The link graph fetches pages only on the host of
an already approved source and records the other onion hosts those pages link to; a
candidate is fetched for real only after an analyst approves it.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Final, Literal
from urllib.parse import parse_qs, urljoin, urlsplit

import httpx
import structlog
from bs4 import BeautifulSoup, Tag
from sentinelforge_shared.schemas import NetworkTier, SourceType
from sentinelforge_shared.tor import TorError, is_onion

from ..crawler.dedup import normalize_and_redact_html, redact_secrets
from ..crawler.runner import PageFetcher
from .seeds import SeedSource

log = structlog.get_logger(__name__)

AHMIA_BASE_URL: Final = "https://ahmia.fi"
MAX_BODY_BYTES: Final = 524_288
MAX_REDIRECTS: Final = 5
MAX_LINK_GRAPH_DEPTH: Final = 2
SNIPPET_MAX_CHARS: Final = 2000
MAX_SAMPLES_PER_CANDIDATE: Final = 20
MAX_LINKS_PER_PAGE: Final = 500
MAX_TIMESTAMP_TAGS: Final = 50

DiscoveredVia = Literal["query", "link_graph", "seed"]
FetcherFactory = Callable[[str], PageFetcher]

_V3_HOST = re.compile(r"^[a-z2-7]{56}\.onion$")
_WHITESPACE = re.compile(r"\s+")
_HTML_TYPES: Final = ("text/html", "application/xhtml+xml")
_POST_TIME_METAS: Final = (
    ("property", "article:published_time"),
    ("name", "pubdate"),
    ("property", "og:updated_time"),
)


def _now() -> datetime:
    return datetime.now(UTC)


@dataclass(slots=True)
class DiscoveredCandidate:
    canonical_url_or_handle: str
    source_type: SourceType
    network_tier: NetworkTier
    discovered_via: DiscoveredVia
    discovery_query: str | None
    reasoning: str
    evidence_doc_ids: list[str] = field(default_factory=list)
    sample_texts: list[str] = field(default_factory=list)
    # When the content was posted, as the page itself states it; never when it was crawled.
    observed_at: datetime | None = None
    in_degree: int = 0


def normalize_v3_onion_url(raw: str) -> str | None:
    """``http://<host>`` for a v3 onion URL or bare host; None for anything else.

    Refused: v2 and other non-56-character hosts, userinfo, schemes other than http(s),
    whitespace or control characters anywhere, percent-encoded or backslashed hosts, and
    every clearnet host."""
    if not isinstance(raw, str):
        return None
    value = raw.strip()
    if not value or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return None
    if "\\" in value:
        return None
    if "://" not in value:
        value = "http://" + value
    try:
        parts = urlsplit(value)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https"):
        return None
    netloc = parts.netloc
    if not netloc or "@" in netloc or "%" in netloc or "[" in netloc:
        return None
    host, sep, port = netloc.rpartition(":")
    if not sep:
        host = netloc
    elif not port.isdigit() or not 0 < int(port) < 65536:
        return None
    host = host.lower()
    if host.endswith("."):
        host = host[:-1]
    if not _V3_HOST.fullmatch(host):
        return None
    return f"http://{host}"


def onion_page_url(raw: str, base: str | None = None) -> str | None:
    """A fetchable URL on a v3 onion host: path and query kept, fragment and port dropped."""
    try:
        absolute = urljoin(base, raw.strip()) if base else raw.strip()
        root = normalize_v3_onion_url(absolute)
        if root is None:
            return None
        parts = urlsplit(absolute)
    except ValueError:
        return None
    if any(ch.isspace() for ch in parts.path + parts.query):
        return None
    scheme = "https" if parts.scheme.lower() == "https" else "http"
    host = root.removeprefix("http://")
    query = f"?{parts.query}" if parts.query else ""
    return f"{scheme}://{host}{parts.path or '/'}{query}"


def _host(url: str) -> str:
    return (normalize_v3_onion_url(url) or "").removeprefix("http://")


def _snippet(text: str) -> str:
    return redact_secrets(_WHITESPACE.sub(" ", text).strip())[:SNIPPET_MAX_CHARS]


def _add_sample(samples: list[str], text: str) -> None:
    if text and text not in samples and len(samples) < MAX_SAMPLES_PER_CANDIDATE:
        samples.append(text)


def _parse_timestamp(raw: object) -> datetime | None:
    if not isinstance(raw, str):
        return None
    value = raw.strip()
    if not value or len(value) > 64:
        return None
    try:
        if value.isdigit():
            parsed = datetime.fromtimestamp(int(value), UTC)
        else:
            parsed = datetime.fromisoformat(value)
    except (ValueError, OverflowError, OSError):
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def _parse_http_date(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        parsed = parsedate_to_datetime(raw)
    except (TypeError, ValueError, IndexError):
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def _extract_post_timestamp(
    html_or_soup: bytes | str | Tag,
    *,
    last_modified: str | None = None,
    now: datetime | None = None,
) -> datetime | None:
    """The newest posting time the markup states, else ``Last-Modified``, else None.

    A timestamp later than ``now`` is ignored: a page could otherwise forge a perfect
    freshness score by dating itself in the future."""
    root = (
        html_or_soup
        if isinstance(html_or_soup, Tag)
        else BeautifulSoup(html_or_soup, "html.parser")
    )
    found: list[datetime | None] = []
    for tag in root.find_all("time", attrs={"datetime": True}, limit=MAX_TIMESTAMP_TAGS):
        found.append(_parse_timestamp(tag.get("datetime")))
    for attr, value in _POST_TIME_METAS:
        for tag in root.find_all("meta", attrs={attr: value}, limit=MAX_TIMESTAMP_TAGS):
            found.append(_parse_timestamp(tag.get("content")))
    for tag in root.select("span.lastSeen", limit=MAX_TIMESTAMP_TAGS):
        found.append(_parse_timestamp(tag.get("data-timestamp") or tag.get_text()))
    valid = [ts for ts in found if ts is not None and (now is None or ts <= now)]
    if not valid:
        header = _parse_http_date(last_modified)
        if header is not None and (now is None or header <= now):
            valid.append(header)
    return max(valid, default=None)


def _newest(a: datetime | None, b: datetime | None) -> datetime | None:
    if a is None:
        return b
    if b is None:
        return a
    return max(a, b)


async def _read_capped(response: httpx.Response, limit: int) -> bytes:
    body = bytearray()
    async for chunk in response.aiter_bytes():
        body.extend(chunk)
        if len(body) >= limit:
            break
    return bytes(body[:limit])


# ---------------------------------------------------------------- ahmia


def _resolve_ahmia_href(href: str, base_url: str) -> str | None:
    """Ahmia wraps results in ``/search/redirect?redirect_url=...``; unwrap only its own."""
    try:
        absolute = urljoin(base_url.rstrip("/") + "/", href.strip())
        parts = urlsplit(absolute)
    except ValueError:
        return None
    base_host = urlsplit(base_url).hostname
    if parts.hostname == base_host and parts.path.rstrip("/").endswith("/search/redirect"):
        targets = parse_qs(parts.query).get("redirect_url") or []
        return targets[0] if targets else None
    return absolute


def parse_ahmia_results(
    html: bytes | str,
    query: str,
    *,
    base_url: str = AHMIA_BASE_URL,
    max_results: int = 50,
    source_type: SourceType = SourceType.LEAK_FORUM,
    now: datetime | None = None,
) -> list[DiscoveredCandidate]:
    """``observed_at`` of each result is the date Ahmia shows for it, or None."""
    soup = BeautifulSoup(html, "html.parser")
    reference = now or _now()
    found: dict[str, DiscoveredCandidate] = {}
    for anchor in soup.find_all("a", href=True):
        target = _resolve_ahmia_href(str(anchor.get("href") or ""), base_url)
        url = normalize_v3_onion_url(target) if target else None
        if url is None:
            continue
        container = anchor.find_parent("li") or anchor.parent or anchor
        text = _snippet(container.get_text(" "))
        posted = _extract_post_timestamp(container, now=reference)
        candidate = found.get(url)
        if candidate is None:
            if len(found) >= max_results:
                continue
            candidate = DiscoveredCandidate(
                canonical_url_or_handle=url,
                source_type=source_type,
                network_tier=NetworkTier.TOR_ONION,
                discovered_via="query",
                discovery_query=query,
                reasoning=f"Listed by the Ahmia onion index for the query {query!r}",
            )
            found[url] = candidate
        candidate.observed_at = _newest(candidate.observed_at, posted)
        _add_sample(candidate.sample_texts, text)
    return list(found.values())


class AhmiaSearcher:
    """Queries the Ahmia index. The client decides the route; redirects are never followed."""

    def __init__(
        self,
        client: httpx.AsyncClient,
        *,
        base_url: str = AHMIA_BASE_URL,
        max_results: int = 50,
        max_body_bytes: int = MAX_BODY_BYTES,
        source_type: SourceType = SourceType.LEAK_FORUM,
        clock: Callable[[], datetime] = _now,
    ) -> None:
        if max_results < 1:
            raise ValueError("max_results must be >= 1")
        self._client = client
        self._base_url = base_url.rstrip("/")
        self._max_results = max_results
        self._max_body_bytes = max_body_bytes
        self._source_type = source_type
        self._clock = clock

    async def search(self, query: str) -> list[DiscoveredCandidate]:
        async with self._client.stream(
            "GET",
            f"{self._base_url}/search/",
            params={"q": query},
            follow_redirects=False,
        ) as response:
            if response.status_code != 200:
                log.info("scout_ahmia_unavailable", status_code=response.status_code)
                return []
            body = await _read_capped(response, self._max_body_bytes)
        return parse_ahmia_results(
            body,
            query,
            base_url=self._base_url,
            max_results=self._max_results,
            source_type=self._source_type,
            now=self._clock(),
        )


# ---------------------------------------------------------------- link graph


@dataclass(slots=True)
class _Node:
    linking_pages: set[str] = field(default_factory=set)
    samples: list[str] = field(default_factory=list)
    posted_at: datetime | None = None


class LinkGraphCrawler:
    """Breadth-first over the pages of approved onion sources, never beyond their own hosts.

    A seed's crawl fetches only pages on the seed's host, redirects included, bounded by
    ``max_depth`` and ``max_pages_per_seed``. An anchor to another v3 onion host only
    records that host as a candidate: it is never queued and never fetched, because no
    analyst has approved it. ``in_degree`` of a host is the number of distinct crawled
    pages linking to it; its ``observed_at`` is the newest posting time those pages state."""

    def __init__(
        self,
        fetcher_factory: FetcherFactory,
        *,
        max_depth: int = 2,
        max_pages_per_seed: int = 20,
        max_body_bytes: int = MAX_BODY_BYTES,
        max_redirects: int = MAX_REDIRECTS,
        source_type: SourceType = SourceType.LEAK_FORUM,
        clock: Callable[[], datetime] = _now,
    ) -> None:
        if not 1 <= max_depth <= MAX_LINK_GRAPH_DEPTH:
            raise ValueError(f"max_depth must be between 1 and {MAX_LINK_GRAPH_DEPTH}")
        if max_pages_per_seed < 1:
            raise ValueError("max_pages_per_seed must be >= 1")
        if not 0 <= max_redirects <= MAX_REDIRECTS:
            raise ValueError(f"max_redirects must be between 0 and {MAX_REDIRECTS}")
        self._factory = fetcher_factory
        self._max_depth = max_depth
        self._max_pages = max_pages_per_seed
        self._max_body_bytes = max_body_bytes
        self._max_redirects = max_redirects
        self._source_type = source_type
        self._clock = clock

    async def crawl(self, seeds: Sequence[tuple[str, str]]) -> list[DiscoveredCandidate]:
        excluded = {_host(url) for _, url in seeds} - {""}
        graph: dict[str, _Node] = {}
        for source_id, seed_url in seeds:
            start = onion_page_url(seed_url)
            if start is None:
                log.info("scout_link_graph_seed_skipped", reason="not_a_v3_onion")
                continue
            try:
                fetcher = self._factory(source_id)
            except ValueError:
                log.info("scout_link_graph_seed_skipped", reason="invalid_source_id")
                continue
            try:
                await self._crawl_seed(fetcher, start, excluded, graph)
            finally:
                await fetcher.aclose()
        return [
            DiscoveredCandidate(
                canonical_url_or_handle=f"http://{host}",
                source_type=self._source_type,
                network_tier=NetworkTier.TOR_ONION,
                discovered_via="link_graph",
                discovery_query=None,
                reasoning=(
                    f"Linked from {len(node.linking_pages)} crawled onion page(s) "
                    "reachable from approved sources"
                ),
                sample_texts=list(node.samples),
                observed_at=node.posted_at,
                in_degree=len(node.linking_pages),
            )
            for host, node in graph.items()
        ]

    async def _crawl_seed(
        self, fetcher: PageFetcher, start: str, excluded: set[str], graph: dict[str, _Node]
    ) -> None:
        seed_host = _host(start)
        frontier: deque[tuple[str, int]] = deque([(start, 0)])
        visited: set[str] = set()
        pages = 0
        while frontier and pages < self._max_pages:
            url, depth = frontier.popleft()
            if url in visited:
                continue
            visited.add(url)
            pages += 1
            fetched = await self._fetch(fetcher, url, seed_host)
            if fetched is None:
                continue
            body, final_url, last_modified = fetched
            visited.add(final_url)
            soup = BeautifulSoup(body, "html.parser")
            posted = _extract_post_timestamp(soup, last_modified=last_modified, now=self._clock())
            text = _snippet(normalize_and_redact_html(body, final_url).normalized_text)
            for anchor in soup.find_all("a", href=True)[:MAX_LINKS_PER_PAGE]:
                link = onion_page_url(str(anchor.get("href") or ""), base=final_url)
                if link is None:
                    continue
                host = _host(link)
                if host == seed_host:
                    if depth + 1 <= self._max_depth and link not in visited:
                        frontier.append((link, depth + 1))
                    continue
                if host in excluded:
                    continue
                node = graph.setdefault(host, _Node())
                if final_url not in node.linking_pages:
                    node.linking_pages.add(final_url)
                    _add_sample(node.samples, text)
                    node.posted_at = _newest(node.posted_at, posted)

    async def _fetch(
        self, fetcher: PageFetcher, url: str, seed_host: str
    ) -> tuple[bytes, str, str | None] | None:
        target = url
        for _ in range(self._max_redirects + 1):
            if not seed_host or not is_onion(target) or _host(target) != seed_host:
                log.info("scout_link_graph_fetch_refused", reason="not_the_approved_host")
                return None
            try:
                get_capped = getattr(fetcher, "get_capped", None)
                if get_capped is not None:
                    response = await get_capped(
                        target, max_bytes=self._max_body_bytes, follow_redirects=False
                    )
                else:
                    response = await fetcher.get(target, follow_redirects=False)
            except (httpx.HTTPError, TorError) as exc:
                log.info("scout_link_graph_fetch_failed", error=type(exc).__name__)
                return None
            if response.is_redirect:
                location = response.headers.get("location", "")
                next_url = onion_page_url(location, base=target) if location else None
                if next_url is None or _host(next_url) != seed_host:
                    log.info("scout_link_graph_redirect_refused", reason="cross_host")
                    return None
                target = next_url
                continue
            if response.status_code != 200:
                return None
            content_type = response.headers.get("content-type", "").split(";")[0].strip()
            if content_type and content_type.lower() not in _HTML_TYPES:
                return None
            return (
                response.content[: self._max_body_bytes],
                target,
                response.headers.get("last-modified"),
            )
        log.info("scout_link_graph_redirect_refused", reason="too_many_redirects")
        return None


# ---------------------------------------------------------------- merge


def seed_candidates(seeds: Iterable[SeedSource]) -> list[DiscoveredCandidate]:
    """A static seed states no posting time, so its ``observed_at`` is None."""
    return [
        DiscoveredCandidate(
            canonical_url_or_handle=seed.canonical_url_or_handle,
            source_type=seed.source_type,
            network_tier=seed.network_tier,
            discovered_via="seed",
            discovery_query=None,
            reasoning=f"Static seed: {seed.description}",
        )
        for seed in seeds
    ]


def merge_candidates(candidates: Iterable[DiscoveredCandidate]) -> list[DiscoveredCandidate]:
    """One candidate per canonical URL; the first sighting names how it was discovered."""
    merged: dict[str, DiscoveredCandidate] = {}
    for candidate in candidates:
        existing = merged.get(candidate.canonical_url_or_handle)
        if existing is None:
            merged[candidate.canonical_url_or_handle] = DiscoveredCandidate(
                canonical_url_or_handle=candidate.canonical_url_or_handle,
                source_type=candidate.source_type,
                network_tier=candidate.network_tier,
                discovered_via=candidate.discovered_via,
                discovery_query=candidate.discovery_query,
                reasoning=candidate.reasoning,
                evidence_doc_ids=list(dict.fromkeys(candidate.evidence_doc_ids)),
                sample_texts=list(dict.fromkeys(candidate.sample_texts))[
                    :MAX_SAMPLES_PER_CANDIDATE
                ],
                observed_at=candidate.observed_at,
                in_degree=max(0, candidate.in_degree),
            )
            continue
        existing.in_degree += max(0, candidate.in_degree)
        for text in candidate.sample_texts:
            _add_sample(existing.sample_texts, text)
        for doc_id in candidate.evidence_doc_ids:
            if doc_id not in existing.evidence_doc_ids:
                existing.evidence_doc_ids.append(doc_id)
        existing.observed_at = _newest(existing.observed_at, candidate.observed_at)
        if candidate.reasoning not in existing.reasoning:
            existing.reasoning = f"{existing.reasoning}; {candidate.reasoning}"
    return list(merged.values())


__all__ = [
    "AHMIA_BASE_URL",
    "MAX_BODY_BYTES",
    "MAX_LINK_GRAPH_DEPTH",
    "AhmiaSearcher",
    "DiscoveredCandidate",
    "DiscoveredVia",
    "FetcherFactory",
    "LinkGraphCrawler",
    "merge_candidates",
    "normalize_v3_onion_url",
    "onion_page_url",
    "parse_ahmia_results",
    "seed_candidates",
]
