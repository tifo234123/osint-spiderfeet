from __future__ import annotations

import asyncio
import gzip
import hashlib
import io
import json
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from sentinelforge_shared.config import SharedSettings
from sentinelforge_shared.tor import CircuitInCooldownError, CircuitManager, TorHttpClient
from warcio.archiveiterator import ArchiveIterator

from sentinelforge_worker import tasks
from sentinelforge_worker.celery_app import app
from sentinelforge_worker.crawler import (
    ContentDeduplicator,
    CrawlBudget,
    CrawlCheckpoint,
    CrawlEngine,
    InMemoryCheckpointStore,
    InMemoryPolitenessStore,
    NoopCrawlJobStateStore,
    PerHostPolitenessLimiter,
    PolitenessTimeoutError,
    PostgresCrawlJobStateStore,
    RedisCheckpointStore,
    RedisPolitenessStore,
    RobotsPolicy,
    archive_warc_to_minio,
    build_warc_record,
    normalize_and_redact_html,
    redact_secrets,
)
from sentinelforge_worker.crawler.state import asyncpg_dsn, checkpoint_key, sanitize_error_detail

CAPTURED_AT = datetime(2026, 11, 27, 9, 30, 15, 123456, tzinfo=UTC)
ONION = "http://exampleonionaddressxyzexampleonionaddressxyzabcdefgh.onion"


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in SharedSettings.model_fields:
        monkeypatch.delenv(name.upper(), raising=False)


# ---------------------------------------------------------------- doubles


class FakeClock:
    def __init__(self, start: float = 1_000.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


Page = tuple[int, dict[str, str], bytes] | BaseException


class FakeFetcher:
    def __init__(self, pages: dict[str, Page]) -> None:
        self.pages = pages
        self.calls: list[str] = []
        self.kwargs: list[dict[str, Any]] = []

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        self.calls.append(url)
        self.kwargs.append(kwargs)
        page = self.pages.get(url, (404, {}, b"not found"))
        if isinstance(page, BaseException):
            raise page
        status, headers, body = page
        return httpx.Response(
            status, headers=headers, content=body, request=httpx.Request("GET", url)
        )

    async def aclose(self) -> None:
        return None


class FakeObjectWriter:
    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], tuple[bytes, int, str]] = {}

    def put_object(
        self,
        bucket_name: str,
        object_name: str,
        data: Any,
        length: int,
        content_type: str = "application/octet-stream",
    ) -> None:
        self.objects[(bucket_name, object_name)] = (data.read(), length, content_type)


class FakeRedis:
    """Mirrors the reservation script so the store's units and arguments are exercised."""

    def __init__(self) -> None:
        self.values: dict[str, int] = {}
        self.calls: list[tuple[Any, ...]] = []
        self.closed = False

    async def eval(self, script: str, numkeys: int, *args: Any) -> int:
        self.calls.append((numkeys, *args))
        key, now, delay, _ttl = args
        last = self.values.get(key, -1)
        slot = last + delay if last >= 0 and last + delay > now else now
        self.values[key] = slot
        return slot

    async def aclose(self) -> None:
        self.closed = True


def html(body: str, title: str = "t") -> bytes:
    return f"<html><head><title>{title}</title></head><body>{body}</body></html>".encode()


HTML = {"content-type": "text/html; charset=utf-8"}


def build_engine(
    fetcher: FakeFetcher,
    *,
    budget: CrawlBudget | None = None,
    robots_fetch: Callable[[str], Any] | None = None,
    on_checkpoint: Callable[[CrawlCheckpoint], Any] | None = None,
) -> tuple[CrawlEngine, dict[str, bytes]]:
    archived: dict[str, bytes] = {}

    async def archive(content_sha256: str, warc: bytes) -> str:
        key = f"tenants/t1/sha256/{content_sha256}/capture.warc.gz"
        archived[key] = warc
        return key

    async def allow_all(url: str) -> tuple[int, str]:
        return 404, ""

    clock = FakeClock()
    engine = CrawlEngine(
        fetcher=fetcher,
        archive=archive,
        limiter=PerHostPolitenessLimiter(
            InMemoryPolitenessStore(), 0, clock=clock, sleep=clock.sleep
        ),
        robots=RobotsPolicy(robots_fetch or allow_all),
        budget=budget,
        on_checkpoint=on_checkpoint,
        clock=lambda: CAPTURED_AT,
    )
    return engine, archived


def read_warc(data: bytes) -> list[Any]:
    records = []
    for record in ArchiveIterator(io.BytesIO(data)):
        records.append(
            (
                record.rec_headers.protocol,
                record.rec_type,
                record.rec_headers.get_header("WARC-Target-URI"),
                record.rec_headers.get_header("WARC-Date"),
                record.rec_headers.get_header("WARC-Truncated"),
                record.http_headers.get_statuscode(),
                record.http_headers.get_header("Content-Encoding"),
                record.content_stream().read(),
            )
        )
    return records


# ---------------------------------------------------------------- politeness


def test_politeness_spaces_requests_to_one_host_by_the_delay() -> None:
    clock = FakeClock()
    limiter = PerHostPolitenessLimiter(
        InMemoryPolitenessStore(), 5.0, clock=clock, sleep=clock.sleep
    )

    async def run() -> list[float]:
        return [await limiter.acquire("https://a.test/x") for _ in range(3)]

    assert asyncio.run(run()) == [0.0, 5.0, 5.0]
    assert clock.now == 1_010.0


def test_politeness_hosts_are_independent_and_a_late_caller_does_not_wait() -> None:
    clock = FakeClock()
    store = InMemoryPolitenessStore()
    limiter = PerHostPolitenessLimiter(store, 5.0, clock=clock, sleep=clock.sleep)

    async def run() -> list[float]:
        first = await limiter.acquire("https://a.test/1")
        other = await limiter.acquire("https://B.test./2")
        clock.now += 7.0
        late = await limiter.acquire("https://a.test/3")
        return [first, other, late]

    assert asyncio.run(run()) == [0.0, 0.0, 0.0]
    assert limiter.key("https://B.test./2") == "politeness:default:b.test"


def test_politeness_concurrent_callers_get_distinct_slots() -> None:
    clock = FakeClock()
    waits: list[float] = []

    async def no_sleep(seconds: float) -> None:
        waits.append(seconds)

    limiter = PerHostPolitenessLimiter(InMemoryPolitenessStore(), 2.0, clock=clock, sleep=no_sleep)

    async def run() -> list[float]:
        return list(await asyncio.gather(*(limiter.acquire("a.test") for _ in range(4))))

    assert sorted(asyncio.run(run())) == [0.0, 2.0, 4.0, 6.0]


def test_politeness_refuses_a_slot_beyond_max_wait() -> None:
    clock = FakeClock()
    limiter = PerHostPolitenessLimiter(
        InMemoryPolitenessStore(), 30.0, max_wait_seconds=10.0, clock=clock, sleep=clock.sleep
    )

    async def run() -> None:
        await limiter.acquire("a.test")
        await limiter.acquire("a.test")

    with pytest.raises(PolitenessTimeoutError, match=r"a\.test"):
        asyncio.run(run())
    assert clock.sleeps == []


def test_redis_politeness_store_reserves_in_milliseconds_under_one_key() -> None:
    redis = FakeRedis()
    clock = FakeClock(1_700_000_000.0)
    limiter = PerHostPolitenessLimiter(
        RedisPolitenessStore(redis), 1.5, namespace="t1:src", clock=clock, sleep=clock.sleep
    )

    async def run() -> list[float]:
        waits = [await limiter.acquire(f"{ONION}/a"), await limiter.acquire(f"{ONION}/b")]
        await RedisPolitenessStore(redis).aclose()
        return waits

    assert asyncio.run(run()) == [0.0, 1.5]
    key = f"politeness:t1:src:{ONION.removeprefix('http://')}"
    assert redis.calls == [
        (1, key, 1_700_000_000_000, 1500, 60_000),
        (1, key, 1_700_000_000_000, 1500, 60_000),
    ]
    assert redis.values == {key: 1_700_000_001_500}
    assert redis.closed is True


# ---------------------------------------------------------------- robots


def test_robots_blocks_disallowed_paths_and_caches_per_origin() -> None:
    fetched: list[str] = []

    async def fetch(url: str) -> tuple[int, str]:
        fetched.append(url)
        return 200, "User-agent: *\nDisallow: /private\n"

    policy = RobotsPolicy(fetch)

    async def run() -> list[bool]:
        return [
            await policy.allowed("https://a.test/public/page"),
            await policy.allowed("https://a.test/private/secret?q=1"),
            await policy.allowed("https://a.test/"),
        ]

    assert asyncio.run(run()) == [True, False, True]
    assert fetched == ["https://a.test/robots.txt"]


def test_robots_status_handling_follows_rfc_9309() -> None:
    answers: dict[str, Any] = {
        "https://missing.test/robots.txt": (404, "Disallow: /"),
        "https://broken.test/robots.txt": (503, ""),
        "https://down.test/robots.txt": httpx.ConnectError("refused"),
    }

    async def fetch(url: str) -> tuple[int, str]:
        answer = answers[url]
        if isinstance(answer, Exception):
            raise answer
        return answer  # type: ignore[no-any-return]

    policy = RobotsPolicy(fetch)

    async def run() -> list[bool]:
        return [
            await policy.allowed("https://missing.test/x"),
            await policy.allowed("https://broken.test/x"),
            await policy.allowed("https://down.test/x"),
        ]

    assert asyncio.run(run()) == [True, False, False]


def test_robots_refetches_after_the_ttl() -> None:
    fetched: list[str] = []
    clock = FakeClock()

    async def fetch(url: str) -> tuple[int, str]:
        fetched.append(url)
        return 200, "User-agent: *\nDisallow: /\n" if len(fetched) == 1 else ""

    policy = RobotsPolicy(fetch, ttl_seconds=60, clock=clock)

    async def run() -> list[bool]:
        first = await policy.allowed("https://a.test/x")
        clock.now += 61
        return [first, await policy.allowed("https://a.test/x")]

    assert asyncio.run(run()) == [False, True]
    assert len(fetched) == 2


def test_robots_is_never_fetched_for_an_onion_host() -> None:
    fetched: list[str] = []

    async def fetch(url: str) -> tuple[int, str]:
        fetched.append(url)
        return 200, "User-agent: *\nDisallow: /\n"

    policy = RobotsPolicy(fetch)
    assert asyncio.run(policy.allowed(f"{ONION}/forum/thread")) is True
    assert fetched == []


# ---------------------------------------------------------------- WARC


def test_warc_record_round_trips_through_archive_iterator() -> None:
    body = b"<html><body>hello \xe2\x9c\x93</body></html>"
    data = build_warc_record(
        "https://a.test/page?x=1",
        200,
        [("Content-Type", "text/html"), ("Content-Encoding", "gzip"), ("Content-Length", "9")],
        body,
        CAPTURED_AT,
    )
    assert data[:2] == b"\x1f\x8b"
    assert gzip.decompress(data).startswith(b"WARC/1.1\r\n")
    assert read_warc(data) == [
        (
            "WARC/1.1",
            "response",
            "https://a.test/page?x=1",
            "2026-11-27T09:30:15.123456Z",
            None,
            "200",
            None,
            body,
        )
    ]


def test_warc_record_marks_truncation_and_keeps_non_200_status() -> None:
    data = build_warc_record(f"{ONION}/big", 206, [], b"partial", CAPTURED_AT, truncated=True)
    [(_, _, uri, _, truncated, status, _, payload)] = read_warc(data)
    assert (uri, truncated, status, payload) == (f"{ONION}/big", "length", "206", b"partial")


def test_warc_record_requires_an_aware_capture_time() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        build_warc_record("https://a.test/", 200, [], b"", datetime(2026, 1, 1))


def test_archive_warc_to_minio_writes_the_content_addressed_key() -> None:
    writer = FakeObjectWriter()
    digest = hashlib.sha256(b"x").hexdigest()
    key = archive_warc_to_minio(writer, "sentinelforge-warc", "tenant-1", digest, b"WARCDATA")
    assert key == f"tenants/tenant-1/sha256/{digest}/capture.warc.gz"
    assert writer.objects == {
        ("sentinelforge-warc", key): (b"WARCDATA", 8, "application/warc"),
    }


@pytest.mark.parametrize(
    ("tenant", "digest"),
    [("../etc", "a" * 64), ("t1", "A" * 64), ("t1", "a" * 63), ("t1", "../" + "a" * 61)],
)
def test_archive_warc_to_minio_rejects_unsafe_key_parts(tenant: str, digest: str) -> None:
    with pytest.raises(ValueError, match="must be"):
        archive_warc_to_minio(FakeObjectWriter(), "b", tenant, digest, b"")


# ---------------------------------------------------------------- dedup and redaction


def test_normalize_extracts_visible_text_hashes_and_same_host_links() -> None:
    raw = (
        b"<html><head><title>Leak  board</title><style>.x{color:red}</style>"
        b"<script>var hidden = 'nope';</script></head><body>"
        b"<p>Hello\n\n   world</p>"
        b'<a href="/thread/1#top">one</a> <a href="thread/2">two</a>'
        b'<a href="https://other.test/x">off-site</a> <a href="mailto:a@b.c">mail</a>'
        b'<a href="/thread/1">dup</a> <a href="javascript:void(0)">js</a>'
        b'<a href="HTTPS://A.TEST:443/up">upper</a>'
        b"</body></html>"
    )
    doc = normalize_and_redact_html(raw, "https://a.test/board/index.html")
    content_sha256, text, links = doc
    assert content_sha256 == hashlib.sha256(raw).hexdigest()
    assert text == "Leak board Hello world one two off-site mail dup js upper"
    assert doc.normalized_text_sha256 == hashlib.sha256(text.encode()).hexdigest()
    assert links == [
        "https://a.test/thread/1",
        "https://a.test/board/thread/2",
        "https://a.test/up",
    ]


def test_normalize_keeps_onion_links_on_their_own_host_only() -> None:
    raw = f'<a href="{ONION}/a">a</a><a href="http://other.onion/b">b</a><a href="/c">c</a>'
    assert normalize_and_redact_html(raw.encode(), f"{ONION}/").links == [
        f"{ONION}/a",
        f"{ONION}/c",
    ]


def test_redaction_removes_vendor_tokens_and_keyed_secrets() -> None:
    nv = "nvapi-" + "Ab3_" * 10
    ant = "sk-ant-api03-" + "x9Y-" * 10
    google = "AIza" + "B" * 35
    text = (
        f"key {nv} and {ant} plus {google}; login password=Hunter2!x "
        "pwd: 'quoted secret' Authorization: Bearer abcdefghijklmnopqrstuvwxyz123"
    )
    redacted = redact_secrets(text)
    for secret in (nv, ant, google, "Hunter2!x", "quoted secret", "abcdefghijklmnop"):
        assert secret not in redacted
    assert redacted == (
        "key [REDACTED] and [REDACTED] plus [REDACTED]; login password=[REDACTED] "
        "pwd: [REDACTED] Authorization: Bearer [REDACTED]"
    )


def test_normalized_text_is_redacted() -> None:
    raw = html("<pre>dump: password=SuperSecret99 sk-ant-" + "q" * 30 + "</pre>")
    _, text, _ = normalize_and_redact_html(raw, "https://a.test/")
    assert "SuperSecret99" not in text
    assert "sk-ant-" not in text
    assert text == "t dump: password=[REDACTED] [REDACTED]"


def test_content_deduplicator_tracks_digests() -> None:
    dedup = ContentDeduplicator(["b" * 64])
    assert dedup.add("a" * 64) is True
    assert dedup.add("a" * 64) is False
    assert "b" * 64 in dedup
    assert dedup.digests() == ["a" * 64, "b" * 64]
    assert len(dedup) == 2


# ---------------------------------------------------------------- engine


def site(n: int) -> dict[str, Page]:
    """A chain of pages /p0 -> /p1 -> ... each linking to the next."""
    return {
        f"https://a.test/p{i}": (
            200,
            HTML,
            html(f'page {i} <a href="/p{i + 1}">next</a>' if i + 1 < n else f"page {i}"),
        )
        for i in range(n)
    }


def test_engine_crawls_breadth_first_and_archives_every_new_page() -> None:
    pages: dict[str, Page] = {
        "https://a.test/": (200, HTML, html('<a href="/a">a</a><a href="/b">b</a>')),
        "https://a.test/a": (200, HTML, html('<a href="/c">c</a><a href="/">home</a>')),
        "https://a.test/b": (200, {"content-type": "text/plain"}, b"plain b"),
        "https://a.test/c": (200, HTML, html("c")),
    }
    fetcher = FakeFetcher(pages)
    engine, archived = build_engine(fetcher)
    result = asyncio.run(engine.run(["https://a.test"]))

    assert fetcher.calls == [
        "https://a.test/",
        "https://a.test/a",
        "https://a.test/b",
        "https://a.test/c",
    ]
    assert all(kw == {"follow_redirects": False} for kw in fetcher.kwargs)
    assert result.stop_reason == "completed"
    assert result.finished is True
    state = result.checkpoint
    assert state.pages_fetched == 4
    assert state.bytes_archived == sum(len(p[2]) for p in pages.values())  # type: ignore[index]
    assert len(archived) == 4
    assert state.warc_keys == list(archived)
    plain = next(d for d in result.documents if d.url == "https://a.test/b")
    assert plain.normalized_text_sha256 is None
    assert [d.depth for d in result.documents] == [0, 1, 1, 2]


def test_engine_skips_duplicate_content_without_rearchiving() -> None:
    same = html("same body")
    pages: dict[str, Page] = {
        "https://a.test/": (200, HTML, html('<a href="/x">x</a><a href="/y">y</a>')),
        "https://a.test/x": (200, HTML, same),
        "https://a.test/y": (200, HTML, same),
    }
    engine, archived = build_engine(FakeFetcher(pages))
    result = asyncio.run(engine.run(["https://a.test/"]))
    assert result.checkpoint.duplicates_skipped == 1
    assert result.checkpoint.pages_fetched == 3
    assert len(archived) == 2
    assert result.checkpoint.seen_digests == sorted(
        {hashlib.sha256(same).hexdigest(), hashlib.sha256(pages["https://a.test/"][2]).hexdigest()}  # type: ignore[index]
    )


def test_engine_respects_robots_on_clearnet() -> None:
    async def robots(url: str) -> tuple[int, str]:
        return 200, "User-agent: *\nDisallow: /p1\n"

    fetcher = FakeFetcher(site(3))
    engine, _ = build_engine(fetcher, robots_fetch=robots)
    result = asyncio.run(engine.run(["https://a.test/p0"]))
    assert fetcher.calls == ["https://a.test/p0"]
    assert result.checkpoint.robots_blocked == 1
    assert result.stop_reason == "completed"


def test_engine_never_asks_robots_for_an_onion_source() -> None:
    asked: list[str] = []

    async def robots(url: str) -> tuple[int, str]:
        asked.append(url)
        return 200, "User-agent: *\nDisallow: /\n"

    pages: dict[str, Page] = {
        f"{ONION}/": (200, HTML, html('<a href="/t">t</a><a href="https://clear.test/">c</a>')),
        f"{ONION}/t": (200, HTML, html("thread")),
    }
    fetcher = FakeFetcher(pages)
    engine, archived = build_engine(fetcher, robots_fetch=robots)
    result = asyncio.run(engine.run([ONION]))
    assert asked == []
    assert fetcher.calls == [f"{ONION}/", f"{ONION}/t"]
    assert len(archived) == 2
    assert result.checkpoint.robots_blocked == 0


def test_engine_follows_same_host_redirects_only() -> None:
    pages: dict[str, Page] = {
        f"{ONION}/": (302, {"location": "/home"}, b""),
        f"{ONION}/home": (301, {"location": "https://clearnet.test/leak"}, b""),
    }
    fetcher = FakeFetcher(pages)
    engine, archived = build_engine(fetcher)
    result = asyncio.run(engine.run([f"{ONION}/"]))
    assert fetcher.calls == [f"{ONION}/", f"{ONION}/home"]
    assert archived == {}
    assert result.stop_reason == "completed"


def test_engine_counts_http_errors_and_transport_failures_and_moves_on() -> None:
    pages: dict[str, Page] = {
        "https://a.test/": (200, HTML, html('<a href="/gone">g</a><a href="/bad">b</a>')),
        "https://a.test/gone": (410, {}, b"gone"),
        "https://a.test/bad": httpx.ReadError("reset"),
    }
    engine, archived = build_engine(FakeFetcher(pages))
    result = asyncio.run(engine.run(["https://a.test/"]))
    assert result.checkpoint.http_errors == 2
    assert len(archived) == 1
    assert result.stop_reason == "completed"


def test_engine_stops_on_tor_failure_and_keeps_the_url_for_the_next_run() -> None:
    pages = site(3)
    pages["https://a.test/p1"] = CircuitInCooldownError("source s1", 12.0)
    engine, _ = build_engine(FakeFetcher(pages))
    result = asyncio.run(engine.run(["https://a.test/p0"]))
    assert result.stop_reason == "tor_unavailable"
    assert result.detail is not None
    assert "CircuitInCooldownError" in result.detail
    assert result.checkpoint.frontier == [("https://a.test/p1", 1)]
    assert "https://a.test/p1" not in result.checkpoint.visited


# ---------------------------------------------------------------- budget


def test_budget_stops_at_max_pages_with_the_rest_still_queued() -> None:
    fetcher = FakeFetcher(site(5))
    engine, archived = build_engine(fetcher, budget=CrawlBudget(max_pages=2, max_depth=10))
    result = asyncio.run(engine.run(["https://a.test/p0"]))
    assert result.stop_reason == "max_pages"
    assert len(fetcher.calls) == 2
    assert len(archived) == 2
    assert result.finished is False
    assert result.checkpoint.frontier == [("https://a.test/p2", 2)]


def test_budget_stops_before_archiving_past_max_bytes() -> None:
    pages = site(4)
    first = len(pages["https://a.test/p0"][2])  # type: ignore[index]
    budget = CrawlBudget(max_bytes=first + 10, max_depth=10)
    engine, archived = build_engine(FakeFetcher(pages), budget=budget)
    result = asyncio.run(engine.run(["https://a.test/p0"]))
    assert result.stop_reason == "max_bytes"
    assert len(archived) == 1
    assert result.checkpoint.bytes_archived == first
    assert result.checkpoint.frontier == [("https://a.test/p1", 1)]
    assert "https://a.test/p1" not in result.checkpoint.visited


def test_budget_truncates_an_oversized_page() -> None:
    big = b"<html><body>" + b"A" * 5000 + b"</body></html>"
    pages: dict[str, Page] = {"https://a.test/": (200, HTML, big)}
    engine, archived = build_engine(FakeFetcher(pages), budget=CrawlBudget(max_page_bytes=100))
    result = asyncio.run(engine.run(["https://a.test/"]))
    [doc] = result.documents
    assert (doc.truncated, doc.byte_size) == (True, 100)
    assert doc.content_sha256 == hashlib.sha256(big).hexdigest()
    assert result.checkpoint.truncated_pages == 1
    assert result.checkpoint.bytes_archived == 100
    [(_, _, _, _, truncated, _, _, payload)] = read_warc(archived[doc.warc_key])
    assert (truncated, payload) == ("length", big[:100])


def test_budget_respects_max_depth() -> None:
    fetcher = FakeFetcher(site(5))
    engine, _ = build_engine(fetcher, budget=CrawlBudget(max_depth=1))
    result = asyncio.run(engine.run(["https://a.test/p0"]))
    assert fetcher.calls == ["https://a.test/p0", "https://a.test/p1"]
    assert result.stop_reason == "completed"


@pytest.mark.parametrize(
    "kwargs", [{"max_pages": 0}, {"max_bytes": 0}, {"max_page_bytes": 0}, {"max_depth": -1}]
)
def test_budget_rejects_non_positive_caps(kwargs: dict[str, int]) -> None:
    with pytest.raises(ValueError, match="must be"):
        CrawlBudget(**kwargs)


# ---------------------------------------------------------------- checkpoint


def test_crash_resume_continues_without_refetching_visited_pages() -> None:
    pages = site(5)
    saved: list[str] = []

    async def persist(checkpoint: CrawlCheckpoint) -> None:
        saved.append(checkpoint.to_json())

    crashing = FakeFetcher({**pages, "https://a.test/p2": RuntimeError("worker killed")})
    engine, first_archive = build_engine(
        crashing, budget=CrawlBudget(max_depth=10), on_checkpoint=persist
    )
    with pytest.raises(RuntimeError, match="worker killed"):
        asyncio.run(engine.run(["https://a.test/p0"]))
    assert crashing.calls == ["https://a.test/p0", "https://a.test/p1", "https://a.test/p2"]
    assert len(first_archive) == 2

    restored = CrawlCheckpoint.from_json(saved[-1])
    assert restored.pages_fetched == 2
    assert restored.frontier == [("https://a.test/p2", 2)]
    assert restored.visited == ["https://a.test/p0", "https://a.test/p1"]

    fetcher = FakeFetcher(pages)
    engine, second_archive = build_engine(fetcher, budget=CrawlBudget(max_depth=10))
    result = asyncio.run(engine.run(["https://a.test/p0"], checkpoint=restored))
    assert fetcher.calls == ["https://a.test/p2", "https://a.test/p3", "https://a.test/p4"]
    assert result.stop_reason == "completed"
    assert result.checkpoint.pages_fetched == 5
    assert len(result.checkpoint.warc_keys) == 5
    assert set(result.checkpoint.warc_keys) == set(first_archive) | set(second_archive)


def test_checkpoint_survives_a_json_round_trip() -> None:
    checkpoint = CrawlCheckpoint(
        frontier=[(f"{ONION}/x", 1)],
        visited=[f"{ONION}/"],
        seen_digests=["a" * 64],
        warc_keys=["k"],
        pages_fetched=1,
        bytes_archived=10,
        duplicates_skipped=2,
    )
    assert CrawlCheckpoint.from_json(checkpoint.to_json()) == checkpoint
    assert json.loads(checkpoint.to_json())["version"] == 1


@pytest.mark.parametrize(
    "payload",
    ['{"version": 99}', "[]", '{"version": 1, "pages_fetched": -1}'],
)
def test_checkpoint_rejects_foreign_payloads(payload: str) -> None:
    with pytest.raises(ValueError, match="checkpoint"):
        CrawlCheckpoint.from_json(payload)


def test_seed_checkpoint_rejects_non_http_seeds() -> None:
    with pytest.raises(ValueError, match="not an absolute http"):
        CrawlEngine.seed_checkpoint(["ftp://a.test/"])
    with pytest.raises(ValueError, match="at least one"):
        CrawlEngine.seed_checkpoint([])


# ---------------------------------------------------------------- celery task


@pytest.fixture
def eager() -> Any:
    previous = (app.conf.task_always_eager, app.conf.task_eager_propagates)
    app.conf.task_always_eager = True
    app.conf.task_eager_propagates = True
    yield app
    app.conf.task_always_eager, app.conf.task_eager_propagates = previous


def test_crawl_task_is_registered() -> None:
    app.loader.import_default_modules()
    assert "sentinelforge.crawl_source" in app.tasks


def wire_task(
    monkeypatch: pytest.MonkeyPatch, pages: dict[str, Page]
) -> tuple[FakeObjectWriter, list[str | None], list[str]]:
    settings = SharedSettings(
        _env_file=None,  # type: ignore[call-arg]
        app_version="0.1.0",
        llm_monthly_cost_cap_usd=10.0,
        tor_host="tor.test",
        minio_bucket_warc="warc-bucket",
    )
    writer = FakeObjectWriter()
    proxies: list[str | None] = []
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        page = pages.get(str(request.url), (404, {}, b""))
        assert not isinstance(page, Exception)
        return httpx.Response(page[0], headers=page[1], content=page[2])

    def factory(proxy: str | None) -> httpx.AsyncClient:
        proxies.append(proxy)
        return httpx.AsyncClient(transport=httpx.MockTransport(handler))

    manager = CircuitManager()
    monkeypatch.setattr(tasks, "get_settings", lambda: settings)
    monkeypatch.setattr(tasks, "build_object_writer", lambda s: writer)
    monkeypatch.setattr(tasks, "build_politeness_store", lambda s: InMemoryPolitenessStore())
    monkeypatch.setattr(
        tasks,
        "build_crawl_fetcher",
        lambda s, source_id: TorHttpClient(s, manager, source_id, client_factory=factory),
    )
    return writer, proxies, requested


def test_crawl_task_crawls_an_onion_source_over_its_own_circuit(
    eager: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    pages: dict[str, Page] = {
        f"{ONION}/": (200, HTML, html('<a href="/t1">1</a><a href="/t2">2</a>')),
        f"{ONION}/t1": (200, HTML, html("one")),
        f"{ONION}/t2": (200, HTML, html("one")),
    }
    writer, proxies, requested = wire_task(monkeypatch, pages)
    result = tasks.crawl_source.delay(
        source_id="src-1",
        seed_urls=[f"{ONION}/"],
        network_tier="tor_onion",
        politeness_delay_seconds=0,
        tenant_id="tenant-1",
    ).get()

    assert json.loads(json.dumps(result)) == result
    assert proxies == ["socks5h://sf%3Asrc-1%3A0:g0@tor.test:9050"]
    assert f"{ONION}/robots.txt" not in requested
    assert result["status"] == "completed"
    assert result["next_checkpoint"] is None
    assert (result["pages_fetched"], result["duplicates_skipped"]) == (3, 1)
    assert result["bytes_archived"] == len(pages[f"{ONION}/"][2]) + len(html("one"))  # type: ignore[index]
    assert len(result["warc_keys"]) == 2
    assert {("warc-bucket", key) for key in result["warc_keys"]} == set(writer.objects)
    for key in result["warc_keys"]:
        assert key.startswith("tenants/tenant-1/sha256/")
        stored, _, content_type = writer.objects[("warc-bucket", key)]
        assert content_type == "application/warc"
        assert read_warc(stored)[0][2] in {f"{ONION}/", f"{ONION}/t1"}


def test_crawl_task_resumes_from_its_next_checkpoint(
    eager: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    pages: dict[str, Page] = {
        "https://a.test/robots.txt": (200, {}, b"User-agent: *\nAllow: /\n"),
        **site(3),
    }
    _, _, requested = wire_task(monkeypatch, pages)
    common = {
        "source_id": "src-2",
        "seed_urls": ["https://a.test/p0"],
        "network_tier": "clearnet",
        "politeness_delay_seconds": 0,
    }
    first = tasks.crawl_source.delay(**common, max_pages=1).get()
    assert (first["status"], first["stop_reason"], first["pages_fetched"]) == (
        "stopped",
        "max_pages",
        1,
    )
    second = tasks.crawl_source.delay(
        **common, max_pages=10, checkpoint=first["next_checkpoint"]
    ).get()
    assert second["status"] == "completed"
    assert second["pages_fetched"] == 3
    assert requested.count("https://a.test/p0") == 1
    assert requested.count("https://a.test/robots.txt") == 2


@pytest.mark.parametrize(
    ("tier", "seed", "message"),
    [
        ("clearnet", f"{ONION}/", "does not match tier"),
        ("tor_onion", "https://a.test/", "does not match tier"),
        ("telegram_mtproto", "https://a.test/", "not crawled over HTTP"),
    ],
)
def test_crawl_task_refuses_a_seed_outside_its_tier(
    eager: Any, monkeypatch: pytest.MonkeyPatch, tier: str, seed: str, message: str
) -> None:
    wire_task(monkeypatch, {})
    with pytest.raises(ValueError, match=message):
        tasks.crawl_source.delay(source_id="s", seed_urls=[seed], network_tier=tier).get()


def test_crawl_task_requires_minio(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = SharedSettings(_env_file=None, app_version="0.1.0", llm_monthly_cost_cap_usd=1.0)  # type: ignore[call-arg]
    with pytest.raises(RuntimeError, match="MINIO_ENDPOINT"):
        tasks.build_object_writer(settings)


# ---------------------------------------------------------------- job state and checkpoint store

TENANT = "7b0c0a4e-6a51-4c43-9d43-6c1c3f2f9a10"
JOB = "1f6f2a0e-3c1b-4d9e-8a7f-2b5e9c4d1a22"
SOURCE = "c3d4e5f6-0718-4293-a4b5-c6d7e8f90a1b"


class FakeJobState:
    """Mirrors the status guards of the crawl_jobs UPDATEs."""

    def __init__(self, status: str = "queued") -> None:
        self.status = status
        self.events: list[tuple[Any, ...]] = []
        self.closed = 0

    async def mark_running(
        self, tenant_id: str, job_id: str, *, tor_circuit_id: str | None = None
    ) -> bool:
        if self.status not in ("queued", "running"):
            return False
        self.status = "running"
        self.events.append(("running", tor_circuit_id))
        return True

    async def update_progress(
        self, tenant_id: str, job_id: str, *, pages_fetched: int, bytes_archived: int
    ) -> None:
        if self.status == "running":
            self.events.append(("progress", pages_fetched, bytes_archived))

    async def mark_finished(
        self,
        tenant_id: str,
        job_id: str,
        *,
        source_id: str,
        status: str,
        pages_fetched: int,
        bytes_archived: int,
        error_detail: str | None = None,
    ) -> None:
        if self.status in ("queued", "running"):
            self.status = status
            self.events.append(("finished", status, pages_fetched, bytes_archived, error_detail))

    async def aclose(self) -> None:
        self.closed += 1


class WorkerKilled(BaseException):
    """Stands in for a SIGKILL: no ``except Exception`` handler runs."""


def onion_site(n: int) -> dict[str, Page]:
    return {
        f"{ONION}/p{i}": (
            200,
            HTML,
            html(f'page {i} <a href="/p{i + 1}">next</a>' if i + 1 < n else f"page {i}"),
        )
        for i in range(n)
    }


def body_len(pages: dict[str, Page], *urls: str) -> int:
    return sum(len(pages[url][2]) for url in urls)  # type: ignore[index]


def wire_job(
    monkeypatch: pytest.MonkeyPatch, job_state: FakeJobState | None = None
) -> tuple[InMemoryCheckpointStore, FakeJobState]:
    store = InMemoryCheckpointStore()
    state = job_state or FakeJobState()
    monkeypatch.setattr(tasks, "build_checkpoint_store", lambda s: store)
    monkeypatch.setattr(tasks, "build_job_state_store", lambda s: state)
    monkeypatch.setattr(tasks, "crawl_circuit_id", lambda source_id: f"sf:{source_id}:0")
    return store, state


def job_kwargs(**overrides: Any) -> dict[str, Any]:
    return {
        "source_id": SOURCE,
        "seed_urls": [f"{ONION}/p0"],
        "network_tier": "tor_onion",
        "politeness_delay_seconds": 0,
        "max_depth": 10,
        "tenant_id": TENANT,
        "job_id": JOB,
        **overrides,
    }


def test_crawl_job_goes_queued_running_succeeded_with_its_counters(
    eager: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    pages = onion_site(3)
    wire_task(monkeypatch, pages)
    store, job_state = wire_job(monkeypatch)
    result = tasks.crawl_source.delay(**job_kwargs()).get()

    p0, p1, p2 = (f"{ONION}/p{i}" for i in range(3))
    total = body_len(pages, p0, p1, p2)
    assert result["status"] == "completed"
    assert job_state.status == "succeeded"
    assert job_state.events == [
        ("running", f"sf:{SOURCE}:0"),
        ("progress", 1, body_len(pages, p0)),
        ("progress", 2, body_len(pages, p0, p1)),
        ("progress", 3, total),
        ("finished", "succeeded", 3, total, None),
    ]
    assert asyncio.run(store.load(TENANT, JOB)) is None
    assert job_state.closed == 1


def test_crawl_job_stopped_by_a_cap_succeeds_and_keeps_its_checkpoint(
    eager: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    pages = onion_site(3)
    wire_task(monkeypatch, pages)
    store, job_state = wire_job(monkeypatch)
    result = tasks.crawl_source.delay(**job_kwargs(max_pages=1)).get()

    assert (result["status"], result["stop_reason"]) == ("stopped", "max_pages")
    assert job_state.events[-1] == (
        "finished",
        "succeeded",
        1,
        body_len(pages, f"{ONION}/p0"),
        None,
    )
    saved = asyncio.run(store.load(TENANT, JOB))
    assert saved is not None
    assert saved.frontier == [(f"{ONION}/p1", 1)]


def test_crawl_job_is_skipped_when_no_longer_runnable(
    eager: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, _, requested = wire_task(monkeypatch, onion_site(2))
    _, job_state = wire_job(monkeypatch, FakeJobState("cancelled"))
    result = tasks.crawl_source.delay(**job_kwargs()).get()

    assert (result["status"], result["pages_fetched"]) == ("skipped", 0)
    assert requested == []
    assert job_state.status == "cancelled"
    assert job_state.events == []


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"seed_urls": ["https://a.test/"]}, "seed host 'a.test' does not match tier tor_onion"),
        ({"network_tier": "telegram_mtproto"}, "not crawled over HTTP"),
        ({"network_tier": "carrier_pigeon"}, "carrier_pigeon"),
        ({"source_id": "../etc"}, "source_id must be"),
        ({"seed_urls": ["ftp://x.onion/"]}, "not an absolute http"),
        ({"max_pages": 0}, "max_pages"),
        ({"checkpoint": {"version": 99}}, "unsupported crawl checkpoint version"),
        ({"checkpoint": {"version": 1, "frontier": [7]}}, "malformed crawl checkpoint"),
    ],
)
def test_crawl_job_validation_failure_marks_the_job_failed(
    monkeypatch: pytest.MonkeyPatch, overrides: dict[str, Any], message: str
) -> None:
    _, _, requested = wire_task(monkeypatch, {})
    _, job_state = wire_job(monkeypatch)
    with pytest.raises(ValueError, match=message):
        tasks.crawl_source(**job_kwargs(**overrides))

    assert requested == []
    assert job_state.status == "failed"
    [(event, status, pages, size, detail)] = job_state.events
    assert (event, status, pages, size) == ("finished", "failed", 0, 0)
    assert message in detail


def test_crawl_job_fails_on_a_tor_outage_and_keeps_the_checkpoint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pages = onion_site(3)
    pages[f"{ONION}/p1"] = CircuitInCooldownError(f"source {SOURCE}", 12.0)
    wire_task(monkeypatch, {})
    monkeypatch.setattr(tasks, "build_crawl_fetcher", lambda s, source_id: FakeFetcher(pages))
    store, job_state = wire_job(monkeypatch)
    result = tasks.crawl_source(**job_kwargs())

    assert (result["status"], result["stop_reason"]) == ("stopped", "tor_unavailable")
    [*_, (event, status, fetched, size, detail)] = job_state.events
    assert (event, status, fetched, size) == (
        "finished",
        "failed",
        1,
        body_len(pages, f"{ONION}/p0"),
    )
    assert detail.startswith("tor_unavailable: CircuitInCooldownError")
    saved = asyncio.run(store.load(TENANT, JOB))
    assert saved is not None
    assert saved.frontier == [(f"{ONION}/p1", 1)]


def test_crawl_job_fails_on_a_crash_without_leaking_the_error_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pages = onion_site(3)
    pages[f"{ONION}/p1"] = RuntimeError("postgresql://user:DO-NOT-LEAK@db/x")
    wire_task(monkeypatch, {})
    monkeypatch.setattr(tasks, "build_crawl_fetcher", lambda s, source_id: FakeFetcher(pages))
    _, job_state = wire_job(monkeypatch)
    with pytest.raises(RuntimeError, match="DO-NOT-LEAK"):
        tasks.crawl_source(**job_kwargs())

    assert job_state.events[-1] == (
        "finished",
        "failed",
        1,
        body_len(pages, f"{ONION}/p0"),
        "RuntimeError: crawl aborted",
    )


def test_crawl_job_resumes_from_the_checkpoint_store_after_the_worker_dies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pages = onion_site(5)
    wire_task(monkeypatch, {})
    store, job_state = wire_job(monkeypatch)
    dying = FakeFetcher({**pages, f"{ONION}/p2": WorkerKilled()})
    monkeypatch.setattr(tasks, "build_crawl_fetcher", lambda s, source_id: dying)
    with pytest.raises(WorkerKilled):
        tasks.crawl_source(**job_kwargs())

    assert dying.calls == [f"{ONION}/p0", f"{ONION}/p1", f"{ONION}/p2"]
    assert job_state.status == "running"
    saved = asyncio.run(store.load(TENANT, JOB))
    assert saved is not None
    assert saved.frontier == [(f"{ONION}/p2", 2)]

    healthy = FakeFetcher(pages)
    monkeypatch.setattr(tasks, "build_crawl_fetcher", lambda s, source_id: healthy)
    result = tasks.crawl_source(**job_kwargs(checkpoint=None))

    assert healthy.calls == [f"{ONION}/p2", f"{ONION}/p3", f"{ONION}/p4"]
    assert (result["status"], result["pages_fetched"]) == ("completed", 5)
    assert asyncio.run(store.load(TENANT, JOB)) is None
    total = body_len(pages, *(f"{ONION}/p{i}" for i in range(5)))
    assert job_state.events[-1] == ("finished", "succeeded", 5, total, None)


def test_crawl_job_refuses_a_stored_checkpoint_outside_its_tier(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, _, requested = wire_task(monkeypatch, {})
    store, job_state = wire_job(monkeypatch)
    asyncio.run(store.save(TENANT, JOB, CrawlCheckpoint(frontier=[("https://a.test/x", 1)])))
    with pytest.raises(ValueError, match=r"frontier host 'a\.test' does not match tier"):
        tasks.crawl_source(**job_kwargs())

    assert requested == []
    assert job_state.status == "failed"


def test_crawl_task_refuses_an_explicit_checkpoint_outside_its_tier(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    wire_task(monkeypatch, {})
    checkpoint = CrawlCheckpoint(frontier=[(f"{ONION}/p0", 0), ("https://a.test/x", 1)])
    with pytest.raises(ValueError, match=r"frontier host 'a\.test' does not match tier tor_onion"):
        tasks.crawl_source(
            source_id="s",
            seed_urls=[f"{ONION}/p0"],
            network_tier="tor_onion",
            checkpoint=checkpoint.to_dict(),
        )


@pytest.mark.parametrize(
    ("robots", "extra", "allowed"),
    [
        ((302, {"location": "https://evil.test/robots.txt"}, b""), {}, True),
        ((302, {"location": "ftp://a.test/robots.txt"}, b""), {}, True),
        (
            (301, {"location": "/real-robots.txt"}, b""),
            {"https://a.test/real-robots.txt": (200, {}, b"User-agent: *\nDisallow: /p0\n")},
            False,
        ),
        ((200, {}, b"#" * 524_288 + b"\nUser-agent: *\nDisallow: /\n"), {}, True),
    ],
    ids=["cross-host", "non-http", "same-host", "over-the-size-cap"],
)
def test_crawl_task_robots_follows_same_host_redirects_and_caps_the_body(
    eager: Any,
    monkeypatch: pytest.MonkeyPatch,
    robots: tuple[int, dict[str, str], bytes],
    extra: dict[str, Page],
    allowed: bool,
) -> None:
    pages: dict[str, Page] = {
        "https://a.test/robots.txt": robots,
        "https://evil.test/robots.txt": (200, {}, b"User-agent: *\nDisallow: /\n"),
        **extra,
        **site(1),
    }
    _, _, requested = wire_task(monkeypatch, pages)
    result = tasks.crawl_source.delay(
        source_id="src-3",
        seed_urls=["https://a.test/p0"],
        network_tier="clearnet",
        politeness_delay_seconds=0,
    ).get()

    assert "https://evil.test/robots.txt" not in requested
    assert not any(url.startswith("ftp:") for url in requested)
    assert (result["pages_fetched"], result["robots_blocked"]) == ((1, 0) if allowed else (0, 1))


def test_crawl_task_robots_stops_after_five_same_host_redirects(
    eager: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    pages: dict[str, Page] = {
        **{f"https://a.test/r{i}": (302, {"location": f"/r{i + 1}"}, b"") for i in range(10)},
        "https://a.test/robots.txt": (302, {"location": "/r0"}, b""),
        **site(1),
    }
    _, _, requested = wire_task(monkeypatch, pages)
    result = tasks.crawl_source.delay(
        source_id="src-4",
        seed_urls=["https://a.test/p0"],
        network_tier="clearnet",
        politeness_delay_seconds=0,
    ).get()

    assert [url for url in requested if url != "https://a.test/p0"] == [
        "https://a.test/robots.txt",
        *(f"https://a.test/r{i}" for i in range(5)),
    ]
    assert result["pages_fetched"] == 1


class FakeCheckpointRedis:
    def __init__(self) -> None:
        self.values: dict[str, bytes] = {}
        self.ttls: dict[str, int] = {}
        self.closed = False

    async def set(self, key: str, value: str, ex: int) -> None:
        self.values[key] = value.encode()
        self.ttls[key] = ex

    async def get(self, key: str) -> bytes | None:
        return self.values.get(key)

    async def delete(self, key: str) -> None:
        self.values.pop(key, None)

    async def aclose(self) -> None:
        self.closed = True


def test_checkpoint_stores_round_trip_and_delete() -> None:
    redis = FakeCheckpointRedis()
    checkpoint = CrawlCheckpoint(frontier=[(f"{ONION}/x", 1)], pages_fetched=4)

    async def run(store: Any) -> list[Any]:
        await store.save("t1", "j1", checkpoint)
        loaded = await store.load("t1", "j1")
        other = await store.load("t1", "j2")
        ttls = dict(redis.ttls)
        await store.delete("t1", "j1")
        gone = await store.load("t1", "j1")
        await store.aclose()
        return [loaded, other, gone, ttls]

    assert asyncio.run(run(InMemoryCheckpointStore())) == [checkpoint, None, None, {}]
    assert asyncio.run(run(RedisCheckpointStore(redis))) == [
        checkpoint,
        None,
        None,
        {"sf:crawl:checkpoint:t1:j1": 604_800},
    ]
    assert redis.values == {}
    assert redis.closed is True


@pytest.mark.parametrize(
    ("tenant", "job"),
    [("", "j"), ("t", ""), ("..", "j"), (".", "j"), ("t", "a..b"), ("t/x", "j"), ("t", "j:k")],
)
def test_checkpoint_key_rejects_unsafe_segments(tenant: str, job: str) -> None:
    with pytest.raises(ValueError, match="must be 1-128 characters"):
        checkpoint_key(tenant, job)


class FakeConn:
    def __init__(self, *, active: bool = True) -> None:
        self.active = active
        self.calls: list[tuple[str, str, tuple[Any, ...]]] = []
        self.closed = False

    async def fetchrow(self, sql: str, *args: Any) -> dict[str, Any] | None:
        self.calls.append(("fetchrow", " ".join(sql.split()), args))
        return {"id": args[0]} if self.active else None

    async def execute(self, sql: str, *args: Any) -> str:
        self.calls.append(("execute", " ".join(sql.split()), args))
        return "UPDATE 1"

    async def close(self) -> None:
        self.closed = True


NOW = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)


def postgres_store(conn: FakeConn, dsns: list[str]) -> PostgresCrawlJobStateStore:
    async def connect(dsn: str) -> FakeConn:
        dsns.append(dsn)
        return conn

    return PostgresCrawlJobStateStore(
        "postgresql+asyncpg://sf:DO-NOT-LEAK@db:5432/sf", connect=connect, clock=lambda: NOW
    )


def test_postgres_job_state_store_writes_the_lifecycle() -> None:
    conn, dsns = FakeConn(), []
    store = postgres_store(conn, dsns)

    async def run() -> bool:
        running = await store.mark_running(TENANT, JOB, tor_circuit_id="sf:src:0")
        await store.update_progress(TENANT, JOB, pages_fetched=2, bytes_archived=300)
        await store.mark_finished(
            TENANT, JOB, source_id=SOURCE, status="succeeded", pages_fetched=3, bytes_archived=400
        )
        await store.aclose()
        return running

    assert asyncio.run(run()) is True
    assert dsns == ["postgresql://sf:DO-NOT-LEAK@db:5432/sf"]
    job, tenant, source = uuid.UUID(JOB), uuid.UUID(TENANT), uuid.UUID(SOURCE)
    assert [(kind, sql.split(" SET")[0], args) for kind, sql, args in conn.calls] == [
        ("fetchrow", "UPDATE crawl_jobs", (job, tenant, NOW, "sf:src:0")),
        ("execute", "UPDATE crawl_jobs", (job, tenant, 2, 300)),
        ("fetchrow", "UPDATE crawl_jobs", (job, tenant, "succeeded", 3, 400, None, NOW)),
        ("execute", "UPDATE sources", (source, tenant, NOW)),
    ]
    assert "status IN ('queued', 'running')" in conn.calls[0][1]
    assert "status = 'running'" in conn.calls[1][1]
    assert "started_at = COALESCE(started_at, $7)" in conn.calls[2][1]
    assert "finished_at = GREATEST($7, COALESCE(started_at, $7))" in conn.calls[2][1]
    assert conn.closed is True


def test_postgres_job_state_store_failure_is_sanitized_and_skips_the_source() -> None:
    conn = FakeConn()
    store = postgres_store(conn, [])
    detail = "boom\x00 at postgresql://sf:DO-NOT-LEAK@db/x " + "y" * 3000

    async def run() -> None:
        await store.mark_running(TENANT, JOB, tor_circuit_id="bad id; DROP")
        await store.mark_finished(
            TENANT,
            JOB,
            source_id=SOURCE,
            status="failed",
            pages_fetched=-5,
            bytes_archived=1,
            error_detail=detail,
        )

    asyncio.run(run())
    assert conn.calls[0][2][3] is None
    [_, (kind, _, args)] = conn.calls
    assert (kind, args[2], args[3]) == ("fetchrow", "failed", 0)
    stored = args[5]
    assert len(stored) == 2000
    assert stored.startswith("boom at postgresql://[REDACTED]@db/x yyy")
    assert "DO-NOT-LEAK" not in stored


def test_postgres_job_state_store_ignores_non_uuid_ids_and_inactive_jobs() -> None:
    conn = FakeConn(active=False)
    store = postgres_store(conn, [])

    async def run() -> list[bool]:
        standalone = await store.mark_running("default", "not-a-uuid")
        await store.update_progress("default", JOB, pages_fetched=1, bytes_archived=1)
        refused = await store.mark_running(TENANT, JOB)
        await store.mark_finished(
            TENANT, JOB, source_id=SOURCE, status="succeeded", pages_fetched=1, bytes_archived=1
        )
        return [standalone, refused]

    assert asyncio.run(run()) == [True, False]
    assert [sql.split(" SET")[0] for _, sql, _ in conn.calls] == [
        "UPDATE crawl_jobs",
        "UPDATE crawl_jobs",
    ]


@pytest.mark.parametrize(
    ("detail", "status", "expected"),
    [
        (None, "failed", "crawl failed"),
        ("  \n ", "failed", "crawl failed"),
        ("anything", "succeeded", None),
        ("max_bytes: stop", "failed", "max_bytes: stop"),
    ],
)
def test_error_detail_fits_the_crawl_jobs_constraints(
    detail: str | None, status: Any, expected: str | None
) -> None:
    assert sanitize_error_detail(detail, status) == expected


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("postgresql+asyncpg://u:p@h/d", "postgresql://u:p@h/d"),
        ("postgres+psycopg://h/d", "postgres://h/d"),
        ("postgresql://h/d", "postgresql://h/d"),
    ],
)
def test_asyncpg_dsn_drops_the_sqlalchemy_driver(url: str, expected: str) -> None:
    assert asyncpg_dsn(url) == expected


def test_job_state_builders_pick_the_backend_from_settings() -> None:
    bare = SharedSettings(_env_file=None, app_version="0.1.0", llm_monthly_cost_cap_usd=1.0)  # type: ignore[call-arg]
    assert isinstance(tasks.build_checkpoint_store(bare), InMemoryCheckpointStore)
    assert isinstance(tasks.build_job_state_store(bare), NoopCrawlJobStateStore)
    wired = SharedSettings(
        _env_file=None,  # type: ignore[call-arg]
        app_version="0.1.0",
        llm_monthly_cost_cap_usd=1.0,
        database_url="postgresql+asyncpg://u:p@db/sf",
        redis_url="redis://redis:6379/0",
    )
    assert isinstance(tasks.build_job_state_store(wired), PostgresCrawlJobStateStore)
    store = tasks.build_checkpoint_store(wired)
    assert isinstance(store, RedisCheckpointStore)
    asyncio.run(store.aclose())
