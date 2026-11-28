"""Adversarial crawl-engine tests: traps, loops, hostile HTML, secrets, budgets,
path injection, hostile robots.txt and a Tor outage while asking for it.

Any fake secret here uses the ``DO-NOT-LEAK-`` prefix so gitleaks stays clean.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from sentinelforge_shared.tor import CircuitInCooldownError, TorError
from warcio.archiveiterator import ArchiveIterator

from sentinelforge_worker.crawler import (
    CrawlBudget,
    CrawlEngine,
    InMemoryPolitenessStore,
    PerHostPolitenessLimiter,
    RobotsPolicy,
    archive_warc_to_minio,
    normalize_and_redact_html,
    redact_secrets,
    warc_object_key,
)
from sentinelforge_worker.crawler.runner import _is_html

CAPTURED_AT = datetime(2026, 11, 27, 9, 30, 15, 123456, tzinfo=UTC)
ONION = "http://exampleonionaddressxyzexampleonionaddressxyzabcdefgh.onion"

HTML = {"content-type": "text/html; charset=utf-8"}


def html(body: str, title: str = "t") -> bytes:
    return f"<html><head><title>{title}</title></head><body>{body}</body></html>".encode()


def read_warc(data: bytes) -> list[tuple[Any, ...]]:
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


# ------------------------------------------------------------------ redirects


class FakeFetcher:
    def __init__(self, pages: dict[str, tuple[int, dict[str, str], bytes] | Exception]) -> None:
        self.pages = pages
        self.calls: list[str] = []
        self.kwargs: list[dict[str, Any]] = []

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        self.calls.append(url)
        self.kwargs.append(kwargs)
        page = self.pages.get(url, (404, {}, b"not found"))
        if isinstance(page, Exception):
            raise page
        status, headers, body = page
        return httpx.Response(
            status, headers=headers, content=body, request=httpx.Request("GET", url)
        )

    async def aclose(self) -> None:
        return None


class FakeClock:
    def __init__(self, start: float = 1_000.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def build_engine(
    fetcher: FakeFetcher,
    *,
    budget: CrawlBudget | None = None,
    robots_fetch: Any | None = None,
    on_checkpoint: Any | None = None,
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


def test_onion_302_to_clearnet_is_refused_and_never_fetched() -> None:
    """A .onion page returning 302 to clearnet must not leave the onion host."""
    pages: dict[str, tuple[int, dict[str, str], bytes]] = {
        f"{ONION}/trap": (302, {"location": "https://evil.example.com/"}, b""),
        f"{ONION}/safe": (200, HTML, html("safe")),
    }
    fetcher = FakeFetcher(pages)
    engine, archived = build_engine(fetcher)
    result = asyncio.run(engine.run([f"{ONION}/trap"]))

    assert fetcher.calls == [f"{ONION}/trap"]
    assert "https://evil.example.com/" not in fetcher.calls
    assert archived == {}
    assert result.stop_reason == "completed"
    assert result.finished is True


def test_redirect_loop_terminates_without_budget_violation() -> None:
    """A -> B -> A same-host 302s must end cleanly, never archiving or looping forever."""
    pages: dict[str, tuple[int, dict[str, str], bytes]] = {
        f"{ONION}/a": (302, {"location": f"{ONION}/b"}, b""),
        f"{ONION}/b": (302, {"location": f"{ONION}/a"}, b""),
    }
    fetcher = FakeFetcher(pages)
    engine, archived = build_engine(fetcher)
    result = asyncio.run(engine.run([f"{ONION}/a"]))

    assert set(fetcher.calls) == {f"{ONION}/a", f"{ONION}/b"}
    assert len(fetcher.calls) == 2
    assert archived == {}
    assert result.stop_reason == "completed"
    assert result.finished is True
    assert {f"{ONION}/a", f"{ONION}/b"} <= set(result.checkpoint.visited)


def test_redirect_to_clearnet_is_not_enqueued() -> None:
    pages: dict[str, tuple[int, dict[str, str], bytes]] = {
        f"{ONION}/": (302, {"location": f"{ONION}/home"}, b""),
        f"{ONION}/home": (301, {"location": "https://clearnet.test/leak"}, b""),
    }
    fetcher = FakeFetcher(pages)
    engine, archived = build_engine(fetcher)
    result = asyncio.run(engine.run([f"{ONION}/"]))

    assert fetcher.calls == [f"{ONION}/", f"{ONION}/home"]
    assert "https://clearnet.test/leak" not in fetcher.calls
    assert archived == {}
    assert result.stop_reason == "completed"


# ------------------------------------------------------------ hostile HTML


@pytest.mark.parametrize(
    "raw",
    [
        b"<html><body>\xff\xfe bad</body></html>",
        b"<html><body>\x80\x81\xff invalid utf-8 everywhere</body></html>",
        b"<" + b"<div>" * 5000 + b"x" + b"</div>" * 5000,
        b"<html><body>" + b"<br>" * 20000 + b"</body></html>",
    ],
)
def test_normalize_and_redact_html_never_crashes_on_hostile_input(raw: bytes) -> None:
    doc = normalize_and_redact_html(raw, "https://a.test/")
    assert isinstance(doc.normalized_text, str)
    assert doc.links == []
    assert doc.normalized_text_sha256
    assert doc.content_sha256 == hashlib.sha256(raw).hexdigest()


def test_normalize_redact_ignores_non_http_links_and_strips_script_style() -> None:
    raw = (
        b"<html><head><title>T</title><script>evil()</script><style>body{}</style>"
        b"</head><body>"
        b'<a href="file:///etc/passwd">f</a> '
        b'<a href="javascript:alert(1)">j</a> '
        b'<a href="data:text/plain,x">d</a> '
        b'<a href="mailto:a@b.c">m</a> '
        b'<a href="tel:+1234">p</a> '
        b'<a href="/keep">keep</a> '
        b"</body></html>"
    )
    doc = normalize_and_redact_html(raw, "https://a.test/")
    assert doc.links == ["https://a.test/keep"]
    assert "evil()" not in doc.normalized_text
    assert "body{}" not in doc.normalized_text
    assert "file://" not in doc.normalized_text
    assert "javascript:" not in doc.normalized_text
    assert "keep" in doc.normalized_text


def test_is_html_accepts_utf8_body() -> None:
    assert _is_html("text/html", b"<html>ok</html>") is True


# ------------------------------------------------------------ secret redaction


def test_redact_secrets_scrubs_fake_provider_and_bearer_tokens() -> None:
    nvapi = "DO-NOT-LEAK-nvapi-" + "Ab3_" * 10
    ant = "DO-NOT-LEAK-sk-ant-api03-" + "x9Y-" * 10
    bearer = "DO-NOT-LEAK-abcdefghijklmnopqrstuvwxyz123"
    text = f"key {nvapi} and {ant}; Authorization: Bearer {bearer}"
    redacted = redact_secrets(text)
    for secret in (nvapi, ant, bearer):
        assert secret not in redacted
    assert "Bearer [REDACTED]" in redacted


def test_normalized_text_scrubs_password_and_api_key_tokens() -> None:
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"  # DO-NOT-LEAK-aws-example
    raw = html(
        "login password=DO-NOT-LEAK-Hunter2!x "
        'pwd: "DO-NOT-LEAK-quoted secret" '
        f"api_key=DO-NOT-LEAK-{fake_aws} "
        "sk-ant-DO-NOT-LEAK-" + "q" * 30
    )
    _, text, _ = normalize_and_redact_html(raw, "https://a.test/")
    for secret in (
        "DO-NOT-LEAK-Hunter2!x",
        "DO-NOT-LEAK-quoted secret",
        fake_aws,
        "sk-ant-DO-NOT-LEAK-",
    ):
        assert secret not in text
    assert "password=[REDACTED]" in text
    assert "pwd: [REDACTED]" in text
    assert "api_key=[REDACTED]" in text


# ------------------------------------------------------------ budget & truncation


def test_oversized_page_is_truncated_with_warc_truncated_header() -> None:
    big = b"<html><body>" + b"A" * 5000 + b"</body></html>"
    pages: dict[str, tuple[int, dict[str, str], bytes]] = {"https://a.test/": (200, HTML, big)}
    engine, archived = build_engine(FakeFetcher(pages), budget=CrawlBudget(max_page_bytes=100))
    result = asyncio.run(engine.run(["https://a.test/"]))
    [doc] = result.documents

    assert doc.truncated is True
    assert doc.byte_size == 100
    assert result.checkpoint.truncated_pages == 1
    assert result.checkpoint.bytes_archived == 100
    [(_, _, _, _, truncated, _, _, payload)] = read_warc(archived[doc.warc_key])
    assert (truncated, payload) == ("length", big[:100])


def test_oversized_page_never_exceeds_total_max_bytes_budget() -> None:
    pages: dict[str, tuple[int, dict[str, str], bytes]] = {
        "https://a.test/p0": (
            200,
            HTML,
            b"<html><body>" + b"A" * 6000 + b"</body></html>",
        ),
        "https://a.test/p1": (200, HTML, html("second", "s")),
    }
    budget = CrawlBudget(max_bytes=7000, max_page_bytes=100, max_depth=10)
    engine, archived = build_engine(FakeFetcher(pages), budget=budget)
    result = asyncio.run(engine.run(["https://a.test/p0"]))

    assert result.stop_reason in {"completed", "max_bytes"}
    assert result.checkpoint.bytes_archived <= budget.max_bytes
    assert len(archived) <= 2


# ------------------------------------------------------------ path/key injection


@pytest.mark.parametrize(
    ("tenant", "digest"),
    [
        ("../etc", "a" * 64),
        ("tenant-1", "A" * 64),
        ("tenant-1", "a" * 63),
        ("tenant-1", "../" + "a" * 61),
        ("tenant/evil", "a" * 64),
        ("", "a" * 64),
    ],
)
def test_archive_warc_to_minio_rejects_unsafe_key_parts(tenant: str, digest: str) -> None:
    with pytest.raises(ValueError, match="must be"):
        archive_warc_to_minio(FakeObjectWriter(), "b", tenant, digest, b"")


def test_archive_warc_to_minio_never_writes_outside_tenant_prefix() -> None:
    writer = FakeObjectWriter()
    digest = hashlib.sha256(b"x").hexdigest()
    key = archive_warc_to_minio(writer, "sentinelforge-warc", "tenant-1", digest, b"WARCDATA")
    assert key == f"tenants/tenant-1/sha256/{digest}/capture.warc.gz"
    assert set(writer.objects) == {("sentinelforge-warc", key)}
    assert "../" not in key


# ------------------------------------------------------------ hostile robots.txt


def test_clearnet_500_blocks_crawl_cleanly_without_throwing() -> None:
    fetched: list[str] = []

    async def robots(url: str) -> tuple[int, str]:
        fetched.append(url)
        return 500, "Server Error"

    pages: dict[str, tuple[int, dict[str, str], bytes]] = {
        "https://a.test/": (200, HTML, html("home")),
    }
    fetcher = FakeFetcher(pages)
    engine, archived = build_engine(fetcher, robots_fetch=robots)
    result = asyncio.run(engine.run(["https://a.test/"]))

    assert result.checkpoint.robots_blocked == 1
    assert len(archived) == 0
    assert result.stop_reason == "completed"
    assert "https://a.test/robots.txt" in fetched


def test_clearnet_timeout_blocks_crawl_cleanly() -> None:
    async def robots(url: str) -> tuple[int, str]:
        raise httpx.ConnectError("refused")

    pages: dict[str, tuple[int, dict[str, str], bytes]] = {
        "https://a.test/": (200, HTML, html("home")),
    }
    fetcher = FakeFetcher(pages)
    engine, archived = build_engine(fetcher, robots_fetch=robots)
    result = asyncio.run(engine.run(["https://a.test/"]))

    assert result.checkpoint.robots_blocked == 1
    assert len(archived) == 0
    assert result.stop_reason == "completed"


def test_onion_never_requests_robots_txt() -> None:
    asked: list[str] = []

    async def robots(url: str) -> tuple[int, str]:
        asked.append(url)
        return 200, "User-agent: *\nDisallow: /\n"

    pages: dict[str, tuple[int, dict[str, str], bytes]] = {
        f"{ONION}/": (200, HTML, html('<a href="/t">t</a>')),
        f"{ONION}/t": (200, HTML, html("thread")),
    }
    fetcher = FakeFetcher(pages)
    engine, archived = build_engine(fetcher, robots_fetch=robots)
    result = asyncio.run(engine.run([ONION]))

    assert asked == []
    assert fetcher.calls == [f"{ONION}/", f"{ONION}/t"]
    assert len(archived) == 2
    assert result.checkpoint.robots_blocked == 0
    assert result.stop_reason == "completed"


def test_onion_never_requests_robots_txt_even_when_robots_fetch_throws() -> None:
    called = False

    async def robots(url: str) -> tuple[int, str]:
        nonlocal called
        called = True
        raise AssertionError("robots.txt must not be fetched for an onion host")

    pages: dict[str, tuple[int, dict[str, str], bytes]] = {f"{ONION}/": (200, HTML, html("solo"))}
    fetcher = FakeFetcher(pages)
    engine, archived = build_engine(fetcher, robots_fetch=robots)
    result = asyncio.run(engine.run([ONION]))

    assert called is False
    assert len(archived) == 1
    assert result.stop_reason == "completed"


@pytest.mark.parametrize("tenant", [".", "..", "...", "a..b", "..evil", "tenant.."])
def test_warc_object_key_rejects_dot_only_and_traversal_tenants(tenant: str) -> None:
    with pytest.raises(ValueError, match="must be"):
        warc_object_key(tenant, "a" * 64)


def test_warc_object_key_keeps_single_dots_inside_a_tenant() -> None:
    assert (
        warc_object_key("acme.eu", "a" * 64) == f"tenants/acme.eu/sha256/{'a' * 64}/capture.warc.gz"
    )


def test_tor_outage_on_robots_stops_the_crawl_and_keeps_the_url() -> None:
    async def robots(url: str) -> tuple[int, str]:
        raise CircuitInCooldownError("source s1", 30.0)

    pages: dict[str, tuple[int, dict[str, str], bytes]] = {
        "https://a.test/": (200, HTML, html("home")),
    }
    fetcher = FakeFetcher(pages)
    engine, archived = build_engine(fetcher, robots_fetch=robots)
    result = asyncio.run(engine.run(["https://a.test/"]))

    assert result.stop_reason == "tor_unavailable"
    assert result.detail is not None
    assert result.detail.startswith("CircuitInCooldownError")
    assert result.checkpoint.robots_blocked == 0
    assert result.checkpoint.frontier == [("https://a.test/", 0)]
    assert result.checkpoint.visited == []
    assert fetcher.calls == []
    assert archived == {}


def test_tor_outage_on_robots_is_not_cached_as_disallow() -> None:
    answers: list[Exception | tuple[int, str]] = [
        TorError("tor down"),
        (200, "User-agent: *\nAllow: /\n"),
    ]

    async def robots(url: str) -> tuple[int, str]:
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    policy = RobotsPolicy(robots)

    async def run() -> bool:
        with pytest.raises(TorError):
            await policy.allowed("https://a.test/x")
        return await policy.allowed("https://a.test/x")

    assert asyncio.run(run()) is True
    assert answers == []
