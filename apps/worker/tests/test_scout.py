from __future__ import annotations

import asyncio
import hashlib
import json
import math
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sentinelforge_shared.config import SharedSettings
from sentinelforge_shared.llm_router import LLMRouter
from sentinelforge_shared.schemas import (
    CandidateStatus,
    Effort,
    LLMProvider,
    LLMRunRecordSchema,
    LLMRunStatus,
    LLMTaskType,
    NetworkTier,
    Role,
    SourceType,
)

from sentinelforge_worker import tasks
from sentinelforge_worker.celery_app import app
from sentinelforge_worker.scout import (
    ADMISSION_THRESHOLD,
    AHMIA_SEED,
    CLEARNET_SEEDS,
    ONION_SEEDS,
    PROPOSAL_SCHEMA,
    AhmiaSearcher,
    DiscoveredCandidate,
    InMemoryScoutStore,
    LinkGraphCrawler,
    PostgresScoutStore,
    ProposedQuery,
    ScoredCandidate,
    all_seeds,
    candidate_status_for_score,
    fallback_queries,
    merge_candidates,
    normalize_v3_onion_url,
    parse_ahmia_results,
    propose_queries,
    score_candidate,
    validate_queries,
)
from sentinelforge_worker.scout.gatherer import (
    MAX_LINK_GRAPH_DEPTH,
    _extract_post_timestamp,
    seed_candidates,
)
from sentinelforge_worker.scout.query_proposer import LLMRunAudit
from sentinelforge_worker.scout.scorer import ScoreBreakdown

TENANT = "11111111-1111-4111-8111-111111111111"
NOW = datetime(2026, 11, 1, 12, 0, tzinfo=UTC)
GEMINI_KEY = "DO-NOT-LEAK-gemini-key-123"


def host(ch: str) -> str:
    return ch * 56 + ".onion"


def onion(ch: str, path: str = "/") -> str:
    return f"http://{host(ch)}{path}"


SEED = host("s")
C, D, E, F = host("c"), host("d"), host("e"), host("f")


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in SharedSettings.model_fields:
        monkeypatch.delenv(name.upper(), raising=False)


def settings_with(**overrides: Any) -> SharedSettings:
    values: dict[str, Any] = {"llm_monthly_cost_cap_usd": 10.0, "llm_max_retries": 0}
    values.update(overrides)
    return SharedSettings(_env_file=None, **values)


def llm_settings(**overrides: Any) -> SharedSettings:
    return settings_with(
        gemini_api_key=GEMINI_KEY,
        llm_scout_provider="gemini",
        llm_scout_model="test-model-a",
        llm_fallback_chain="gemini",
        **overrides,
    )


def gemini_reply(payload: dict[str, Any] | str) -> dict[str, Any]:
    text = payload if isinstance(payload, str) else json.dumps(payload)
    return {
        "candidates": [{"content": {"parts": [{"text": text}]}, "finishReason": "STOP"}],
        "usageMetadata": {"promptTokenCount": 120, "candidatesTokenCount": 40},
    }


@dataclass
class GeminiStub:
    reply: dict[str, Any] | str | None = None
    status_code: int = 200
    bodies: list[dict[str, Any]] = field(default_factory=list)

    def handler(self, request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/models/test-model-a:generateContent")
        self.bodies.append(json.loads(request.content))
        if self.status_code != 200:
            return httpx.Response(self.status_code, json={"error": "unavailable"})
        return httpx.Response(200, json=gemini_reply(self.reply or {"queries": []}))

    def router(self, settings: SharedSettings) -> LLMRouter:
        client = httpx.AsyncClient(transport=httpx.MockTransport(self.handler))
        return LLMRouter(settings=settings, client=client)


def propose(router: LLMRouter, terms: list[str], **kwargs: Any) -> Any:
    return asyncio.run(propose_queries(router, terms, **kwargs))


def audit_as_record(audit: LLMRunAudit) -> LLMRunRecordSchema:
    return LLMRunRecordSchema(
        id="run-1",
        created_at=NOW,
        role=audit.role,
        task_type=audit.task_type,
        provider=audit.provider,
        model=audit.model,
        effort=audit.effort,
        prompt_sha256=audit.prompt_sha256,
        response_sha256=audit.response_sha256,
        prompt_tokens=audit.prompt_tokens,
        completion_tokens=audit.completion_tokens,
        estimated_cost_usd=audit.estimated_cost_usd,
        latency_ms=audit.latency_ms,
        attempts=audit.attempts,
        fallback_depth=audit.fallback_depth,
        status=audit.status,
        error_detail=audit.error_detail,
    )


# ---------------------------------------------------------------- seeds


def test_seeds_cover_clearnet_ahmia_and_valid_v3_onions() -> None:
    seeds = all_seeds()
    assert len(seeds) == len(CLEARNET_SEEDS) + 1 + len(ONION_SEEDS)
    assert {s.canonical_url_or_handle for s in CLEARNET_SEEDS} == {
        "https://pastebin.com",
        "https://gist.github.com",
        "https://rentry.co",
        "https://paste.ee",
    }
    assert AHMIA_SEED.canonical_url_or_handle == "https://ahmia.fi"
    assert all(s.network_tier is NetworkTier.CLEARNET for s in (*CLEARNET_SEEDS, AHMIA_SEED))
    for seed in ONION_SEEDS:
        assert seed.network_tier is NetworkTier.TOR_ONION
        assert normalize_v3_onion_url(seed.canonical_url_or_handle) == seed.canonical_url_or_handle
    assert all(s.description.strip() for s in seeds)
    with pytest.raises(AttributeError):
        seeds[0].canonical_url_or_handle = "https://example.com"  # type: ignore[misc]


# ---------------------------------------------------------------- onion normalization


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (onion("c"), f"http://{C}"),
        (f"HTTPS://{C.upper()}/forum/thread?id=4#top", f"http://{C}"),
        (C, f"http://{C}"),
        (f"  http://{C}:8080/x  ", f"http://{C}"),
        (f"http://{C}./", f"http://{C}"),
        ("http://" + "c" * 16 + ".onion/", None),
        ("http://" + "c" * 55 + ".onion/", None),
        ("http://" + "c" * 55 + "1.onion/", None),
        (f"http://user:pass@{C}/", None),
        (f"http://{C}@evil.example/", None),
        (f"javascript:alert('{C}')", None),
        (f"data:text/html,{C}", None),
        (f"ftp://{C}/", None),
        (f"http://{C} /", None),
        (f"http://{C}/a b", None),
        (f"http://{C}\t/", None),
        (f"http://{C}.evil.example/", None),
        ("https://example.com/", None),
        (f"http://{C}:99999/", None),
        (f"http://%61{C[1:]}/", None),
        ("", None),
    ],
)
def test_normalize_v3_onion_url(raw: str, expected: str | None) -> None:
    assert normalize_v3_onion_url(raw) == expected


# ---------------------------------------------------------------- query proposer


def test_proposal_schema_is_strict() -> None:
    assert PROPOSAL_SCHEMA["additionalProperties"] is False
    item = PROPOSAL_SCHEMA["properties"]["queries"]["items"]
    assert item["additionalProperties"] is False
    assert set(item["required"]) == {"query", "watch_terms_used", "rationale"}


def test_propose_queries_keeps_only_watch_term_queries_and_audits_the_run() -> None:
    reply = {
        "queries": [
            {"query": "acme.com database dump", "watch_terms_used": ["acme.com"], "rationale": "r"},
            {"query": "ACME.COM Database Dump", "watch_terms_used": ["acme.com"], "rationale": ""},
            {"query": "buy stolen cards", "watch_terms_used": ["acme.com"], "rationale": "x"},
            {"query": "ceo\x00@acme.com\x1b leak", "watch_terms_used": [], "rationale": "y"},
            {"query": "globex combo list", "watch_terms_used": ["globex"], "rationale": "z"},
        ]
    }
    stub = GeminiStub(reply=reply)
    result = propose(stub.router(llm_settings()), ["acme.com", "ceo@acme.com", "Globex"])

    assert result.source == "llm"
    assert [q.query for q in result.queries] == [
        "acme.com database dump",
        "ceo @acme.com leak",
        "globex combo list",
    ]
    assert result.queries[1].watch_terms_used == ["acme.com"]
    assert result.queries[2].watch_terms_used == ["Globex"]

    audit = result.llm_run
    assert audit is not None
    assert audit.provider.value == "gemini"
    assert audit.model == "test-model-a"
    assert audit.role.value == "scout"
    assert audit.task_type.value == "discovery"
    assert audit.status is LLMRunStatus.SUCCEEDED
    assert audit.prompt_tokens == 120
    assert audit.completion_tokens == 40
    assert audit.attempts == 1
    assert audit.error_detail is None
    assert audit.response_sha256 == hashlib.sha256(json.dumps(reply).encode()).hexdigest()
    assert len(audit.prompt_sha256) == 64
    assert audit_as_record(audit).status is LLMRunStatus.SUCCEEDED

    body = stub.bodies[0]
    assert body["generationConfig"]["temperature"] == 0.7
    assert '"additionalProperties":false' in body["systemInstruction"]["parts"][0]["text"]
    assert GEMINI_KEY not in json.dumps(body)


def test_propose_queries_falls_back_without_llm_credentials() -> None:
    terms = [f"term{i}.example" for i in range(12)]
    result = propose(LLMRouter(settings=settings_with()), terms)
    assert result.llm_run is None
    assert result.source == "fallback"
    assert len(result.queries) == 10
    assert result.queries[0].query == '"term0.example" leak OR breach'
    assert result.queries[0].watch_terms_used == ["term0.example"]


def test_propose_queries_records_failed_run_and_falls_back() -> None:
    stub = GeminiStub(status_code=503)
    result = propose(stub.router(llm_settings()), ["acme.com"])
    assert result.source == "fallback"
    assert [q.query for q in result.queries] == ['"acme.com" leak OR breach']
    audit = result.llm_run
    assert audit is not None
    assert audit.status is LLMRunStatus.FAILED
    assert audit.attempts == 1
    assert audit.response_sha256 is None
    assert audit.error_detail is not None
    assert audit.error_detail.startswith("LLMAllProvidersFailed")
    assert len(audit.error_detail) <= 2000
    assert GEMINI_KEY not in audit.error_detail
    assert audit_as_record(audit).status is LLMRunStatus.FAILED


def test_propose_queries_records_budget_exceeded_run() -> None:
    stub = GeminiStub(reply={"queries": []})
    result = propose(stub.router(llm_settings(llm_monthly_cost_cap_usd=0.0)), ["acme.com"])
    assert stub.bodies == []
    audit = result.llm_run
    assert audit is not None
    assert audit.status is LLMRunStatus.BUDGET_EXCEEDED
    assert audit.attempts == 0
    assert audit_as_record(audit).status is LLMRunStatus.BUDGET_EXCEEDED
    assert result.source == "fallback"


def test_propose_queries_falls_back_when_every_proposal_is_off_scope() -> None:
    reply = {"queries": [{"query": "unrelated market", "watch_terms_used": [], "rationale": ""}]}
    result = propose(GeminiStub(reply=reply).router(llm_settings()), ["acme.com"])
    assert result.source == "fallback"
    assert result.llm_run is not None
    assert result.llm_run.status is LLMRunStatus.SUCCEEDED
    assert [q.query for q in result.queries] == ['"acme.com" leak OR breach']


def test_validate_queries_caps_length_dedups_and_limits() -> None:
    long_query = ProposedQuery.model_construct(
        query="acme " + "x" * 2000, watch_terms_used=[], rationale=""
    )
    accepted = validate_queries(
        [
            long_query,
            ProposedQuery(query="acme  leak", rationale=""),
            ProposedQuery(query="ACME leak", rationale=""),
            ProposedQuery(query="acme forum", rationale=""),
        ],
        ["acme"],
        max_queries=2,
    )
    assert len(accepted[0].query) == 1024
    assert [q.query for q in accepted[1:]] == ["acme leak"]
    assert len(accepted) == 2
    assert fallback_queries([]) == []
    assert validate_queries([ProposedQuery(query="acme")], [], max_queries=5) == []


def test_propose_queries_without_terms_makes_no_call() -> None:
    stub = GeminiStub()
    result = propose(stub.router(llm_settings()), ["  ", "\x00"])
    assert result.queries == []
    assert result.llm_run is None
    assert stub.bodies == []


# ---------------------------------------------------------------- ahmia

AHMIA_HTML = f"""
<html><body><ol>
<li class="result"><h4><a href="/search/redirect?search_term=acme&amp;redirect_url=http://{C}/dump">
Acme dump</a></h4><p>acme.com customer table password=hunter2</p><cite>{C}</cite></li>
<li class="result"><h4><a href="http://{D}/">Mirror</a></h4><p>acme mirror</p></li>
<li class="result"><a href="http://{C}/other">dup</a><p>second acme snippet</p></li>
<li class="result"><a href="http://{"v" * 16}.onion/">v2</a></li>
<li class="result"><a href="https://example.com/">clearnet</a></li>
<li class="result"><a href="javascript:alert('{E}')">js</a></li>
<li class="result"><a href="http://user:pw@{F}/">creds</a></li>
<li class="result"><a href="/search/redirect?redirect_url=https://example.org/">wrapped</a></li>
</ol></body></html>
"""


def test_parse_ahmia_results_extracts_v3_links_and_redacts_snippets() -> None:
    results = parse_ahmia_results(AHMIA_HTML, "acme leak", now=NOW)
    assert [r.canonical_url_or_handle for r in results] == [f"http://{C}", f"http://{D}"]
    first = results[0]
    assert first.discovered_via == "query"
    assert first.discovery_query == "acme leak"
    assert first.network_tier is NetworkTier.TOR_ONION
    assert first.observed_at is None
    assert len(first.sample_texts) == 2
    assert "hunter2" not in " ".join(first.sample_texts)
    assert "[REDACTED]" in first.sample_texts[0]
    assert parse_ahmia_results(AHMIA_HTML, "q", max_results=1)[0].canonical_url_or_handle == (
        f"http://{C}"
    )
    assert len(parse_ahmia_results(AHMIA_HTML, "q", max_results=1)) == 1


def test_parse_ahmia_results_dates_a_result_only_by_what_ahmia_shows() -> None:
    html = f"""
    <li><a href="http://{C}/">c</a><span class="lastSeen" data-timestamp="garbage">x</span>
      <time datetime="2026-10-30T00:00:00Z">seen</time></li>
    <li><a href="http://{D}/">d</a><span class="lastSeen">2026-10-29</span></li>
    <li><a href="http://{E}/">e</a><span class="lastSeen">not a date</span></li>
    <li><a href="http://{F}/">f</a><time datetime="2099-01-01">forged</time></li>
    """
    found = by_url(parse_ahmia_results(html, "acme", now=NOW))
    assert found[f"http://{C}"].observed_at == datetime(2026, 10, 30, tzinfo=UTC)
    assert found[f"http://{D}"].observed_at == datetime(2026, 10, 29, tzinfo=UTC)
    assert found[f"http://{E}"].observed_at is None
    assert found[f"http://{F}"].observed_at is None


def ahmia_client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def test_ahmia_searcher_sends_query_and_never_follows_redirects() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.params["q"] == "moved":
            return httpx.Response(302, headers={"location": f"http://{C}/"})
        return httpx.Response(200, text=AHMIA_HTML)

    async def run() -> tuple[list[DiscoveredCandidate], list[DiscoveredCandidate]]:
        async with ahmia_client(handler) as client:
            searcher = AhmiaSearcher(client, max_results=5)
            return await searcher.search("acme leak"), await searcher.search("moved")

    found, moved = asyncio.run(run())
    assert len(found) == 2
    assert moved == []
    assert [str(r.url.copy_with(query=None)) for r in seen] == ["https://ahmia.fi/search/"] * 2
    assert seen[0].url.params["q"] == "acme leak"


def test_ahmia_searcher_caps_the_body() -> None:
    padding = "x" * 524_288
    early = f'<a href="http://{C}/">a</a>'
    late = f'<a href="http://{D}/">b</a>'

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=early + padding + late)

    async def run() -> list[DiscoveredCandidate]:
        async with ahmia_client(handler) as client:
            return await AhmiaSearcher(client).search("acme")

    assert [r.canonical_url_or_handle for r in asyncio.run(run())] == [f"http://{C}"]


# ---------------------------------------------------------------- link graph


def page(
    *links: str, text: str = "", head: str = "", headers: dict[str, str] | None = None
) -> httpx.Response:
    anchors = "".join(f'<a href="{link}">l</a>' for link in links)
    return httpx.Response(
        200,
        headers={"content-type": "text/html; charset=utf-8", **(headers or {})},
        content=f"<html><head>{head}</head><body><p>{text}</p>{anchors}</body></html>".encode(),
    )


@dataclass
class FakeFetcher:
    pages: dict[str, httpx.Response]
    calls: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    closed: bool = False

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        self.calls.append((url, kwargs))
        response = self.pages.get(url)
        if response is None:
            return httpx.Response(404)
        return response

    async def aclose(self) -> None:
        self.closed = True


def crawl(
    pages: dict[str, httpx.Response], seeds: list[tuple[str, str]], **kwargs: Any
) -> tuple[list[DiscoveredCandidate], FakeFetcher, list[str]]:
    fetcher = FakeFetcher(pages)
    sources: list[str] = []

    def factory(source_id: str) -> FakeFetcher:
        sources.append(source_id)
        return fetcher

    crawler = LinkGraphCrawler(factory, clock=lambda: NOW, **kwargs)
    return asyncio.run(crawler.crawl(seeds)), fetcher, sources


def by_url(candidates: list[DiscoveredCandidate]) -> dict[str, DiscoveredCandidate]:
    return {c.canonical_url_or_handle: c for c in candidates}


def fetched_hosts(fetcher: FakeFetcher) -> set[str]:
    return {url.split("/")[2] for url, _ in fetcher.calls}


def test_link_graph_stops_at_max_depth_on_the_seed_host() -> None:
    pages = {
        onion("s"): page(onion("s", "/1"), onion("c")),
        onion("s", "/1"): page(onion("s", "/2"), onion("d")),
        onion("s", "/2"): page(onion("s", "/3"), onion("e")),
        onion("s", "/3"): page(onion("f")),
    }
    found, fetcher, _ = crawl(pages, [("src-1", onion("s"))], max_depth=2)
    assert [url for url, _ in fetcher.calls] == [onion("s"), onion("s", "/1"), onion("s", "/2")]
    assert set(by_url(found)) == {f"http://{C}", f"http://{D}", f"http://{E}"}
    assert fetched_hosts(fetcher) == {SEED}
    assert fetcher.closed
    assert MAX_LINK_GRAPH_DEPTH == 2
    for bad in (0, 3):
        with pytest.raises(ValueError, match="max_depth"):
            LinkGraphCrawler(lambda _: fetcher, max_depth=bad)


def test_link_graph_records_unapproved_hosts_without_fetching_them() -> None:
    pages = {
        onion("s"): page(onion("c"), onion("d"), onion("d", "/again"), onion("s", "/self")),
        onion("s", "/self"): page(onion("d"), text="acme.com dump token=abc123secret"),
        onion("c"): page(onion("e")),
        onion("d"): page(onion("e")),
    }
    found, fetcher, sources = crawl(pages, [("src-1", onion("s"))], max_depth=2)
    graph = by_url(found)
    assert set(graph) == {f"http://{C}", f"http://{D}"}
    assert [url for url, _ in fetcher.calls] == [onion("s"), onion("s", "/self")]
    assert graph[f"http://{C}"].in_degree == 1
    assert graph[f"http://{D}"].in_degree == 2
    assert graph[f"http://{D}"].discovered_via == "link_graph"
    assert graph[f"http://{D}"].reasoning.startswith("Linked from 2 crawled onion page(s)")
    samples = " ".join(graph[f"http://{D}"].sample_texts)
    assert "acme.com dump" in samples
    assert "abc123secret" not in samples
    assert sources == ["src-1"]


def test_link_graph_never_fetches_clearnet() -> None:
    pages = {
        onion("s"): page("https://example.com/", "http://10.0.0.1/", onion("c"), "/relative"),
        onion("s", "/relative"): page("//example.org/x"),
    }
    found, fetcher, sources = crawl(
        pages, [("clear", "https://example.com/"), ("src-1", onion("s"))], max_depth=2
    )
    fetched = [url for url, _ in fetcher.calls]
    assert fetched == [onion("s"), onion("s", "/relative")]
    assert sources == ["src-1"]
    assert set(by_url(found)) == {f"http://{C}"}


def test_link_graph_follows_redirects_only_within_the_seed_host() -> None:
    def redirect(location: str) -> httpx.Response:
        return httpx.Response(302, headers={"location": location})

    pages = {
        onion("s"): redirect("/home"),
        onion("s", "/home"): page(onion("s", "/c"), onion("s", "/d"), onion("s", "/e"), onion("c")),
        onion("s", "/c"): redirect(onion("f")),
        onion("s", "/d"): redirect("https://example.com/"),
        onion("s", "/e"): redirect("/loop"),
        onion("s", "/loop"): redirect("/loop"),
    }
    found, fetcher, _ = crawl(pages, [("src-1", onion("s"))], max_depth=2)
    fetched = [url for url, _ in fetcher.calls]
    assert fetched_hosts(fetcher) == {SEED}
    assert fetched.count(onion("s", "/loop")) == 5
    assert all(kwargs == {"follow_redirects": False} for _, kwargs in fetcher.calls)
    assert set(by_url(found)) == {f"http://{C}"}


def test_link_graph_caps_pages_and_body_bytes() -> None:
    many = [onion("s", f"/p{i}") for i in range(10)]
    pages = {onion("s"): page(*many)}
    _, fetcher, _ = crawl(pages, [("src-1", onion("s"))], max_pages_per_seed=3)
    assert len(fetcher.calls) == 3

    big = httpx.Response(
        200,
        headers={"content-type": "text/html"},
        content=(
            f'<a href="{onion("c")}">a</a>' + "x" * 524_288 + f'<a href="{onion("d")}">b</a>'
        ).encode(),
    )
    found, _, _ = crawl({onion("s"): big}, [("src-1", onion("s"))])
    assert set(by_url(found)) == {f"http://{C}"}


def test_link_graph_skips_non_html_and_transport_errors() -> None:
    class Failing(FakeFetcher):
        async def get(self, url: str, **kwargs: Any) -> httpx.Response:
            if url == onion("s", "/broken"):
                self.calls.append((url, kwargs))
                raise httpx.ConnectError("boom")
            return await super().get(url, **kwargs)

    fetcher = Failing(
        {
            onion("s"): page(onion("s", "/broken"), onion("s", "/pdf"), onion("c")),
            onion("s", "/pdf"): httpx.Response(
                200, headers={"content-type": "application/pdf"}, content=b"%PDF"
            ),
        }
    )
    crawler = LinkGraphCrawler(lambda _: fetcher, clock=lambda: NOW)
    found = asyncio.run(crawler.crawl([("src-1", onion("s"))]))
    assert [url for url, _ in fetcher.calls] == [
        onion("s"),
        onion("s", "/broken"),
        onion("s", "/pdf"),
    ]
    assert set(by_url(found)) == {f"http://{C}"}
    assert all(c.sample_texts for c in found)


def test_link_graph_observed_at_is_the_linking_pages_post_time() -> None:
    posted = NOW - timedelta(days=3)
    newer = NOW - timedelta(days=1)
    pages = {
        onion("s"): page(
            onion("s", "/old"),
            onion("s", "/new"),
            onion("s", "/header"),
            onion("e"),
        ),
        onion("s", "/old"): page(
            onion("c"),
            head=f'<meta property="article:published_time" content="{posted.isoformat()}">',
        ),
        onion("s", "/new"): page(onion("c"), text=f'<time datetime="{newer.isoformat()}">x</time>'),
        onion("s", "/header"): page(
            onion("d"), headers={"last-modified": "Mon, 30 Oct 2026 08:00:00 GMT"}
        ),
    }
    found, _, _ = crawl(pages, [("src-1", onion("s"))])
    graph = by_url(found)
    assert graph[f"http://{C}"].observed_at == newer
    assert graph[f"http://{D}"].observed_at == datetime(2026, 10, 30, 8, 0, tzinfo=UTC)
    assert graph[f"http://{E}"].observed_at is None


def test_extract_post_timestamp_reads_page_dates_and_ignores_garbage() -> None:
    def ts(html: str, **kwargs: Any) -> datetime | None:
        return _extract_post_timestamp(html, now=NOW, **kwargs)

    assert ts("<p>no date</p>") is None
    assert ts('<time datetime="2026-10-31T10:00:00Z">x</time>') == datetime(
        2026, 10, 31, 10, 0, tzinfo=UTC
    )
    assert ts('<time datetime="2026-10-31T12:00:00+02:00">x</time>') == datetime(
        2026, 10, 31, 10, 0, tzinfo=UTC
    )
    assert ts('<meta name="pubdate" content="2026-10-20">') == datetime(2026, 10, 20, tzinfo=UTC)
    assert ts('<meta property="og:updated_time" content="2026-10-21T00:00:00">') == datetime(
        2026, 10, 21, tzinfo=UTC
    )
    assert ts('<span class="lastSeen" data-timestamp="1792000000">x</span>') == datetime(
        2026, 10, 14, 17, 46, 40, tzinfo=UTC
    )
    assert ts('<span class="lastSeen">2026-10-25</span>') == datetime(2026, 10, 25, tzinfo=UTC)
    assert (
        ts('<time datetime="yesterday">x</time><meta name="pubdate" content="99999-1-1">') is None
    )
    assert ts('<time datetime="2099-01-01T00:00:00Z">x</time>') is None
    assert ts("<p></p>", last_modified="Sat, 31 Oct 2026 09:30:00 GMT") == datetime(
        2026, 10, 31, 9, 30, tzinfo=UTC
    )
    assert ts("<p></p>", last_modified="not a date") is None
    assert ts("<p></p>", last_modified="Fri, 01 Jan 2100 00:00:00 GMT") is None
    assert ts(
        '<time datetime="2026-10-01T00:00:00Z">x</time>',
        last_modified="Sat, 31 Oct 2026 09:30:00 GMT",
    ) == datetime(2026, 10, 1, tzinfo=UTC)


# ---------------------------------------------------------------- scorer


def test_score_candidate_weights_and_half_life() -> None:
    score = score_candidate(
        ["acme.com leaked", "nothing here"],
        ["ACME.com"],
        NOW - timedelta(days=14),
        2,
        4,
        now=NOW,
    )
    assert score.watch_term_hit_rate == 0.5
    assert math.isclose(score.freshness_score, 0.5)
    assert score.link_centrality_score == 0.5
    assert score.composite_score == 0.5
    assert candidate_status_for_score(score.composite_score) is CandidateStatus.PENDING_REVIEW


def test_score_candidate_edges() -> None:
    empty = score_candidate([], ["acme"], None, 0, 0, now=NOW)
    assert empty == ScoreBreakdown(0.0, 0.0, 0.0, 0.0)
    assert score_candidate(["acme"], [], NOW, 0, 0, now=NOW).watch_term_hit_rate == 0.0
    assert score_candidate(["", " ", "acme"], ["acme"], None, 0, 0).watch_term_hit_rate == 1.0
    future = score_candidate([], [], NOW + timedelta(days=3), 0, 0, now=NOW)
    assert future.freshness_score == 1.0
    seven = score_candidate([], [], NOW - timedelta(days=14), 0, 0, half_life_days=7, now=NOW)
    assert math.isclose(seven.freshness_score, 0.25)
    naive = score_candidate([], [], datetime(2026, 11, 1, 12, 0), 0, 0, now=NOW)
    assert naive.freshness_score == 1.0
    assert score_candidate([], [], None, 9, 3, now=NOW).link_centrality_score == 1.0
    assert score_candidate([], [], None, 1, 0, now=NOW).link_centrality_score == 1.0
    assert score_candidate([], [], None, -2, 3, now=NOW).link_centrality_score == 0.0
    full = score_candidate(["acme"], ["acme"], NOW, 5, 5, now=NOW)
    assert full.composite_score == 1.0
    third = score_candidate([], [], None, 1, 3, now=NOW)
    assert third.composite_score == 0.0833


def test_score_candidate_zero_hits_never_reach_the_threshold() -> None:
    undated = score_candidate(["nothing"], ["acme"], None, 9, 9, now=NOW)
    assert undated.freshness_score == 0.0
    assert undated.composite_score == 0.25
    assert candidate_status_for_score(undated.composite_score) is CandidateStatus.DISCOVERED

    one_second_old = score_candidate(
        ["nothing"], ["acme"], NOW - timedelta(seconds=1), 9, 9, now=NOW
    )
    assert one_second_old.freshness_score < 1.0
    assert one_second_old.composite_score == 0.4999
    assert candidate_status_for_score(one_second_old.composite_score) is CandidateStatus.DISCOVERED
    assert score_candidate(["x"], ["x"], None, 0, 0, now=NOW).composite_score == 0.5
    noisy = score_candidate(["acme", "a", "b", "c", "d"], ["acme"], None, 29, 50, now=NOW)
    assert noisy.composite_score == 0.245


def test_candidate_status_threshold_and_no_auto_scrape() -> None:
    assert ADMISSION_THRESHOLD == 0.5
    assert candidate_status_for_score(0.4999) is CandidateStatus.DISCOVERED
    assert candidate_status_for_score(0.5) is CandidateStatus.PENDING_REVIEW
    assert candidate_status_for_score(1.0) is CandidateStatus.PENDING_REVIEW
    scored = ScoredCandidate(
        candidate=onion_candidate("c"),
        score=ScoreBreakdown(1.0, 1.0, 1.0, 1.0),
        status=CandidateStatus.PENDING_REVIEW,
    )
    assert scored.auto_scrape_eligible is False


# ---------------------------------------------------------------- merge


def onion_candidate(ch: str, **overrides: Any) -> DiscoveredCandidate:
    values: dict[str, Any] = {
        "canonical_url_or_handle": f"http://{host(ch)}",
        "source_type": SourceType.LEAK_FORUM,
        "network_tier": NetworkTier.TOR_ONION,
        "discovered_via": "link_graph",
        "discovery_query": None,
        "reasoning": "linked",
        "observed_at": NOW,
    }
    values.update(overrides)
    return DiscoveredCandidate(**values)


def test_merge_candidates_accumulates_in_degree_and_samples() -> None:
    merged = merge_candidates(
        [
            onion_candidate(
                "c",
                discovered_via="query",
                discovery_query="acme",
                reasoning="ahmia",
                sample_texts=["a"],
            ),
            onion_candidate(
                "c", in_degree=2, sample_texts=["a", "b"], observed_at=NOW + timedelta(days=1)
            ),
            onion_candidate("d", in_degree=1),
        ]
    )
    assert [m.canonical_url_or_handle for m in merged] == [f"http://{C}", f"http://{D}"]
    first = merged[0]
    assert first.discovered_via == "query"
    assert first.discovery_query == "acme"
    assert first.in_degree == 2
    assert first.sample_texts == ["a", "b"]
    assert first.observed_at == NOW + timedelta(days=1)
    assert first.reasoning == "ahmia; linked"


def test_merge_candidates_keeps_the_newest_real_post_time_or_none() -> None:
    merged = merge_candidates(
        [
            onion_candidate("c", observed_at=None),
            onion_candidate("c", observed_at=NOW - timedelta(days=2)),
            onion_candidate("c", observed_at=None),
            onion_candidate("d", observed_at=None),
            onion_candidate("d", observed_at=None),
        ]
    )
    assert [m.observed_at for m in merged] == [NOW - timedelta(days=2), None]


def test_seed_candidates_carry_no_observed_at() -> None:
    seeds = seed_candidates(all_seeds())
    assert seeds
    assert all(c.observed_at is None for c in seeds)
    assert all(c.discovered_via == "seed" for c in seeds)


# ---------------------------------------------------------------- store


def scored_for(
    candidate: DiscoveredCandidate, composite: float, run_id: str | None = None
) -> ScoredCandidate:
    return ScoredCandidate(
        candidate=candidate,
        score=ScoreBreakdown(composite, composite, composite, composite),
        status=candidate_status_for_score(composite),
        llm_run_id=run_id,
    )


def test_in_memory_store_upserts_and_never_overwrites_reviewed_candidates() -> None:
    store = InMemoryScoutStore()

    async def run() -> None:
        first = await store.upsert_candidate(TENANT, scored_for(onion_candidate("c"), 0.2))
        stored = store.candidates[(TENANT, f"http://{C}")]
        assert stored.status is CandidateStatus.DISCOVERED
        assert stored.row.tor_circuit_isolation_required is True
        assert stored.row.auto_scrape_eligible is False
        assert stored.row.admission_threshold == 0.5

        assert await store.upsert_candidate(TENANT, scored_for(onion_candidate("c"), 0.9)) == first
        assert stored.status is CandidateStatus.PENDING_REVIEW
        await store.upsert_candidate(TENANT, scored_for(onion_candidate("c"), 0.1))
        assert stored.status is CandidateStatus.PENDING_REVIEW
        assert stored.row.composite_score == 0.1

        for decided in (
            CandidateStatus.APPROVED,
            CandidateStatus.REJECTED,
            CandidateStatus.QUARANTINED,
        ):
            stored.status = decided
            stored.auto_scrape_eligible = decided is CandidateStatus.APPROVED
            before = stored.row
            again = await store.upsert_candidate(TENANT, scored_for(onion_candidate("c"), 0.3))
            assert again == first
            assert stored.status is decided
            assert stored.row is before
            assert stored.auto_scrape_eligible is (decided is CandidateStatus.APPROVED)

        clear = DiscoveredCandidate(
            canonical_url_or_handle="https://pastebin.com",
            source_type=SourceType.PASTE_SITE,
            network_tier=NetworkTier.CLEARNET,
            discovered_via="seed",
            discovery_query=None,
            reasoning="seed",
        )
        await store.upsert_candidate(TENANT, scored_for(clear, 0.1))
        clear_row = store.candidates[(TENANT, "https://pastebin.com")].row
        assert clear_row.tor_circuit_isolation_required is False

        with pytest.raises(ValueError, match="discovery_query"):
            await store.upsert_candidate(
                TENANT, scored_for(onion_candidate("d", discovered_via="query"), 0.1)
            )
        with pytest.raises(ValueError, match="llm run"):
            await store.upsert_candidate(
                TENANT, scored_for(onion_candidate("e"), 0.1, run_id=TENANT)
            )

    asyncio.run(run())


@dataclass
class FakeConnection:
    rows: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    fetchrow_results: list[dict[str, Any] | None] = field(default_factory=list)
    calls: list[tuple[str, tuple[Any, ...]]] = field(default_factory=list)
    closed: bool = False

    async def fetch(self, sql: str, *args: Any) -> list[dict[str, Any]]:
        self.calls.append((sql, args))
        table = "watchlist" if "FROM watchlist" in sql else "sources"
        return self.rows.get(table, [])

    async def fetchrow(self, sql: str, *args: Any) -> dict[str, Any] | None:
        self.calls.append((sql, args))
        return self.fetchrow_results.pop(0)

    async def close(self) -> None:
        self.closed = True


def test_postgres_store_sql_and_conflict_handling() -> None:
    conn = FakeConnection(
        rows={
            "watchlist": [{"normalized_value": "acme.com"}],
            "sources": [{"id": "src-1", "canonical_url_or_handle": onion("s")}],
        },
        fetchrow_results=[
            {"id": "run-1"},
            {"id": "cand-1"},
            None,
            {"id": "cand-2"},
        ],
    )
    dsns: list[str] = []

    async def connect(dsn: str) -> FakeConnection:
        dsns.append(dsn)
        return conn

    store = PostgresScoutStore("postgresql+asyncpg://u:p@db:5432/sf", connect=connect)
    audit = LLMRunAudit(
        role=Role.SCOUT,
        task_type=LLMTaskType.DISCOVERY,
        provider=LLMProvider.GEMINI,
        model="test-model-a",
        effort=Effort.MEDIUM,
        prompt_sha256="a" * 64,
        response_sha256=None,
        prompt_tokens=0,
        completion_tokens=0,
        estimated_cost_usd=0.0,
        latency_ms=0.0,
        attempts=1,
        fallback_depth=0,
        status=LLMRunStatus.FAILED,
        error_detail="boom\x00 password=hunter2",
    )

    async def run() -> None:
        assert await store.load_watch_terms(TENANT) == ["acme.com"]
        assert await store.load_approved_onion_sources(TENANT) == [("src-1", onion("s"))]
        assert await store.record_llm_run(TENANT, audit) == "run-1"
        query_candidate = onion_candidate("c", discovered_via="query", discovery_query="acme")
        assert await store.upsert_candidate(TENANT, scored_for(query_candidate, 0.7)) == "cand-1"
        assert await store.upsert_candidate(TENANT, scored_for(onion_candidate("d"), 0.1)) == (
            "cand-2"
        )
        with pytest.raises(ValueError, match="tenant_id"):
            await store.load_watch_terms("default")
        await store.close()

    asyncio.run(run())
    assert dsns == ["postgresql://u:p@db:5432/sf"]
    assert conn.closed

    watch_sql, _ = conn.calls[0]
    assert "FROM watchlist" in watch_sql
    assert "enabled" in watch_sql
    assert "network_tier = 'tor_onion'" in conn.calls[1][0]

    run_sql, run_args = conn.calls[2]
    assert "INSERT INTO llm_runs" in run_sql
    assert run_args[1:6] == ("scout", "discovery", "gemini", "test-model-a", "medium")
    assert run_args[-2] == "failed"
    assert run_args[-1] == "boom password=[REDACTED]"

    upsert_sql, upsert_args = conn.calls[3]
    assert "0.5, FALSE" in upsert_sql
    assert "auto_scrape_eligible =" not in upsert_sql
    assert "WHERE source_candidates.status IN ('discovered', 'pending_review')" in upsert_sql
    assert upsert_args[3] == f"http://{C}"
    assert upsert_args[5] == "acme"
    assert upsert_args[11] == "pending_review"
    assert upsert_args[12] is True
    assert upsert_args[13] == "[]"
    assert "SELECT id::text AS id" in conn.calls[5][0]
    assert conn.calls[5][1][1] == f"http://{D}"


# ---------------------------------------------------------------- celery task


@pytest.fixture
def eager() -> Any:
    previous = (app.conf.task_always_eager, app.conf.task_eager_propagates)
    app.conf.task_always_eager = True
    app.conf.task_eager_propagates = True
    yield app
    app.conf.task_always_eager, app.conf.task_eager_propagates = previous


@dataclass
class TaskHarness:
    store: InMemoryScoutStore
    fetcher: FakeFetcher
    ahmia_queries: list[str]
    stub: GeminiStub


def install(
    monkeypatch: pytest.MonkeyPatch,
    settings: SharedSettings,
    *,
    watch_terms: list[str],
    reply: dict[str, Any] | None = None,
) -> TaskHarness:
    store = InMemoryScoutStore(
        watch_terms={TENANT: watch_terms}, onion_sources={TENANT: [("src-1", onion("s"))]}
    )
    fetcher = FakeFetcher(
        {
            onion("s"): page(
                onion("c"), onion("d"), onion("s", "/forum"), text="acme.com employee dump"
            ),
            onion("s", "/forum"): page(onion("c"), onion("e"), text="general chatter"),
            onion("d"): page(onion("f"), text="never fetched"),
        }
    )
    queries: list[str] = []

    def ahmia(request: httpx.Request) -> httpx.Response:
        queries.append(request.url.params["q"])
        return httpx.Response(
            200,
            text=f'<li><a href="/search/redirect?redirect_url=http://{C}/">x</a>'
            "<p>acme.com database</p></li>",
        )

    stub = GeminiStub(reply=reply)
    monkeypatch.setattr(tasks, "get_settings", lambda: settings)
    monkeypatch.setattr(tasks, "build_scout_store", lambda _: store)
    monkeypatch.setattr(tasks, "build_router", stub.router)
    monkeypatch.setattr(tasks, "build_ahmia_client", lambda _: ahmia_client(ahmia))
    monkeypatch.setattr(tasks, "build_scout_tor_fetcher", lambda _s, _id: fetcher)
    return TaskHarness(store, fetcher, queries, stub)


def test_scout_discover_end_to_end(monkeypatch: pytest.MonkeyPatch, eager: Any) -> None:
    reply = {
        "queries": [
            {"query": "acme.com dump", "watch_terms_used": ["acme.com"], "rationale": "r"},
            {"query": "unrelated", "watch_terms_used": ["acme.com"], "rationale": "r"},
        ]
    }
    h = install(monkeypatch, llm_settings(), watch_terms=["acme.com"], reply=reply)
    approved = scored_for(onion_candidate("d"), 0.9)
    asyncio.run(h.store.upsert_candidate(TENANT, approved))
    h.store.candidates[(TENANT, f"http://{D}")].status = CandidateStatus.APPROVED

    summary = tasks.scout_discover.delay(TENANT).get()

    assert json.loads(json.dumps(summary)) == summary
    assert summary["status"] == "completed"
    assert summary["tenant_id"] == TENANT
    assert summary["queries_proposed"] == 1
    assert summary["query_source"] == "llm"
    assert h.ahmia_queries == ["acme.com dump"]
    assert summary["candidates_discovered"] == 3
    assert summary["candidates_upserted"] == 3
    run_id = summary["llm_run_id"]
    assert run_id in h.store.llm_runs
    assert h.store.llm_runs[run_id][1].status == "succeeded"

    rows = {url: c for (_, url), c in h.store.candidates.items()}
    c_row, e_row = rows[f"http://{C}"], rows[f"http://{E}"]
    assert c_row.row.discovered_via == "query"
    assert c_row.row.llm_run_id == run_id
    assert c_row.status is CandidateStatus.PENDING_REVIEW
    assert e_row.row.discovered_via == "link_graph"
    assert e_row.row.llm_run_id is None
    assert e_row.status is CandidateStatus.DISCOVERED
    assert rows[f"http://{D}"].status is CandidateStatus.APPROVED
    assert all(not c.row.auto_scrape_eligible for c in rows.values())
    assert f"http://{SEED}" not in rows
    assert summary["candidates_skipped"] == 0
    assert [url for url, _ in h.fetcher.calls] == [onion("s"), onion("s", "/forum")]
    assert f"http://{F}" not in rows
    assert h.store.closed


def test_scout_discover_skips_a_malformed_candidate_and_upserts_the_rest(
    monkeypatch: pytest.MonkeyPatch, eager: Any
) -> None:
    h = install(monkeypatch, llm_settings(), watch_terms=["acme.com"], reply=None)
    original = InMemoryScoutStore.upsert_candidate
    attempted: list[str] = []

    async def flaky(self: InMemoryScoutStore, tenant_id: str, candidate: ScoredCandidate) -> Any:
        url = candidate.candidate.canonical_url_or_handle
        attempted.append(url)
        if url == f"http://{C}":
            raise ValueError("malformed candidate")
        return await original(self, tenant_id, candidate)

    monkeypatch.setattr(InMemoryScoutStore, "upsert_candidate", flaky)
    summary = tasks.scout_discover.delay(TENANT).get()

    assert summary["status"] == "completed"
    assert summary["candidates_discovered"] == 3
    assert summary["candidates_skipped"] == 1
    assert summary["candidates_upserted"] == 2
    assert len(attempted) == 3
    urls = {url for (_, url) in h.store.candidates}
    assert urls == {f"http://{D}", f"http://{E}"}


def test_scout_discover_without_llm_uses_fallback_queries(
    monkeypatch: pytest.MonkeyPatch, eager: Any
) -> None:
    h = install(monkeypatch, settings_with(), watch_terms=["acme.com"])
    summary = tasks.scout_discover.delay(TENANT, max_candidates=1).get()
    assert summary["query_source"] == "fallback"
    assert summary["llm_run_id"] is None
    assert h.ahmia_queries == ['"acme.com" leak OR breach']
    assert summary["candidates_upserted"] == 1
    assert h.store.llm_runs == {}
    assert h.stub.bodies == []


def test_scout_discover_without_watch_terms(monkeypatch: pytest.MonkeyPatch, eager: Any) -> None:
    h = install(monkeypatch, settings_with(), watch_terms=[])
    summary = tasks.scout_discover.delay(TENANT).get()
    assert summary["status"] == "no_watch_terms"
    assert summary["candidates_upserted"] == 0
    assert h.store.candidates == {}
    assert h.fetcher.calls == []

    seeded = tasks.scout_discover.delay(TENANT, include_seeds=True).get()
    assert seeded["status"] == "completed"
    assert seeded["queries_proposed"] == 0
    assert seeded["candidates_upserted"] == len(all_seeds())
    assert all(c.status is CandidateStatus.DISCOVERED for c in h.store.candidates.values())
    assert h.ahmia_queries == []


def test_scout_discover_rejects_bad_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    install(monkeypatch, settings_with(), watch_terms=["acme.com"])
    for bad in (0, 201, True):
        with pytest.raises(ValueError, match="max_candidates"):
            tasks.scout_discover(TENANT, max_candidates=bad)


def test_scout_task_is_registered() -> None:
    app.loader.import_default_modules()
    assert "sentinelforge.scout_discover" in app.tasks
