from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from sentinelforge_shared import (
    InMemorySpendLedger,
    LLMAllProvidersFailed,
    LLMBudgetExceeded,
    LLMProviderUnavailable,
    LLMRequest,
    LLMRequestRejected,
    LLMRouter,
    LLMSchemaValidationError,
    ProviderPricing,
    SharedSettings,
)
from sentinelforge_shared.llm_router import ANTHROPIC_API_VERSION
from sentinelforge_shared.schemas import DETERMINISTIC_SEED, LLMProvider

NVIDIA_KEY = "nvapi-test-DO-NOT-LEAK"
ANTHROPIC_KEY = "sk-ant-test-DO-NOT-LEAK"
GEMINI_KEY = "gm-test-DO-NOT-LEAK"

FINDING_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["email", "confidence"],
    "additionalProperties": False,
    "properties": {
        "email": {"type": "string"},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
    },
}

Handler = Callable[[httpx.Request], httpx.Response]


@dataclass
class Recorder:
    """Answers each request from a per-host queue of handlers and keeps every request."""

    routes: dict[str, list[Handler]]
    requests: list[httpx.Request] = field(default_factory=list)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        queue = self.routes.get(request.url.host)
        if not queue:
            raise AssertionError(f"unexpected request to {request.url}")
        handler = queue.pop(0) if len(queue) > 1 else queue[0]
        return handler(request)

    def hosts(self) -> list[str]:
        return [r.url.host for r in self.requests]


def nim_ok(content: str, prompt: int = 11, completion: int = 7) -> Handler:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "id": "cmpl-1",
                "choices": [
                    {
                        "index": 0,
                        "finish_reason": "stop",
                        "message": {"role": "assistant", "content": content},
                    }
                ],
                "usage": {"prompt_tokens": prompt, "completion_tokens": completion},
            },
        )

    return handler


def anthropic_ok(text: str) -> Handler:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "type": "message",
                "content": [{"type": "text", "text": text}],
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 20, "output_tokens": 5},
            },
        )

    return handler


def gemini_ok(text: str) -> Handler:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {"role": "model", "parts": [{"text": text}]},
                        "finishReason": "STOP",
                    }
                ],
                "usageMetadata": {"promptTokenCount": 9, "candidatesTokenCount": 4},
            },
        )

    return handler


def status(code: int, body: str = "upstream says no", **headers: str) -> Handler:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(code, text=body, headers=headers)

    return handler


def raise_timeout(request: httpx.Request) -> httpx.Response:
    raise httpx.ReadTimeout("timed out", request=request)


@pytest.fixture
def settings(make_settings: Callable[..., SharedSettings]) -> SharedSettings:
    return make_settings(
        anthropic_api_key=ANTHROPIC_KEY,
        nvidia_api_key=NVIDIA_KEY,
        gemini_api_key=GEMINI_KEY,
        llm_reviewer_provider="anthropic",
        llm_reviewer_model="test-model-a",
        llm_reviewer_effort="high",
        llm_corpus_analyst_provider="nvidia",
        llm_corpus_analyst_model="test-model-b",
        llm_scout_provider="gemini",
        llm_scout_model="test-model-c",
        llm_fallback_anthropic_model="test-model-d",
        llm_fallback_nvidia_model="test-model-e",
        llm_fallback_gemini_model="test-model-f",
    )


@dataclass
class Harness:
    recorder: Recorder
    router: LLMRouter
    sleeps: list[float]


@pytest.fixture
async def harness(settings: SharedSettings) -> AsyncIterator[Callable[..., Harness]]:
    clients: list[httpx.AsyncClient] = []

    def build(routes: dict[str, list[Handler]], **router_kwargs: Any) -> Harness:
        recorder = Recorder(routes)
        client = httpx.AsyncClient(transport=httpx.MockTransport(recorder))
        clients.append(client)
        sleeps: list[float] = []

        async def fake_sleep(seconds: float) -> None:
            sleeps.append(seconds)

        router_kwargs.setdefault("settings", settings)
        router = LLMRouter(client=client, sleep=fake_sleep, **router_kwargs)
        return Harness(recorder, router, sleeps)

    yield build
    for client in clients:
        await client.aclose()


def request(role: str = "corpus_analyst", **overrides: Any) -> LLMRequest:
    values: dict[str, Any] = {
        "task_type": "extraction",
        "role": role,
        "messages": [
            {"role": "system", "content": "You extract breach findings."},
            {"role": "user", "content": "alice.tester@example.com appears in the dump"},
        ],
        "max_tokens": 256,
    }
    values.update(overrides)
    return LLMRequest.model_validate(values)


NIM = "integrate.api.nvidia.com"
ANTHROPIC = "api.anthropic.com"
GEMINI = "generativelanguage.googleapis.com"


# ---------------------------------------------------------------- adapters


async def test_nvidia_nim_request_shape_and_auth(harness: Callable[..., Harness]) -> None:
    h = harness({NIM: [nim_ok("hello")]})
    response = await h.router.complete(request())

    sent = h.recorder.requests[0]
    assert sent.method == "POST"
    assert str(sent.url) == "https://integrate.api.nvidia.com/v1/chat/completions"
    assert sent.headers["authorization"] == f"Bearer {NVIDIA_KEY}"
    body = json.loads(sent.content)
    assert body["model"] == "test-model-b"
    assert body["temperature"] == 0.0
    assert body["seed"] == DETERMINISTIC_SEED
    assert body["max_tokens"] == 256
    assert body["messages"][0] == {"role": "system", "content": "You extract breach findings."}
    assert "response_format" not in body

    assert response.provider == "nvidia"
    assert response.model == "test-model-b"
    assert response.content == "hello"
    assert (response.prompt_tokens, response.completion_tokens) == (11, 7)
    assert response.attempts == 1
    assert response.fallback_depth == 0
    assert response.estimated_cost_usd > 0
    assert response.latency_ms >= 0
    assert len(response.prompt_sha256) == 64


async def test_nvidia_nim_uses_configured_base_url(
    make_settings: Callable[..., SharedSettings], harness: Callable[..., Harness]
) -> None:
    custom = make_settings(
        nvidia_api_key=NVIDIA_KEY,
        nvidia_api_base_url="http://nim.internal:8000/v1/",
        llm_corpus_analyst_provider="nvidia",
        llm_corpus_analyst_model="test-model-b",
    )
    h = harness({"nim.internal": [nim_ok("x")]}, settings=custom)
    await h.router.complete(request())
    assert str(h.recorder.requests[0].url) == "http://nim.internal:8000/v1/chat/completions"


async def test_anthropic_request_shape(harness: Callable[..., Harness]) -> None:
    h = harness({ANTHROPIC: [anthropic_ok("reviewed")]})
    response = await h.router.complete(request(role="reviewer", task_type="narrative"))

    sent = h.recorder.requests[0]
    assert str(sent.url) == "https://api.anthropic.com/v1/messages"
    assert sent.headers["x-api-key"] == ANTHROPIC_KEY
    assert sent.headers["anthropic-version"] == ANTHROPIC_API_VERSION
    assert "authorization" not in sent.headers
    body = json.loads(sent.content)
    assert body["system"] == "You extract breach findings."
    assert [m["role"] for m in body["messages"]] == ["user"]
    assert body["temperature"] == 0.4
    assert response.content == "reviewed"
    assert response.effort == "high"
    assert (response.prompt_tokens, response.completion_tokens) == (20, 5)


async def test_gemini_request_shape(harness: Callable[..., Harness]) -> None:
    h = harness({GEMINI: [gemini_ok('{"email": "a@example.com", "confidence": 1}')]})
    response = await h.router.complete(request(role="scout", response_schema=FINDING_SCHEMA))

    sent = h.recorder.requests[0]
    assert str(sent.url) == (
        "https://generativelanguage.googleapis.com/v1beta/models/test-model-c:generateContent"
    )
    assert sent.headers["x-goog-api-key"] == GEMINI_KEY
    assert GEMINI_KEY not in str(sent.url)
    body = json.loads(sent.content)
    assert body["contents"] == [
        {"role": "user", "parts": [{"text": "alice.tester@example.com appears in the dump"}]}
    ]
    assert body["generationConfig"]["responseMimeType"] == "application/json"
    assert body["generationConfig"]["seed"] == DETERMINISTIC_SEED
    assert "JSON Schema" in body["systemInstruction"]["parts"][0]["text"]
    assert response.parsed_json == {"email": "a@example.com", "confidence": 1}


# ---------------------------------------------------------------- retry and fallback


@pytest.mark.parametrize("code", [429, 503, 408])
async def test_retries_retryable_status_then_succeeds(
    harness: Callable[..., Harness], code: int
) -> None:
    h = harness({NIM: [status(code), status(code), nim_ok("finally")]})
    response = await h.router.complete(request())
    assert response.content == "finally"
    assert response.attempts == 3
    assert response.fallback_depth == 0
    assert h.recorder.hosts() == [NIM, NIM, NIM]
    assert len(h.sleeps) == 2
    assert h.sleeps[1] > h.sleeps[0]


async def test_retry_after_header_is_honoured(harness: Callable[..., Harness]) -> None:
    h = harness({NIM: [status(429, **{"retry-after": "7"}), nim_ok("ok")]})
    await h.router.complete(request())
    assert h.sleeps == [7.0]


async def test_retries_transport_errors(harness: Callable[..., Harness]) -> None:
    h = harness({NIM: [raise_timeout, nim_ok("after timeout")]})
    response = await h.router.complete(request())
    assert response.content == "after timeout"
    assert response.attempts == 2


async def test_falls_back_after_primary_5xx(harness: Callable[..., Harness]) -> None:
    h = harness({ANTHROPIC: [status(500)], NIM: [nim_ok("from nim")]})
    response = await h.router.complete(request(role="reviewer"))

    assert response.provider == "nvidia"
    assert response.model == "test-model-e"
    assert response.content == "from nim"
    assert response.fallback_depth == 1
    assert response.attempts == 4
    assert h.recorder.hosts() == [ANTHROPIC, ANTHROPIC, ANTHROPIC, NIM]


async def test_rate_limit_after_retries_falls_back(harness: Callable[..., Harness]) -> None:
    h = harness(
        {NIM: [status(429)], ANTHROPIC: [status(429)], GEMINI: [gemini_ok("gemini answer")]}
    )
    response = await h.router.complete(request())
    assert response.provider == "gemini"
    assert response.model == "test-model-f"
    assert response.fallback_depth == 2
    assert h.recorder.hosts() == [NIM] * 3 + [ANTHROPIC] * 3 + [GEMINI]


async def test_skips_unconfigured_providers(
    make_settings: Callable[..., SharedSettings], harness: Callable[..., Harness]
) -> None:
    partial = make_settings(
        nvidia_api_key=NVIDIA_KEY,
        llm_reviewer_provider="anthropic",
        llm_reviewer_model="test-model-a",
        llm_fallback_nvidia_model="test-model-e",
    )
    h = harness({NIM: [nim_ok("nim")]}, settings=partial)
    response = await h.router.complete(request(role="reviewer"))
    assert response.provider == "nvidia"
    assert response.fallback_depth == 0
    assert h.recorder.hosts() == [NIM]


async def test_no_usable_provider(make_settings: Callable[..., SharedSettings]) -> None:
    router = LLMRouter(settings=make_settings(llm_reviewer_provider="anthropic"))
    async with router:
        with pytest.raises(LLMProviderUnavailable, match="anthropic: no API key"):
            await router.complete(request(role="reviewer"))


async def test_auth_failure_marks_provider_unavailable(harness: Callable[..., Harness]) -> None:
    h = harness({ANTHROPIC: [status(401)], NIM: [nim_ok("nim")]})
    first = await h.router.complete(request(role="reviewer"))
    second = await h.router.complete(request(role="reviewer"))

    assert (first.provider, second.provider) == ("nvidia", "nvidia")
    assert h.recorder.hosts() == [ANTHROPIC, NIM, NIM]
    assert h.router.unavailable_providers == {LLMProvider.ANTHROPIC}
    assert h.sleeps == []


async def test_bad_request_does_not_fall_through(harness: Callable[..., Harness]) -> None:
    h = harness({ANTHROPIC: [status(400, "invalid parameter")], NIM: [nim_ok("nope")]})
    with pytest.raises(LLMRequestRejected, match="HTTP 400") as info:
        await h.router.complete(request(role="reviewer"))
    assert info.value.status_code == 400
    assert h.recorder.hosts() == [ANTHROPIC]


async def test_refusal_does_not_fall_through(harness: Callable[..., Harness]) -> None:
    def refusal(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"content": [], "stop_reason": "refusal", "usage": {}})

    h = harness({ANTHROPIC: [refusal], NIM: [nim_ok("nope")]})
    with pytest.raises(LLMRequestRejected, match="refused"):
        await h.router.complete(request(role="reviewer"))
    assert h.recorder.hosts() == [ANTHROPIC]


async def test_all_providers_failed(harness: Callable[..., Harness]) -> None:
    h = harness({ANTHROPIC: [status(502)], NIM: [status(503)], GEMINI: [raise_timeout]})
    with pytest.raises(LLMAllProvidersFailed) as info:
        await h.router.complete(request(role="reviewer"))
    assert [f.split(":")[0] for f in info.value.failures] == ["anthropic", "nvidia", "gemini"]
    assert len(h.recorder.requests) == 9
    for failure in info.value.failures:
        assert "DO-NOT-LEAK" not in failure


# ---------------------------------------------------------------- structured output


async def test_schema_valid_on_first_try(harness: Callable[..., Harness]) -> None:
    payload = '```json\n{"email": "alice.tester@example.com", "confidence": 0.9}\n```'
    h = harness({NIM: [nim_ok(payload)]})
    response = await h.router.complete(request(response_schema=FINDING_SCHEMA))

    assert response.parsed_json == {"email": "alice.tester@example.com", "confidence": 0.9}
    body = json.loads(h.recorder.requests[0].content)
    assert body["response_format"] == {"type": "json_object"}
    assert body["messages"][0]["role"] == "system"
    assert '"required":["email","confidence"]' in body["messages"][0]["content"]


async def test_schema_retry_recovers_from_invalid_output(
    harness: Callable[..., Harness],
) -> None:
    h = harness(
        {
            NIM: [
                nim_ok("Sure! Here is the finding."),
                nim_ok('{"email": "alice.tester@example.com", "confidence": 7}'),
                nim_ok('{"email": "alice.tester@example.com", "confidence": 0.8}'),
            ]
        }
    )
    response = await h.router.complete(request(response_schema=FINDING_SCHEMA))

    assert response.parsed_json == {"email": "alice.tester@example.com", "confidence": 0.8}
    assert response.attempts == 3
    assert (response.prompt_tokens, response.completion_tokens) == (33, 21)

    second = json.loads(h.recorder.requests[1].content)["messages"]
    assert second[-2] == {"role": "assistant", "content": "Sure! Here is the finding."}
    assert "not valid JSON" in second[-1]["content"]
    third = json.loads(h.recorder.requests[2].content)["messages"]
    assert "at confidence" in third[-1]["content"]


async def test_schema_failure_after_retries(harness: Callable[..., Harness]) -> None:
    h = harness({NIM: [nim_ok('{"email": 1, "confidence": 0.5}')], ANTHROPIC: [anthropic_ok("x")]})
    with pytest.raises(LLMSchemaValidationError, match="after 3 attempt") as info:
        await h.router.complete(request(response_schema=FINDING_SCHEMA))
    assert "at email" in info.value.last_error
    assert h.recorder.hosts() == [NIM, NIM, NIM]


# ---------------------------------------------------------------- budget


async def test_cost_cap_blocks_before_dispatch(
    make_settings: Callable[..., SharedSettings], harness: Callable[..., Harness]
) -> None:
    capped = make_settings(
        nvidia_api_key=NVIDIA_KEY,
        llm_corpus_analyst_provider="nvidia",
        llm_corpus_analyst_model="test-model-b",
        llm_monthly_cost_cap_usd=1.0,
    )
    ledger = InMemorySpendLedger()
    await ledger.record(0.9999)
    h = harness({NIM: [nim_ok("never")]}, settings=capped, ledger=ledger)

    with pytest.raises(LLMBudgetExceeded) as info:
        await h.router.complete(request())
    assert info.value.cap_usd == 1.0
    assert info.value.spent_usd == pytest.approx(0.9999)
    assert h.recorder.requests == []


async def test_zero_cap_blocks_every_call(
    make_settings: Callable[..., SharedSettings], harness: Callable[..., Harness]
) -> None:
    zero = make_settings(
        nvidia_api_key=NVIDIA_KEY,
        llm_corpus_analyst_provider="nvidia",
        llm_corpus_analyst_model="test-model-b",
        llm_monthly_cost_cap_usd=0,
    )
    h = harness({NIM: [nim_ok("never")]}, settings=zero)
    with pytest.raises(LLMBudgetExceeded):
        await h.router.complete(request())
    assert h.recorder.requests == []


async def test_spend_is_recorded_and_priced(harness: Callable[..., Harness]) -> None:
    ledger = InMemorySpendLedger()
    pricing = {LLMProvider.NVIDIA: ProviderPricing(100_000.0, 200_000.0)}
    h = harness({NIM: [nim_ok("x", prompt=3, completion=2)]}, ledger=ledger, pricing=pricing)
    response = await h.router.complete(request())
    assert response.estimated_cost_usd == pytest.approx(0.7)
    assert await ledger.month_to_date() == pytest.approx(0.7)


async def test_ledger_resets_each_month() -> None:
    now = [datetime(2026, 10, 31, 23, 59, tzinfo=UTC)]
    ledger = InMemorySpendLedger(now=lambda: now[0])
    await ledger.record(5.0)
    assert await ledger.month_to_date() == 5.0
    now[0] = datetime(2026, 11, 1, 0, 0, tzinfo=UTC)
    assert await ledger.month_to_date() == 0.0
    with pytest.raises(ValueError, match=">= 0"):
        await ledger.record(-1)


# ---------------------------------------------------------------- probe and hygiene


async def test_probe_reports_status(
    make_settings: Callable[..., SharedSettings], harness: Callable[..., Harness]
) -> None:
    h = harness({NIM: [nim_ok("ok")], GEMINI: [status(401)]})
    assert (await h.router.probe("nvidia")).status == "ok"
    failed = await h.router.probe("gemini")
    assert failed.status == "error"
    assert failed.detail is not None
    assert "HTTP 401" in failed.detail

    bare = harness({}, settings=make_settings())
    assert (await bare.router.probe("anthropic")).status == "unconfigured"


async def test_router_repr_hides_keys(harness: Callable[..., Harness]) -> None:
    h = harness({})
    assert "DO-NOT-LEAK" not in repr(h.router)


async def test_owned_client_is_closed(settings: SharedSettings) -> None:
    router = LLMRouter(settings=settings)
    assert router.client is not None
    async with router:
        pass
    assert router.client.is_closed
