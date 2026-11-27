"""The one door to every model: role resolution, retries, fallback, schema checks, budget.

Retry and fallback policy:

* HTTP 408/429/5xx, timeouts and transport errors are retried with jittered exponential
  backoff up to ``LLM_MAX_RETRIES``; when retries run out the next provider is tried.
* HTTP 401/403 mark the provider unavailable for the life of the router and fall through.
* Any other 4xx, and a provider refusal, raise ``LLMRequestRejected`` without falling
  through: the same request fails the same way elsewhere, and silently re-sending a
  refused request to another vendor is not acceptable.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import random
import time
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, ClassVar, Final, Protocol

import httpx
from jsonschema import Draft202012Validator
from pydantic import SecretStr

from .config import SharedSettings
from .schemas import (
    ChatMessage,
    DependencyCheck,
    LLMProvider,
    LLMRequest,
    LLMResponse,
    LLMTaskType,
    Role,
)

ANTHROPIC_API_VERSION: Final = "2023-06-01"
_RETRYABLE_STATUS: Final = frozenset({408, 429})
_AUTH_STATUS: Final = frozenset({401, 403})
_ERROR_BODY_LIMIT: Final = 300


# ---------------------------------------------------------------- errors


class LLMRouterError(Exception):
    """Base of every error the router raises."""


class LLMProviderUnavailable(LLMRouterError):
    """The role has no usable provider: no credential, no model, or marked unavailable."""


class LLMAllProvidersFailed(LLMRouterError):
    def __init__(self, failures: Sequence[str]) -> None:
        self.failures = list(failures)
        super().__init__("every provider in the chain failed: " + "; ".join(self.failures))


class LLMBudgetExceeded(LLMRouterError):
    def __init__(self, *, spent_usd: float, projected_usd: float, cap_usd: float) -> None:
        self.spent_usd = spent_usd
        self.projected_usd = projected_usd
        self.cap_usd = cap_usd
        super().__init__(
            f"monthly LLM cost cap reached: spent ${spent_usd:.4f}, this call may cost up to "
            f"${projected_usd:.4f}, cap ${cap_usd:.2f}"
        )


class LLMRequestRejected(LLMRouterError):
    """A provider refused the request itself; it is not retried on another provider."""

    def __init__(self, provider: str, message: str, *, status_code: int | None = None) -> None:
        self.provider = provider
        self.status_code = status_code
        super().__init__(f"{provider}: {message}")


class LLMSchemaValidationError(LLMRouterError):
    def __init__(self, provider: str, attempts: int, last_error: str) -> None:
        self.provider = provider
        self.last_error = last_error
        super().__init__(
            f"{provider} returned output that failed the response schema after {attempts} "
            f"attempt(s): {last_error}"
        )


class ProviderCallError(Exception):
    """One failed HTTP exchange, classified for the retry loop. Never leaves the router."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        retryable: bool,
        auth_failure: bool = False,
        retry_after: float | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable
        self.auth_failure = auth_failure
        self.retry_after = retry_after


# ---------------------------------------------------------------- pricing and budget


@dataclass(frozen=True, slots=True)
class ProviderPricing:
    input_usd_per_million: float
    output_usd_per_million: float

    def cost(self, prompt_tokens: int, completion_tokens: int) -> float:
        return (
            prompt_tokens * self.input_usd_per_million
            + completion_tokens * self.output_usd_per_million
        ) / 1_000_000


# Per-provider ceilings, not per-model prices: model ids are configuration, so the
# estimate takes the most expensive tier a provider serves and errs towards stopping
# early under the cap. Pass ``pricing=`` to the router for exact rates.
DEFAULT_PROVIDER_PRICING: Final[Mapping[LLMProvider, ProviderPricing]] = {
    LLMProvider.ANTHROPIC: ProviderPricing(15.0, 75.0),
    LLMProvider.NVIDIA: ProviderPricing(3.0, 12.0),
    LLMProvider.GEMINI: ProviderPricing(4.0, 20.0),
}


class SpendLedger(Protocol):
    """Month-to-date LLM spend. Persisted implementations land with the first table."""

    async def month_to_date(self) -> float: ...

    async def record(self, cost_usd: float) -> None: ...


class InMemorySpendLedger:
    """Process-local ledger; resets when the UTC calendar month changes."""

    def __init__(self, *, now: Callable[[], datetime] | None = None) -> None:
        self._now = now or (lambda: datetime.now(UTC))
        self._lock = asyncio.Lock()
        self._month = self._month_key()
        self._spent = 0.0

    def _month_key(self) -> str:
        return self._now().astimezone(UTC).strftime("%Y-%m")

    def _roll(self) -> None:
        month = self._month_key()
        if month != self._month:
            self._month = month
            self._spent = 0.0

    async def month_to_date(self) -> float:
        async with self._lock:
            self._roll()
            return self._spent

    async def record(self, cost_usd: float) -> None:
        if cost_usd < 0:
            raise ValueError("cost_usd must be >= 0")
        async with self._lock:
            self._roll()
            self._spent += cost_usd


# ---------------------------------------------------------------- adapters


@dataclass(frozen=True, slots=True)
class AdapterResult:
    content: str
    prompt_tokens: int
    completion_tokens: int


@dataclass(frozen=True, slots=True)
class AdapterCall:
    model: str
    messages: Sequence[ChatMessage]
    temperature: float
    max_tokens: int
    seed: int | None
    json_mode: bool


class ProviderAdapter(ABC):
    provider: ClassVar[LLMProvider]

    def __init__(self, *, api_key: SecretStr, base_url: str) -> None:
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")

    def __repr__(self) -> str:
        return f"{type(self).__name__}(base_url={self._base_url!r}, api_key=**********)"

    @abstractmethod
    def build_request(self, call: AdapterCall) -> tuple[str, dict[str, str], dict[str, Any]]:
        """Return the URL, headers and JSON body of one generation call."""

    @abstractmethod
    def parse_response(self, payload: Any) -> AdapterResult:
        """Extract text and token usage; raise ``ProviderCallError`` on a malformed body."""

    async def send(
        self, client: httpx.AsyncClient, call: AdapterCall, *, timeout_seconds: float
    ) -> AdapterResult:
        url, headers, body = self.build_request(call)
        response = await client.post(url, headers=headers, json=body, timeout=timeout_seconds)
        if response.status_code >= 400:
            raise _classify_http_error(response)
        try:
            payload = response.json()
        except ValueError as exc:
            raise ProviderCallError(
                f"HTTP {response.status_code} with a body that is not JSON",
                status_code=response.status_code,
                retryable=True,
            ) from exc
        return self.parse_response(payload)

    @staticmethod
    def _split_system(messages: Sequence[ChatMessage]) -> tuple[str, list[ChatMessage]]:
        system = "\n\n".join(m.content for m in messages if m.role == "system")
        return system, [m for m in messages if m.role != "system"]


def _classify_http_error(response: httpx.Response) -> ProviderCallError:
    status = response.status_code
    body = response.text[:_ERROR_BODY_LIMIT].replace("\n", " ")
    retry_after: float | None = None
    header = response.headers.get("retry-after")
    if header is not None:
        try:
            retry_after = max(0.0, float(header))
        except ValueError:
            retry_after = None
    return ProviderCallError(
        f"HTTP {status}: {body}",
        status_code=status,
        retryable=status in _RETRYABLE_STATUS or status >= 500,
        auth_failure=status in _AUTH_STATUS,
        retry_after=retry_after,
    )


def _as_int(value: Any) -> int:
    return value if isinstance(value, int) and value >= 0 else 0


class NvidiaNimAdapter(ProviderAdapter):
    """OpenAI-compatible Chat Completions against hosted or self-hosted NVIDIA NIM."""

    provider = LLMProvider.NVIDIA

    def build_request(self, call: AdapterCall) -> tuple[str, dict[str, str], dict[str, Any]]:
        body: dict[str, Any] = {
            "model": call.model,
            "messages": [{"role": m.role, "content": m.content} for m in call.messages],
            "temperature": call.temperature,
            "max_tokens": call.max_tokens,
            "stream": False,
        }
        if call.seed is not None:
            body["seed"] = call.seed
        if call.json_mode:
            body["response_format"] = {"type": "json_object"}
        headers = {
            "Authorization": f"Bearer {self._api_key.get_secret_value()}",
            "Accept": "application/json",
        }
        return f"{self._base_url}/chat/completions", headers, body

    def parse_response(self, payload: Any) -> AdapterResult:
        try:
            choice = payload["choices"][0]
            content = choice["message"].get("content") or ""
        except (KeyError, IndexError, TypeError, AttributeError) as exc:
            raise ProviderCallError("response has no choices[0].message", retryable=True) from exc
        if choice.get("finish_reason") == "content_filter":
            raise LLMRequestRejected(self.provider.value, "response blocked by content filter")
        usage = payload.get("usage") or {}
        return AdapterResult(
            content=str(content),
            prompt_tokens=_as_int(usage.get("prompt_tokens")),
            completion_tokens=_as_int(usage.get("completion_tokens")),
        )


class AnthropicAdapter(ProviderAdapter):
    """Anthropic Messages API."""

    provider = LLMProvider.ANTHROPIC

    def build_request(self, call: AdapterCall) -> tuple[str, dict[str, str], dict[str, Any]]:
        system, conversation = self._split_system(call.messages)
        body: dict[str, Any] = {
            "model": call.model,
            "max_tokens": call.max_tokens,
            "temperature": call.temperature,
            "messages": [{"role": m.role, "content": m.content} for m in conversation],
        }
        if system:
            body["system"] = system
        headers = {
            "x-api-key": self._api_key.get_secret_value(),
            "anthropic-version": ANTHROPIC_API_VERSION,
            "content-type": "application/json",
        }
        return f"{self._base_url}/messages", headers, body

    def parse_response(self, payload: Any) -> AdapterResult:
        try:
            blocks = payload["content"]
            text = "".join(block.get("text", "") for block in blocks if block.get("type") == "text")
        except (KeyError, TypeError, AttributeError) as exc:
            raise ProviderCallError("response has no content blocks", retryable=True) from exc
        if payload.get("stop_reason") == "refusal":
            raise LLMRequestRejected(self.provider.value, "model refused the request")
        usage = payload.get("usage") or {}
        return AdapterResult(
            content=text,
            prompt_tokens=_as_int(usage.get("input_tokens")),
            completion_tokens=_as_int(usage.get("output_tokens")),
        )


class GeminiAdapter(ProviderAdapter):
    """Gemini ``generateContent``. The key goes in a header so it never lands in a URL log."""

    provider = LLMProvider.GEMINI

    def build_request(self, call: AdapterCall) -> tuple[str, dict[str, str], dict[str, Any]]:
        system, conversation = self._split_system(call.messages)
        generation_config: dict[str, Any] = {
            "temperature": call.temperature,
            "maxOutputTokens": call.max_tokens,
        }
        if call.seed is not None:
            generation_config["seed"] = call.seed
        if call.json_mode:
            generation_config["responseMimeType"] = "application/json"
        body: dict[str, Any] = {
            "contents": [
                {
                    "role": "model" if m.role == "assistant" else "user",
                    "parts": [{"text": m.content}],
                }
                for m in conversation
            ],
            "generationConfig": generation_config,
        }
        if system:
            body["systemInstruction"] = {"parts": [{"text": system}]}
        headers = {
            "x-goog-api-key": self._api_key.get_secret_value(),
            "content-type": "application/json",
        }
        return f"{self._base_url}/models/{call.model}:generateContent", headers, body

    def parse_response(self, payload: Any) -> AdapterResult:
        if not isinstance(payload, dict):
            raise ProviderCallError("response is not a JSON object", retryable=True)
        candidates = payload.get("candidates") or []
        if not candidates:
            reason = (payload.get("promptFeedback") or {}).get("blockReason", "no candidates")
            raise LLMRequestRejected(self.provider.value, f"prompt blocked: {reason}")
        candidate = candidates[0]
        if candidate.get("finishReason") in {"SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST"}:
            raise LLMRequestRejected(
                self.provider.value, f"response blocked: {candidate['finishReason']}"
            )
        parts = (candidate.get("content") or {}).get("parts") or []
        text = "".join(p.get("text", "") for p in parts if not p.get("thought"))
        usage = payload.get("usageMetadata") or {}
        return AdapterResult(
            content=text,
            prompt_tokens=_as_int(usage.get("promptTokenCount")),
            completion_tokens=_as_int(usage.get("candidatesTokenCount"))
            + _as_int(usage.get("thoughtsTokenCount")),
        )


ADAPTERS: Final[Mapping[LLMProvider, type[ProviderAdapter]]] = {
    LLMProvider.ANTHROPIC: AnthropicAdapter,
    LLMProvider.NVIDIA: NvidiaNimAdapter,
    LLMProvider.GEMINI: GeminiAdapter,
}


# ---------------------------------------------------------------- router


@dataclass(frozen=True, slots=True)
class _Target:
    provider: LLMProvider
    model: str
    fallback_depth: int


@dataclass(slots=True)
class _Usage:
    attempts: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0


@dataclass(frozen=True, slots=True)
class BackoffPolicy:
    base_seconds: float = 0.5
    max_seconds: float = 30.0
    jitter: float = 0.25

    def delay(self, retry_index: int, retry_after: float | None, rng: random.Random) -> float:
        delay = min(self.max_seconds, self.base_seconds * (2.0**retry_index))
        delay *= 1 + rng.uniform(-self.jitter, self.jitter)
        if retry_after is not None:
            delay = max(delay, retry_after)
        return min(self.max_seconds, max(0.0, delay))


@dataclass(slots=True)
class LLMRouter:
    """Routes an ``LLMRequest`` for a role to a model, never the other way round.

    Pass ``client`` to share a connection pool or to test against ``httpx.MockTransport``;
    a router that creates its own client closes it in ``aclose``.
    """

    settings: SharedSettings
    client: httpx.AsyncClient | None = None
    ledger: SpendLedger = field(default_factory=InMemorySpendLedger)
    pricing: Mapping[LLMProvider, ProviderPricing] = field(
        default_factory=lambda: dict(DEFAULT_PROVIDER_PRICING)
    )
    backoff: BackoffPolicy = field(default_factory=BackoffPolicy)
    max_schema_retries: int = 2
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep
    clock: Callable[[], float] = time.perf_counter
    rng: random.Random = field(default_factory=random.Random)
    _owns_client: bool = field(init=False, default=False)
    _unavailable: set[LLMProvider] = field(init=False, default_factory=set)

    def __post_init__(self) -> None:
        if self.max_schema_retries < 0:
            raise ValueError("max_schema_retries must be >= 0")
        if self.client is None:
            self.client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.settings.llm_request_timeout_seconds)
            )
            self._owns_client = True

    async def __aenter__(self) -> LLMRouter:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._owns_client and self.client is not None:
            await self.client.aclose()

    @property
    def unavailable_providers(self) -> frozenset[LLMProvider]:
        return frozenset(self._unavailable)

    async def complete(self, request: LLMRequest) -> LLMResponse:
        started = self.clock()
        binding = self.settings.role_binding(request.role)
        targets, skipped = self._resolve_targets(request.role)
        if not targets:
            raise LLMProviderUnavailable(
                f"no usable provider for role {request.role.value}: " + "; ".join(skipped)
            )

        messages = _with_schema_instruction(request.messages, request.response_schema)
        prompt_sha256 = _prompt_digest(messages)
        policy = request.task_type.policy
        seed = request.task_type.resolve_seed(request.seed)
        usage = _Usage()
        failures = list(skipped)

        for target in targets:
            if target.provider in self._unavailable:
                failures.append(f"{target.provider.value}: marked unavailable")
                continue
            adapter = self._adapter(target.provider)
            try:
                content, parsed = await self._run_on_provider(
                    adapter, target.model, request, messages, policy.temperature, seed, usage
                )
            except ProviderCallError as exc:
                if exc.auth_failure:
                    self._unavailable.add(target.provider)
                elif not exc.retryable:
                    raise LLMRequestRejected(
                        target.provider.value, str(exc), status_code=exc.status_code
                    ) from exc
                failures.append(f"{target.provider.value}: {exc}")
                continue
            return LLMResponse(
                provider=target.provider.value,
                model=target.model,
                content=content,
                parsed_json=parsed,
                prompt_tokens=usage.prompt_tokens,
                completion_tokens=usage.completion_tokens,
                estimated_cost_usd=round(usage.cost_usd, 8),
                latency_ms=max(0.0, (self.clock() - started) * 1000),
                attempts=usage.attempts,
                role=request.role,
                effort=binding.effort,
                prompt_sha256=prompt_sha256,
                fallback_depth=target.fallback_depth,
            )
        raise LLMAllProvidersFailed(failures)

    async def probe(self, provider: LLMProvider | str) -> DependencyCheck:
        """One tiny call on the provider's fallback model, for status pages; never raises."""
        provider = LLMProvider(provider)
        model = self.settings.fallback_model_for(provider) or next(
            (b.model for b in self.settings.role_bindings() if b.provider is provider and b.model),
            "",
        )
        if not self.settings.is_provider_configured(provider) or not model:
            return DependencyCheck(status="unconfigured", detail="no credential or no model")
        request = LLMRequest(
            task_type=LLMTaskType.HEALTH_PROBE,
            role=Role.VERIFIER,
            messages=[ChatMessage(role="user", content="Reply with the single word: ok")],
            max_tokens=8,
        )
        started = self.clock()
        try:
            await self._call_with_retries(
                self._adapter(provider),
                AdapterCall(
                    model=model,
                    messages=request.messages,
                    temperature=0.0,
                    max_tokens=request.max_tokens,
                    seed=None,
                    json_mode=False,
                ),
                request,
                _Usage(),
            )
        except (ProviderCallError, LLMRouterError) as exc:
            return DependencyCheck(
                status="error",
                latency_ms=(self.clock() - started) * 1000,
                detail=f"{type(exc).__name__}: {str(exc)[:_ERROR_BODY_LIMIT]}",
            )
        return DependencyCheck(status="ok", latency_ms=(self.clock() - started) * 1000)

    def _resolve_targets(self, role: Role) -> tuple[list[_Target], list[str]]:
        binding = self.settings.role_binding(role)
        targets: list[_Target] = []
        skipped: list[str] = []
        order: list[tuple[LLMProvider, str]] = []
        if binding.provider is not None:
            order.append((binding.provider, binding.model))
        for provider in self.settings.fallback_chain:
            if provider is not binding.provider:
                order.append((provider, self.settings.fallback_model_for(provider)))
        for provider, model in order:
            if not self.settings.is_provider_configured(provider):
                skipped.append(f"{provider.value}: no API key")
            elif not model:
                skipped.append(f"{provider.value}: no model configured")
            else:
                targets.append(_Target(provider, model, fallback_depth=len(targets)))
        return targets, skipped

    def _adapter(self, provider: LLMProvider) -> ProviderAdapter:
        api_key = self.settings.api_key_for(provider)
        if api_key is None:
            raise LLMProviderUnavailable(f"{provider.value}: no API key")
        return ADAPTERS[provider](api_key=api_key, base_url=self.settings.base_url_for(provider))

    async def _run_on_provider(
        self,
        adapter: ProviderAdapter,
        model: str,
        request: LLMRequest,
        messages: list[ChatMessage],
        temperature: float,
        seed: int | None,
        usage: _Usage,
    ) -> tuple[str, dict[str, Any] | None]:
        schema = request.response_schema
        conversation = list(messages)
        last_error = ""
        for _ in range(self.max_schema_retries + 1):
            call = AdapterCall(
                model=model,
                messages=conversation,
                temperature=temperature,
                max_tokens=request.max_tokens,
                seed=seed,
                json_mode=schema is not None,
            )
            result = await self._call_with_retries(adapter, call, request, usage)
            if schema is None:
                return result.content, None
            try:
                parsed = _parse_json_object(result.content)
                _validate(parsed, schema)
            except ValueError as exc:
                last_error = str(exc)
                conversation = [
                    *conversation,
                    ChatMessage(role="assistant", content=result.content or "(empty response)"),
                    ChatMessage(role="user", content=_correction_prompt(last_error)),
                ]
                continue
            return result.content, parsed
        raise LLMSchemaValidationError(
            adapter.provider.value, self.max_schema_retries + 1, last_error
        )

    async def _call_with_retries(
        self, adapter: ProviderAdapter, call: AdapterCall, request: LLMRequest, usage: _Usage
    ) -> AdapterResult:
        assert self.client is not None  # noqa: S101 - set in __post_init__
        max_retries = self.settings.llm_max_retries
        for retry_index in range(max_retries + 1):
            await self._enforce_budget(adapter.provider, call)
            usage.attempts += 1
            try:
                result = await adapter.send(
                    self.client, call, timeout_seconds=self.settings.llm_request_timeout_seconds
                )
            except ProviderCallError as exc:
                if not exc.retryable or retry_index == max_retries:
                    raise
                retry_after = exc.retry_after
            except httpx.TransportError as exc:
                if retry_index == max_retries:
                    raise ProviderCallError(
                        f"{type(exc).__name__} after {max_retries + 1} attempt(s)",
                        retryable=True,
                    ) from exc
                retry_after = None
            else:
                cost = self._price(adapter.provider).cost(
                    result.prompt_tokens, result.completion_tokens
                )
                usage.prompt_tokens += result.prompt_tokens
                usage.completion_tokens += result.completion_tokens
                usage.cost_usd += cost
                await self.ledger.record(cost)
                return result
            await self.sleep(self.backoff.delay(retry_index, retry_after, self.rng))
        raise AssertionError("unreachable")  # pragma: no cover

    async def _enforce_budget(self, provider: LLMProvider, call: AdapterCall) -> None:
        spent = await self.ledger.month_to_date()
        projected = self._price(provider).cost(_estimate_tokens(call.messages), call.max_tokens)
        cap = self.settings.llm_monthly_cost_cap_usd
        if spent + projected > cap:
            raise LLMBudgetExceeded(spent_usd=spent, projected_usd=projected, cap_usd=cap)

    def _price(self, provider: LLMProvider) -> ProviderPricing:
        return self.pricing.get(provider, DEFAULT_PROVIDER_PRICING[provider])


# ---------------------------------------------------------------- helpers


def _with_schema_instruction(
    messages: Sequence[ChatMessage], schema: Mapping[str, Any] | None
) -> list[ChatMessage]:
    if schema is None:
        return list(messages)
    instruction = (
        "Respond with exactly one JSON object that validates against the JSON Schema below. "
        "Output the JSON only: no prose, no Markdown code fences.\n"
        + json.dumps(schema, sort_keys=True, separators=(",", ":"))
    )
    return [ChatMessage(role="system", content=instruction), *messages]


def _correction_prompt(error: str) -> str:
    return (
        "Your previous reply did not satisfy the required JSON Schema: "
        f"{error}\nReturn a corrected JSON object only."
    )


def _parse_json_object(content: str) -> dict[str, Any]:
    text = content.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[1] if "\n" in text else ""
        if text.rstrip().endswith("```"):
            text = text.rstrip()[:-3]
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"reply is not valid JSON ({exc.msg} at char {exc.pos})") from exc
    if not isinstance(value, dict):
        raise ValueError(f"reply is JSON {type(value).__name__}, expected an object")
    return value


def _validate(instance: dict[str, Any], schema: Mapping[str, Any]) -> None:
    error = next(iter(Draft202012Validator(schema).iter_errors(instance)), None)
    if error is not None:
        location = "/".join(str(part) for part in error.absolute_path) or "(root)"
        raise ValueError(f"at {location}: {error.message}")


def _estimate_tokens(messages: Sequence[ChatMessage]) -> int:
    # Three characters per token, fewer than the usual four, so the estimate errs high
    # and the pre-dispatch budget check errs strict.
    return math.ceil(sum(len(m.content) + 8 for m in messages) / 3)


def _prompt_digest(messages: Sequence[ChatMessage]) -> str:
    canonical = json.dumps(
        [{"role": m.role, "content": m.content} for m in messages],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


__all__ = [
    "ADAPTERS",
    "ANTHROPIC_API_VERSION",
    "DEFAULT_PROVIDER_PRICING",
    "AdapterCall",
    "AdapterResult",
    "AnthropicAdapter",
    "BackoffPolicy",
    "GeminiAdapter",
    "InMemorySpendLedger",
    "LLMAllProvidersFailed",
    "LLMBudgetExceeded",
    "LLMProviderUnavailable",
    "LLMRequestRejected",
    "LLMRouter",
    "LLMRouterError",
    "LLMSchemaValidationError",
    "NvidiaNimAdapter",
    "ProviderAdapter",
    "ProviderPricing",
    "SpendLedger",
]
