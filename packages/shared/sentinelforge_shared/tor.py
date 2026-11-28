"""Tor client: per-source circuit isolation, ControlPort access, httpx and Playwright wiring.

Isolation rests on Tor's ``IsolateSOCKSAuth``: streams whose SOCKS username/password differ
never share a circuit. Every source therefore connects as ``sf:<source_id>:<generation>``,
and rotating one source bumps only its own generation; other sources keep their circuits.
``SIGNAL NEWNYM`` is the global hammer and is rate-limited by the cooldown.

Clearnet fallback is off by default and never applies to a ``.onion`` target.
"""

from __future__ import annotations

import asyncio
import random
import re
import threading
import time
from collections import deque
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from types import TracebackType
from typing import Any, Final, Self
from urllib.parse import quote

import httpx
from pydantic import SecretStr

from .config import SharedSettings
from .schemas import TorHealthStatus

BACKOFF_BASE_SECONDS: Final = 1.0
BACKOFF_CAP_SECONDS: Final = 6 * 60 * 60.0
DISABLE_AFTER_CAP_SECONDS: Final = 24 * 60 * 60.0
# Tor keeps a dirty circuit open for MaxCircuitDirtiness (10 minutes by default), so a source
# that rotated within that window still holds the circuits it rotated away from.
CIRCUIT_WINDOW_SECONDS: Final = 600.0
CONTROL_TIMEOUT_SECONDS: Final = 5.0
HEALTH_TIMEOUT_SECONDS: Final = 2.0
DETAIL_LIMIT: Final = 200

_SOURCE_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_FINGERPRINT = re.compile(r"^\$?([0-9A-Fa-f]{40})(?:[=~].*)?$")
_BOOTSTRAP_FIELD = re.compile(r'([A-Z_]+)=("(?:[^"\\]|\\.)*"|\S+)')
_MASK: Final = "***"


# ---------------------------------------------------------------- errors


class TorError(Exception):
    """Base of every error the Tor subsystem raises."""


class TorControlError(TorError):
    """The ControlPort was unreachable, refused a command or answered out of protocol."""


class CircuitExhaustedError(TorError):
    def __init__(self, source_id: str, max_circuits: int, retry_after_seconds: float) -> None:
        self.source_id = source_id
        self.max_circuits = max_circuits
        self.retry_after_seconds = retry_after_seconds
        super().__init__(
            f"source {source_id} used all {max_circuits} circuits of its window; "
            f"retry after {retry_after_seconds:.1f}s"
        )


class CircuitInCooldownError(TorError):
    def __init__(self, scope: str, retry_after_seconds: float) -> None:
        self.scope = scope
        self.retry_after_seconds = retry_after_seconds
        super().__init__(f"{scope} is cooling down; retry after {retry_after_seconds:.1f}s")


class BackoffCapReachedError(TorError):
    def __init__(self, source_id: str, cap_seconds: float) -> None:
        self.source_id = source_id
        self.cap_seconds = cap_seconds
        super().__init__(f"source {source_id} reached the {cap_seconds:.0f}s backoff cap")


class SourceDisabledError(TorError):
    def __init__(self, source_id: str) -> None:
        self.source_id = source_id
        super().__init__(f"source {source_id} stayed at the backoff cap too long and is disabled")


class ClearnetFallbackForbiddenError(TorError):
    def __init__(self, host: str, reason: str) -> None:
        self.host = host
        self.reason = reason
        super().__init__(f"clearnet fallback to {host} forbidden: {reason}")


# ---------------------------------------------------------------- fallback policy


def target_host(target: str | httpx.URL) -> str:
    """Lower-cased host of a URL or bare host name, without a trailing dot."""
    if isinstance(target, httpx.URL):
        host = target.host
    elif "://" in target:
        host = httpx.URL(target).host
    else:
        host = target.split("/", 1)[0].rsplit("@", 1)[-1]
        if not host.startswith("["):
            host = host.split(":", 1)[0]
    return host.strip().lower().rstrip(".")


def is_onion(target: str | httpx.URL) -> bool:
    host = target_host(target)
    return host == "onion" or host.endswith(".onion")


@dataclass(frozen=True, slots=True)
class ClearnetFallbackPolicy:
    """Fallback is allowed only when enabled, for a clearnet host, after the backoff cap."""

    enabled: bool = False

    def check(self, target: str | httpx.URL, *, backoff_cap_reached: bool) -> None:
        host = target_host(target)
        if is_onion(host):
            raise ClearnetFallbackForbiddenError(host, "onion services are reachable only over Tor")
        if not self.enabled:
            raise ClearnetFallbackForbiddenError(host, "clearnet fallback is disabled")
        if not backoff_cap_reached:
            raise ClearnetFallbackForbiddenError(host, "the source has not reached its backoff cap")

    def permits(self, target: str | httpx.URL, *, backoff_cap_reached: bool) -> bool:
        try:
            self.check(target, backoff_cap_reached=backoff_cap_reached)
        except ClearnetFallbackForbiddenError:
            return False
        return True


# ---------------------------------------------------------------- circuit manager


@dataclass(frozen=True, slots=True)
class SocksCredentials:
    username: str
    password: str = field(repr=False)
    generation: int


@dataclass(slots=True)
class _SourceState:
    generation: int = 0
    opened_at: deque[float] = field(default_factory=deque)
    consecutive_failures: int = 0
    retry_at: float = 0.0
    last_delay: float = 0.0
    capped_since: float | None = None


def validate_source_id(source_id: str) -> str:
    if not _SOURCE_ID.fullmatch(source_id):
        raise ValueError("source_id must be 1-128 characters of letters, digits, '.', '_' or '-'")
    return source_id


def normalize_fingerprint(fingerprint: str) -> str:
    match = _FINGERPRINT.fullmatch(fingerprint.strip())
    if match is None:
        raise ValueError("a relay fingerprint is 40 hex characters, optionally prefixed by '$'")
    return match.group(1).upper()


class CircuitManager:
    """Per-source circuit isolation, rotation budget, NEWNYM cooldown and dead-node backoff.

    State is guarded by a ``threading.Lock`` and no method blocks while holding it, so one
    manager serves both an event loop and Celery's worker threads.
    """

    def __init__(
        self,
        *,
        max_circuits_per_source: int = 3,
        cooldown_seconds: float = 60.0,
        backoff_base_seconds: float = BACKOFF_BASE_SECONDS,
        backoff_cap_seconds: float = BACKOFF_CAP_SECONDS,
        disable_after_cap_seconds: float = DISABLE_AFTER_CAP_SECONDS,
        circuit_window_seconds: float = CIRCUIT_WINDOW_SECONDS,
        fallback_policy: ClearnetFallbackPolicy | None = None,
        clock: Callable[[], float] = time.monotonic,
        rng: random.Random | None = None,
    ) -> None:
        if max_circuits_per_source < 1:
            raise ValueError("max_circuits_per_source must be >= 1")
        if cooldown_seconds < 0 or backoff_base_seconds <= 0:
            raise ValueError("cooldown must be >= 0 and the backoff base > 0")
        if backoff_cap_seconds < backoff_base_seconds:
            raise ValueError("the backoff cap must not be below the backoff base")
        self.max_circuits_per_source = max_circuits_per_source
        self.cooldown_seconds = float(cooldown_seconds)
        self.backoff_base_seconds = float(backoff_base_seconds)
        self.backoff_cap_seconds = float(backoff_cap_seconds)
        self.disable_after_cap_seconds = float(disable_after_cap_seconds)
        self.circuit_window_seconds = float(circuit_window_seconds)
        self.fallback_policy = fallback_policy or ClearnetFallbackPolicy()
        self._clock = clock
        self._rng = rng or random.SystemRandom()
        self._lock = threading.Lock()
        self._sources: dict[str, _SourceState] = {}
        self._excluded: set[str] = set()
        self._last_newnym: float | None = None

    @classmethod
    def from_settings(
        cls, settings: SharedSettings, *, fallback_policy: ClearnetFallbackPolicy | None = None
    ) -> Self:
        return cls(
            max_circuits_per_source=settings.tor_max_circuits_per_source,
            cooldown_seconds=settings.tor_circuit_cooldown_seconds,
            fallback_policy=fallback_policy,
        )

    def _state(self, source_id: str, now: float) -> _SourceState:
        state = self._sources.get(validate_source_id(source_id))
        if state is None:
            state = _SourceState()
            state.opened_at.append(now)
            self._sources[source_id] = state
        return state

    def _prune(self, state: _SourceState, now: float) -> None:
        while state.opened_at and now - state.opened_at[0] >= self.circuit_window_seconds:
            state.opened_at.popleft()

    @staticmethod
    def _credentials(source_id: str, generation: int) -> SocksCredentials:
        return SocksCredentials(
            username=f"sf:{source_id}:{generation}",
            password=f"g{generation}",
            generation=generation,
        )

    def credentials(self, source_id: str) -> SocksCredentials:
        """The SOCKS credentials of the source's current circuit."""
        with self._lock:
            state = self._state(source_id, self._clock())
            return self._credentials(source_id, state.generation)

    def rotate_source_circuit(self, source_id: str) -> SocksCredentials:
        """Moves one source onto a fresh circuit; no other source is affected.

        Raises ``CircuitExhaustedError`` once the source opened ``max_circuits_per_source``
        circuits inside the circuit window."""
        with self._lock:
            now = self._clock()
            state = self._state(source_id, now)
            self._prune(state, now)
            if len(state.opened_at) >= self.max_circuits_per_source:
                retry_after = state.opened_at[0] + self.circuit_window_seconds - now
                raise CircuitExhaustedError(
                    source_id, self.max_circuits_per_source, max(0.0, retry_after)
                )
            state.generation += 1
            state.opened_at.append(now)
            return self._credentials(source_id, state.generation)

    def active_circuits(self) -> int:
        """Circuits opened inside the window, summed over sources."""
        with self._lock:
            now = self._clock()
            for state in self._sources.values():
                self._prune(state, now)
            return sum(len(state.opened_at) for state in self._sources.values())

    def forget_source(self, source_id: str) -> None:
        with self._lock:
            self._sources.pop(source_id, None)

    # ------------------------------------------------ NEWNYM

    def newnym_cooldown_remaining(self) -> float:
        with self._lock:
            return self._newnym_remaining(self._clock())

    def _newnym_remaining(self, now: float) -> float:
        if self._last_newnym is None:
            return 0.0
        return max(0.0, self._last_newnym + self.cooldown_seconds - now)

    async def request_newnym(self, control_client: TorControlClient) -> None:
        """Sends ``SIGNAL NEWNYM``; raises ``CircuitInCooldownError`` inside the cooldown.

        The slot is claimed before the signal goes out so concurrent callers cannot both
        pass the check, and released again if the signal fails."""
        with self._lock:
            now = self._clock()
            remaining = self._newnym_remaining(now)
            if remaining > 0:
                raise CircuitInCooldownError("NEWNYM", remaining)
            previous, self._last_newnym = self._last_newnym, now
        try:
            await control_client.signal_newnym()
        except BaseException:
            with self._lock:
                if self._last_newnym == now:
                    self._last_newnym = previous
            raise

    # ------------------------------------------------ backoff and exclusion

    def _ceiling(self, failures: int) -> float:
        exponent = min(failures - 1, 63)
        return min(self.backoff_cap_seconds, self.backoff_base_seconds * (2.0**exponent))

    def record_failure(self, source_id: str, node_fingerprint: str | None = None) -> float:
        """Counts a failed attempt and returns the delay before the next one.

        The delay is exponential with equal jitter, ``[ceiling / 2, ceiling]``, so it keeps
        growing while staying spread out; a fingerprint joins the excluded-node set."""
        fingerprint = normalize_fingerprint(node_fingerprint) if node_fingerprint else None
        with self._lock:
            now = self._clock()
            state = self._state(source_id, now)
            state.consecutive_failures += 1
            ceiling = self._ceiling(state.consecutive_failures)
            delay = ceiling / 2 + self._rng.uniform(0, ceiling / 2)
            state.last_delay = delay
            state.retry_at = now + delay
            if ceiling >= self.backoff_cap_seconds and state.capped_since is None:
                state.capped_since = now
            if fingerprint is not None:
                self._excluded.add(fingerprint)
            return delay

    def record_success(self, source_id: str) -> None:
        with self._lock:
            state = self._state(source_id, self._clock())
            state.consecutive_failures = 0
            state.retry_at = 0.0
            state.last_delay = 0.0
            state.capped_since = None

    def failures(self, source_id: str) -> int:
        with self._lock:
            state = self._sources.get(validate_source_id(source_id))
            return state.consecutive_failures if state else 0

    def backoff_seconds(self, source_id: str) -> float:
        """Seconds the source must still wait before its next attempt."""
        with self._lock:
            state = self._sources.get(validate_source_id(source_id))
            if state is None:
                return 0.0
            return max(0.0, state.retry_at - self._clock())

    def backoff_cap_reached(self, source_id: str) -> bool:
        with self._lock:
            state = self._sources.get(validate_source_id(source_id))
            return state is not None and state.capped_since is not None

    def is_disabled(self, source_id: str) -> bool:
        """True once the source has been failing at the backoff cap for the disable window."""
        with self._lock:
            state = self._sources.get(validate_source_id(source_id))
            if state is None or state.capped_since is None:
                return False
            return self._clock() - state.capped_since >= self.disable_after_cap_seconds

    @property
    def excluded_nodes(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._excluded)

    def exclude_node(self, fingerprint: str) -> None:
        normalized = normalize_fingerprint(fingerprint)
        with self._lock:
            self._excluded.add(normalized)

    async def apply_excluded_nodes(self, control_client: TorControlClient) -> None:
        await control_client.set_excluded_nodes(self.excluded_nodes)


# ---------------------------------------------------------------- control port


@dataclass(frozen=True, slots=True)
class BootstrapPhase:
    progress: int
    tag: str
    summary: str
    severity: str


@dataclass(frozen=True, slots=True)
class _ReplyLine:
    code: str
    text: str
    data: tuple[str, ...] = ()


def quote_control_string(value: str) -> str:
    """A ControlPort QuotedString; CR and LF are refused because they would end the command."""
    if "\r" in value or "\n" in value:
        raise TorControlError("a control-port argument must not contain CR or LF")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def parse_bootstrap_phase(value: str) -> BootstrapPhase:
    """Parses ``NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done"``."""
    severity = value.split(" ", 1)[0] if value else ""
    fields = {
        key: raw[1:-1].replace('\\"', '"').replace("\\\\", "\\") if raw.startswith('"') else raw
        for key, raw in _BOOTSTRAP_FIELD.findall(value)
    }
    try:
        progress = int(fields["PROGRESS"])
    except (KeyError, ValueError) as exc:
        raise TorControlError("status/bootstrap-phase carries no PROGRESS") from exc
    return BootstrapPhase(
        progress=max(0, min(100, progress)),
        tag=fields.get("TAG", ""),
        summary=fields.get("SUMMARY", ""),
        severity=severity,
    )


class TorControlClient:
    """Asyncio client of the Tor ControlPort protocol.

    The password never appears in ``repr``, a log line or an exception: Tor's error text is
    scrubbed of it before it is raised. One command runs at a time on the connection."""

    __slots__ = (
        "_authenticated",
        "_host",
        "_io_lock",
        "_password",
        "_port",
        "_reader",
        "_timeout",
        "_writer",
    )

    def __init__(
        self,
        host: str,
        port: int,
        password: SecretStr | str | None = None,
        *,
        timeout: float = CONTROL_TIMEOUT_SECONDS,
    ) -> None:
        self._host = host
        self._port = port
        self._password = SecretStr(password) if isinstance(password, str) else password
        self._timeout = timeout
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._authenticated = False
        self._io_lock = asyncio.Lock()

    @classmethod
    def from_settings(
        cls, settings: SharedSettings, *, timeout: float = CONTROL_TIMEOUT_SECONDS
    ) -> Self:
        return cls(
            settings.tor_host,
            settings.tor_control_port,
            settings.tor_control_password,
            timeout=timeout,
        )

    def __repr__(self) -> str:
        return f"TorControlClient(host={self._host!r}, port={self._port}, password=***)"

    @property
    def address(self) -> str:
        return f"{self._host}:{self._port}"

    @property
    def timeout(self) -> float:
        return self._timeout

    async def __aenter__(self) -> Self:
        await self.connect()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    def _scrub(self, text: str) -> str:
        if self._password is not None:
            secret = self._password.get_secret_value()
            if secret:
                text = text.replace(secret, _MASK)
        return text[:DETAIL_LIMIT]

    async def connect(self) -> None:
        if self._writer is not None:
            return
        try:
            self._reader, self._writer = await asyncio.wait_for(
                asyncio.open_connection(self._host, self._port), timeout=self._timeout
            )
        except TimeoutError:
            raise TorControlError(f"control port did not accept within {self._timeout}s") from None
        except OSError as exc:
            raise TorControlError(f"control port unreachable: {type(exc).__name__}") from None

    async def close(self) -> None:
        writer, self._writer, self._reader = self._writer, None, None
        self._authenticated = False
        if writer is None:
            return
        try:
            if not writer.is_closing():
                writer.write(b"QUIT\r\n")
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), timeout=self._timeout)
        except (OSError, TimeoutError):
            pass

    async def _readline(self) -> str:
        assert self._reader is not None  # noqa: S101 - connect() ran under the same lock
        raw = await self._reader.readline()
        if not raw:
            raise TorControlError("control port closed the connection")
        return raw.decode("utf-8", errors="replace").rstrip("\r\n")

    async def _read_reply(self) -> list[_ReplyLine]:
        lines: list[_ReplyLine] = []
        while True:
            line = await self._readline()
            if len(line) < 4 or not line[:3].isdigit() or line[3] not in " -+":
                raise TorControlError("control port answered outside the protocol")
            code, sep, text = line[:3], line[3], line[4:]
            data: list[str] = []
            if sep == "+":
                while (chunk := await self._readline()) != ".":
                    data.append(chunk[1:] if chunk.startswith("..") else chunk)
            if code.startswith("6"):
                continue  # asynchronous event; this client subscribes to none
            lines.append(_ReplyLine(code, text, tuple(data)))
            if sep == " ":
                return lines

    async def _command(self, line: str, *, redacted: str | None = None) -> list[_ReplyLine]:
        shown = redacted or line.split(" ", 1)[0]
        async with self._io_lock:
            try:
                async with asyncio.timeout(self._timeout):
                    await self.connect()
                    assert self._writer is not None  # noqa: S101 - set by connect()
                    self._writer.write(line.encode("utf-8") + b"\r\n")
                    await self._writer.drain()
                    reply = await self._read_reply()
            except TimeoutError:
                await self.close()
                raise TorControlError(f"{shown} timed out after {self._timeout}s") from None
            except OSError as exc:
                await self.close()
                raise TorControlError(f"{shown} failed: {type(exc).__name__}") from None
        final = reply[-1]
        if not final.code.startswith("2"):
            raise TorControlError(self._scrub(f"{shown} refused: {final.code} {final.text}"))
        return reply

    async def authenticate(self) -> None:
        if self._authenticated:
            return
        secret = self._password.get_secret_value() if self._password is not None else ""
        command = f"AUTHENTICATE {quote_control_string(secret)}" if secret else "AUTHENTICATE"
        await self._command(command, redacted="AUTHENTICATE")
        self._authenticated = True

    async def get_info(self, *keys: str) -> dict[str, str]:
        if not keys or any(not re.fullmatch(r"[\w/.-]+", key) for key in keys):
            raise TorControlError("GETINFO keys must be non-empty and contain no whitespace")
        await self.authenticate()
        values: dict[str, str] = {}
        for line in await self._command("GETINFO " + " ".join(keys)):
            key, sep, value = line.text.partition("=")
            if sep and key in keys:
                values[key] = "\n".join(line.data) if line.data else value
        missing = [key for key in keys if key not in values]
        if missing:
            raise TorControlError(f"GETINFO answered without {', '.join(missing)}")
        return values

    async def bootstrap_phase(self) -> BootstrapPhase:
        info = await self.get_info("status/bootstrap-phase")
        return parse_bootstrap_phase(info["status/bootstrap-phase"])

    async def built_circuits(self) -> int:
        status = (await self.get_info("circuit-status"))["circuit-status"]
        return sum(1 for row in status.splitlines() if row.split(" ")[1:2] == ["BUILT"])

    async def signal_newnym(self) -> None:
        await self.authenticate()
        await self._command("SIGNAL NEWNYM")

    async def set_excluded_nodes(self, fingerprints: Iterable[str]) -> None:
        nodes = sorted({normalize_fingerprint(fp) for fp in fingerprints})
        await self.authenticate()
        if nodes:
            await self._command("SETCONF ExcludeNodes=" + ",".join(f"${fp}" for fp in nodes))
        else:
            await self._command("RESETCONF ExcludeNodes")


# ---------------------------------------------------------------- httpx


ClientFactory = Callable[[str | None], httpx.AsyncClient]

# Failures that mean the circuit or a relay on it is bad, as opposed to the target answering.
_CIRCUIT_FAILURES: Final = (
    httpx.ProxyError,
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.RemoteProtocolError,
    httpx.ReadTimeout,
)


# Dropped from a capped response: its body is already decoded and truncated.
_BODY_FRAMING_HEADERS: Final = frozenset(
    {"content-encoding", "content-length", "transfer-encoding"}
)


async def _stream_capped(
    client: httpx.AsyncClient, url: str | httpx.URL, max_bytes: int, kwargs: dict[str, Any]
) -> httpx.Response:
    body = bytearray()
    async with client.stream("GET", url, **kwargs) as response:
        async for chunk in response.aiter_bytes():
            body.extend(chunk)
            if len(body) >= max_bytes:
                break
        headers = [
            (name, value)
            for name, value in response.headers.multi_items()
            if name.lower() not in _BODY_FRAMING_HEADERS
        ]
        return httpx.Response(
            response.status_code,
            headers=headers,
            content=bytes(body[:max_bytes]),
            request=response.request,
        )


def socks_proxy_url(settings: SharedSettings, credentials: SocksCredentials) -> str:
    """``socks5h://`` makes Tor resolve the host, so no DNS query leaves the worker."""
    user = quote(credentials.username, safe="")
    password = quote(credentials.password, safe="")
    return f"socks5h://{user}:{password}@{settings.tor_host}:{settings.tor_socks_port}"


class TorHttpClient:
    """httpx client for one source, routed through its own isolated Tor circuit.

    A SOCKS or transport failure records a failure, rotates the source's circuit and retries
    up to ``max_attempts``. A request inside the source's backoff raises
    ``CircuitInCooldownError``; a disabled source raises ``SourceDisabledError``."""

    def __init__(
        self,
        settings: SharedSettings,
        circuit_manager: CircuitManager,
        source_id: str,
        *,
        fallback_policy: ClearnetFallbackPolicy | None = None,
        timeout: float = 30.0,
        max_attempts: int = 2,
        client_factory: ClientFactory | None = None,
    ) -> None:
        if max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        self._settings = settings
        self._manager = circuit_manager
        self._source_id = validate_source_id(source_id)
        self._policy = fallback_policy or circuit_manager.fallback_policy
        self._timeout = timeout
        self._max_attempts = max_attempts
        self._factory = client_factory or self._default_factory
        self._client: httpx.AsyncClient | None = None
        self._client_generation: int | None = None
        self._clearnet: httpx.AsyncClient | None = None

    def __repr__(self) -> str:
        return f"TorHttpClient(source_id={self._source_id!r})"

    def _default_factory(self, proxy: str | None) -> httpx.AsyncClient:
        return httpx.AsyncClient(proxy=proxy, timeout=self._timeout, trust_env=False)

    @property
    def source_id(self) -> str:
        return self._source_id

    def proxy_url(self) -> str:
        return socks_proxy_url(self._settings, self._manager.credentials(self._source_id))

    async def _tor_client(self) -> httpx.AsyncClient:
        credentials = self._manager.credentials(self._source_id)
        if self._client is None or self._client_generation != credentials.generation:
            if self._client is not None:
                await self._client.aclose()
            self._client = self._factory(socks_proxy_url(self._settings, credentials))
            self._client_generation = credentials.generation
        return self._client

    async def request(self, method: str, url: str | httpx.URL, **kwargs: Any) -> httpx.Response:
        async def send(client: httpx.AsyncClient) -> httpx.Response:
            return await client.request(method, url, **kwargs)

        return await self._dispatch(url, send)

    async def get_capped(
        self, url: str | httpx.URL, *, max_bytes: int, **kwargs: Any
    ) -> httpx.Response:
        """GET that stops reading the body at ``max_bytes``; the rest is never downloaded.

        Same circuit, backoff and fallback rules as ``request``. The returned response holds
        the decoded, truncated body, framed by its own content-length."""
        if max_bytes < 1:
            raise ValueError("max_bytes must be >= 1")

        async def send(client: httpx.AsyncClient) -> httpx.Response:
            return await _stream_capped(client, url, max_bytes, kwargs)

        return await self._dispatch(url, send)

    async def _dispatch(
        self,
        url: str | httpx.URL,
        send: Callable[[httpx.AsyncClient], Awaitable[httpx.Response]],
    ) -> httpx.Response:
        source = self._source_id
        if self._manager.is_disabled(source):
            raise SourceDisabledError(source)
        if self._policy.permits(url, backoff_cap_reached=self._manager.backoff_cap_reached(source)):
            return await send(self._clearnet_client(url))
        wait = self._manager.backoff_seconds(source)
        if wait > 0:
            raise CircuitInCooldownError(f"source {source}", wait)

        last: httpx.TransportError | None = None
        for attempt in range(self._max_attempts):
            client = await self._tor_client()
            try:
                response = await send(client)
            except _CIRCUIT_FAILURES as exc:
                last = exc
                self._manager.record_failure(source)
                if attempt + 1 >= self._max_attempts:
                    break
                try:
                    self._manager.rotate_source_circuit(source)
                except CircuitExhaustedError:
                    break
                continue
            self._manager.record_success(source)
            return response

        if not self._manager.backoff_cap_reached(source):
            raise TorError(
                f"request for source {source} failed over Tor: {type(last).__name__}"
            ) from last
        if not self._policy.enabled:
            raise BackoffCapReachedError(source, self._manager.backoff_cap_seconds) from last
        try:
            self._policy.check(url, backoff_cap_reached=True)
        except ClearnetFallbackForbiddenError as forbidden:
            raise forbidden from last
        return await send(self._clearnet_client(url))

    def _clearnet_client(self, url: str | httpx.URL) -> httpx.AsyncClient:
        self._policy.check(
            url, backoff_cap_reached=self._manager.backoff_cap_reached(self._source_id)
        )
        if self._clearnet is None:
            self._clearnet = self._factory(None)
        return self._clearnet

    async def request_clearnet(
        self, method: str, url: str | httpx.URL, **kwargs: Any
    ) -> httpx.Response:
        """Direct request, allowed only by the fallback policy; never for a ``.onion`` host."""
        return await self._clearnet_client(url).request(method, url, **kwargs)

    async def get(self, url: str | httpx.URL, **kwargs: Any) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def head(self, url: str | httpx.URL, **kwargs: Any) -> httpx.Response:
        return await self.request("HEAD", url, **kwargs)

    async def aclose(self) -> None:
        for client in (self._client, self._clearnet):
            if client is not None:
                await client.aclose()
        self._client = self._clearnet = None
        self._client_generation = None

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()


# ---------------------------------------------------------------- playwright


@dataclass(frozen=True, slots=True)
class PlaywrightTorConfig:
    proxy: dict[str, str] = field(repr=False)
    launch_args: list[str]

    @property
    def server(self) -> str:
        return self.proxy["server"]


def build_playwright_proxy(
    source_id: str, circuit_manager: CircuitManager, settings: SharedSettings
) -> PlaywrightTorConfig:
    """Playwright's ``proxy=`` dict and Chromium launch args for one source's circuit.

    Playwright accepts only ``socks5://``; browsers resolve host names through a SOCKS5
    proxy themselves, so DNS still goes through Tor."""
    credentials = circuit_manager.credentials(source_id)
    server = f"socks5://{settings.tor_host}:{settings.tor_socks_port}"
    return PlaywrightTorConfig(
        proxy={
            "server": server,
            "username": credentials.username,
            "password": credentials.password,
        },
        launch_args=[f"--proxy-server={server}"],
    )


# ---------------------------------------------------------------- health


def _status(
    settings: SharedSettings,
    circuit_manager: CircuitManager | None,
    **values: Any,
) -> TorHealthStatus:
    return TorHealthStatus(
        enabled=settings.tor_enabled,
        socks_port=settings.tor_socks_port,
        http_tunnel_port=settings.tor_http_tunnel_port,
        excluded_nodes=len(circuit_manager.excluded_nodes) if circuit_manager else 0,
        newnym_cooldown_remaining_s=(
            round(circuit_manager.newnym_cooldown_remaining(), 3) if circuit_manager else 0.0
        ),
        clearnet_fallback_enabled=(
            circuit_manager.fallback_policy.enabled if circuit_manager else False
        ),
        **values,
    )


def _describe(exc: BaseException, settings: SharedSettings) -> str:
    message = str(exc).replace("\n", " ").strip()
    text = f"{type(exc).__name__}: {message}" if message else type(exc).__name__
    password = settings.tor_control_password
    if password is not None and password.get_secret_value():
        text = text.replace(password.get_secret_value(), _MASK)
    host = settings.tor_host.strip()
    if host:
        text = text.replace(f"{host}:{settings.tor_control_port}", _MASK).replace(host, _MASK)
    return text[:DETAIL_LIMIT]


async def check_tor_health(
    settings: SharedSettings,
    circuit_manager: CircuitManager | None = None,
    control_client: TorControlClient | None = None,
    *,
    timeout_s: float = HEALTH_TIMEOUT_SECONDS,
) -> TorHealthStatus:
    """Bootstrap progress and circuit counts over the ControlPort; never raises.

    A ``control_client`` passed in stays open; one built here from settings is closed."""
    if not settings.tor_enabled:
        return _status(
            settings, circuit_manager, status="unconfigured", detail="TOR_ENABLED is false"
        )
    if control_client is None and settings.tor_control_password is None:
        return _status(
            settings,
            circuit_manager,
            status="unconfigured",
            detail="TOR_CONTROL_PASSWORD is not set",
        )
    owned = control_client is None
    client = control_client or TorControlClient.from_settings(settings, timeout=timeout_s)
    try:
        async with asyncio.timeout(timeout_s):
            phase = await client.bootstrap_phase()
            circuits = await client.built_circuits()
    except TimeoutError:
        return _status(
            settings, circuit_manager, status="error", detail=f"timeout after {timeout_s}s"
        )
    except Exception as exc:
        return _status(settings, circuit_manager, status="error", detail=_describe(exc, settings))
    finally:
        if owned:
            await client.close()
    done = phase.progress >= 100
    return _status(
        settings,
        circuit_manager,
        status="ok" if done else "bootstrapping",
        bootstrap_progress=phase.progress,
        active_circuits=circuits,
        detail=None if done else (phase.summary or phase.tag or None),
    )


__all__ = [
    "BACKOFF_CAP_SECONDS",
    "DISABLE_AFTER_CAP_SECONDS",
    "BackoffCapReachedError",
    "BootstrapPhase",
    "CircuitExhaustedError",
    "CircuitInCooldownError",
    "CircuitManager",
    "ClearnetFallbackForbiddenError",
    "ClearnetFallbackPolicy",
    "PlaywrightTorConfig",
    "SocksCredentials",
    "SourceDisabledError",
    "TorControlClient",
    "TorControlError",
    "TorError",
    "TorHealthStatus",
    "TorHttpClient",
    "build_playwright_proxy",
    "check_tor_health",
    "is_onion",
    "normalize_fingerprint",
    "parse_bootstrap_phase",
    "quote_control_string",
    "socks_proxy_url",
    "target_host",
    "validate_source_id",
]
