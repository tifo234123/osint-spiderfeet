"""Adversarial tests for the Tor subsystem (sentinelforge_shared.tor).

These stress the security boundaries: onion-host clearnet bypass, dead-node
backoff/disable, NEWNYM flooding, per-source circuit exhaustion, and ControlPort
protocol injection / secret hygiene.

Every fake password uses the ``DO-NOT-LEAK-`` prefix so gitleaks stays green.
"""

from __future__ import annotations

import asyncio
import struct
from collections.abc import AsyncIterator, Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from sentinelforge_shared.config import SharedSettings
from sentinelforge_shared.tor import (
    BACKOFF_CAP_SECONDS,
    DISABLE_AFTER_CAP_SECONDS,
    BackoffCapReachedError,
    CircuitExhaustedError,
    CircuitInCooldownError,
    CircuitManager,
    ClearnetFallbackForbiddenError,
    ClearnetFallbackPolicy,
    SocksCredentials,
    SourceDisabledError,
    TorControlClient,
    TorControlError,
    TorError,
    TorHttpClient,
    check_tor_health,
    is_onion,
    quote_control_string,
    socks_proxy_url,
    target_host,
)

PASSWORD = "DO-NOT-LEAK-Tq8Vn2Lx5Rb7Kw3Z"
ONION = "http://exampleonionservicexyzexampleonionservicexyzabcd.onion/page"
CLEARNET = "https://clearnet.example.com/feed"


class FakeClock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class MaxRandom:
    def uniform(self, a: float, b: float) -> float:
        return b


def manager(clock: FakeClock | None = None, **kwargs: Any) -> CircuitManager:
    return CircuitManager(clock=clock or FakeClock(), rng=MaxRandom(), **kwargs)


def tor_settings(**overrides: Any) -> SharedSettings:
    values: dict[str, Any] = {
        "tor_host": "127.0.0.1",
        "tor_control_password": PASSWORD,
        "tor_socks_port": 9050,
        "tor_control_port": 9051,
    }
    values.update(overrides)
    return SharedSettings(_env_file=None, **values)


# ---------------------------------------------------------------- fake ControlPort


@dataclass
class FakeControlPort:
    password: str = PASSWORD
    progress: int = 100
    summary: str = "Done"
    echo_auth_failure: bool = False
    hang: bool = False
    fail_newnym: bool = False
    circuits: tuple[str, ...] = (
        f"1 BUILT ${'A' * 40}~relay1,${'A' * 40}~relay2 PURPOSE=GENERAL",
        "2 EXTENDED $" + "B" * 40 + "~relay3 PURPOSE=GENERAL",
        f"3 BUILT ${'A' * 40}~relay4 PURPOSE=GENERAL",
    )
    commands: list[str] = field(default_factory=list)
    connections: int = 0
    server: asyncio.Server | None = None

    async def start(self) -> FakeControlPort:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        authenticated = False
        try:
            while raw := await reader.readline():
                line = raw.decode().rstrip("\r\n")
                self.commands.append(line)
                if self.hang:
                    await reader.read()
                    break
                reply, authenticated, close = self._reply(line, authenticated)
                writer.write(reply.encode())
                await writer.drain()
                if close:
                    break
        except ConnectionError:
            pass
        finally:
            writer.close()

    def _reply(self, line: str, authenticated: bool) -> tuple[str, bool, bool]:
        verb = line.split(" ", 1)[0]
        if verb == "QUIT":
            return "250 closing connection\r\n", authenticated, True
        if verb == "AUTHENTICATE":
            if line == f"AUTHENTICATE {quote_control_string(self.password)}":
                return "250 OK\r\n", True, False
            text = f" {line}" if self.echo_auth_failure else ""
            return f"515 Authentication failed{text}\r\n", False, True
        if not authenticated:
            return "514 Authentication required.\r\n", False, True
        if line == "GETINFO status/bootstrap-phase":
            tag = "done" if self.progress >= 100 else "loading_descriptors"
            value = f'NOTICE BOOTSTRAP PROGRESS={self.progress} TAG={tag} SUMMARY="{self.summary}"'
            return (
                "650 STATUS_CLIENT NOTICE CIRCUIT_ESTABLISHED\r\n"
                f"250-status/bootstrap-phase={value}\r\n250 OK\r\n",
                True,
                False,
            )
        if line == "GETINFO circuit-status":
            body = "".join(f"{row}\r\n" for row in self.circuits)
            return f"250+circuit-status=\r\n{body}.\r\n250 OK\r\n", True, False
        if line == "SIGNAL NEWNYM":
            if self.fail_newnym:
                return "552 Unrecognized signal\r\n", True, False
            return "250 OK\r\n", True, False
        if verb in {"SETCONF", "RESETCONF"}:
            return "250 OK\r\n", True, False
        return f'510 Unrecognized command "{verb}"\r\n', True, False


@pytest.fixture
async def control() -> AsyncIterator[FakeControlPort]:
    fake = await FakeControlPort().start()
    yield fake
    await fake.stop()


def client_for(
    fake: FakeControlPort, password: str | None = PASSWORD, timeout: float = 2.0
) -> TorControlClient:
    return TorControlClient("127.0.0.1", fake.port, password, timeout=timeout)


# ---------------------------------------------------------------- fake SOCKS5 proxy


@dataclass
class SocksRequest:
    username: str
    password: str
    atyp: int
    host: str
    port: int


@dataclass
class FakeSocks5:
    failures: int = 0
    fail_with: int = 0x04
    requests: list[SocksRequest] = field(default_factory=list)
    port: int = 0
    server: asyncio.Server | None = None

    async def start(self) -> FakeSocks5:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            _version, count = await reader.readexactly(2)
            methods = await reader.readexactly(count)
            if 0x02 not in methods:
                writer.write(b"\x05\xff")
                return
            writer.write(b"\x05\x02")
            await writer.drain()
            _auth_version, ulen = await reader.readexactly(2)
            username = (await reader.readexactly(ulen)).decode()
            (plen,) = await reader.readexactly(1)
            password = (await reader.readexactly(plen)).decode()
            writer.write(b"\x01\x00")
            await writer.drain()
            _v, _cmd, _rsv, atyp = await reader.readexactly(4)
            if atyp == 0x03:
                (hlen,) = await reader.readexactly(1)
                host = (await reader.readexactly(hlen)).decode()
            elif atyp == 0x01:
                host = ".".join(str(b) for b in await reader.readexactly(4))
            else:
                host = (await reader.readexactly(16)).hex()
            (port,) = struct.unpack("!H", await reader.readexactly(2))
            self.requests.append(SocksRequest(username, password, atyp, host, port))
            if len(self.requests) <= self.failures:
                writer.write(bytes([5, self.fail_with, 0, 1, 0, 0, 0, 0, 0, 0]))
                await writer.drain()
                return
            writer.write(bytes([5, 0, 0, 1, 127, 0, 0, 1, 0, 80]))
            await writer.drain()
            while (await reader.readline()) not in (b"\r\n", b""):
                pass
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nonion")
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()


@pytest.fixture
async def socks() -> AsyncIterator[FakeSocks5]:
    fake = await FakeSocks5().start()
    yield fake
    await fake.stop()


# ---------------------------------------------------------------- httpx mocks


def mock_factory(
    tor_handler: Callable[[httpx.Request], httpx.Response],
    clearnet_handler: Callable[[httpx.Request], httpx.Response] | None = None,
) -> tuple[Callable[[str | None], httpx.AsyncClient], list[str | None]]:
    built: list[str | None] = []

    def unexpected(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"clearnet request to {request.url}")

    def factory(proxy: str | None) -> httpx.AsyncClient:
        built.append(proxy)
        handler = tor_handler if proxy else (clearnet_handler or unexpected)
        return httpx.AsyncClient(transport=httpx.MockTransport(handler))

    return factory, built


def tor_down(request: httpx.Request) -> httpx.Response:
    raise httpx.ProxyError("SOCKS5 host unreachable", request=request)


def clearnet_direct(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text="direct")


def capped(clock: FakeClock, *, fallback: bool) -> CircuitManager:
    circuits = manager(
        clock,
        backoff_base_seconds=1,
        backoff_cap_seconds=2,
        fallback_policy=ClearnetFallbackPolicy(enabled=fallback),
    )
    circuits.record_failure("src")
    circuits.record_failure("src")
    clock.advance(10)
    assert circuits.backoff_cap_reached("src")
    return circuits


# ================================================================
# 1. Onion leak / bypass attacks against ClearnetFallbackPolicy
# ================================================================


@pytest.mark.parametrize(
    "target",
    [
        ONION,
        "HTTP://HOST.ONION:8080/",
        "http://host.onion./",
        "http://host.onion:8080/",
        "http://sub.example.onion/x",
        "http://user:pass@sub.host.onion/x",
        httpx.URL("http://abcdefghijklmnop.onion/"),
        "host.onion:8080",
        "HOST.ONION",
        "host.onion.",
        "sub.example.onion",
    ],
)
def test_fallback_policy_never_leaks_an_onion_target_even_when_enabled(
    target: str | httpx.URL,
) -> None:
    policy = ClearnetFallbackPolicy(enabled=True)
    assert is_onion(target), f"{target!r} must be recognised as an onion host"
    assert target_host(target).endswith(".onion") or target_host(target) == "onion"
    with pytest.raises(ClearnetFallbackForbiddenError, match="only over Tor"):
        policy.check(target, backoff_cap_reached=True)
    assert not policy.permits(target, backoff_cap_reached=True)


def test_fallback_policy_refuses_onion_at_the_backoff_cap_with_fallback_enabled() -> None:
    clock = FakeClock()
    circuits = capped(clock, fallback=True)
    assert circuits.backoff_cap_reached("src")
    policy = circuits.fallback_policy
    assert policy.enabled is True
    with pytest.raises(ClearnetFallbackForbiddenError, match="only over Tor"):
        policy.check(ONION, backoff_cap_reached=True)
    assert not policy.permits(ONION, backoff_cap_reached=True)


def test_fallback_policy_rejects_clearnet_when_not_at_cap() -> None:
    policy = ClearnetFallbackPolicy(enabled=True)
    with pytest.raises(ClearnetFallbackForbiddenError, match="backoff cap"):
        policy.check(CLEARNET, backoff_cap_reached=False)


def test_target_host_normalises_case_trailing_dot_and_bare_hosts() -> None:
    assert target_host("HTTP://HOST.ONION:8080/") == "host.onion"
    assert target_host("http://host.onion./") == "host.onion"
    assert target_host("host.onion:8080") == "host.onion"
    assert target_host("HOST.ONION") == "host.onion"  # endswith(".onion") -> onion host
    assert target_host("sub.example.onion") == "sub.example.onion"
    assert is_onion("HTTP://HOST.ONION:8080/")
    assert is_onion("http://host.onion./")
    assert is_onion("host.onion:8080")
    # A clearnet lookalike ending in ".evil.com" is NOT an onion service.
    assert not is_onion("http://host.onion.evil.com/")


# ================================================================
# 2. Hostile / dead onion node simulation
# ================================================================


async def test_dead_onion_node_backoff_grows_caps_and_disables_without_clearnet_leak(
    socks: FakeSocks5,
) -> None:
    socks.failures = 10
    clock = FakeClock()
    # Fallback disabled: Tor failures must surface, never fall back to clearnet.
    circuits = manager(
        clock,
        backoff_base_seconds=1,
        backoff_cap_seconds=2,
        fallback_policy=ClearnetFallbackPolicy(enabled=False),
    )
    settings = tor_settings(tor_socks_port=socks.port)
    factory, built = mock_factory(tor_down, clearnet_direct)

    async with TorHttpClient(
        settings, circuits, "victim", max_attempts=1, client_factory=factory
    ) as client:
        # One attempt: Tor is down, the cap is not yet reached -> TorError.
        with pytest.raises(TorError, match="failed over Tor"):
            await client.get(CLEARNET)
        assert circuits.failures("victim") == 1

        # Inside the backoff window nothing is sent over Tor or clearnet.
        with pytest.raises(CircuitInCooldownError):
            await client.get(CLEARNET)

    # Grow to the cap through repeated failures, then let the cooldown elapse.
    while not circuits.backoff_cap_reached("victim"):
        circuits.record_failure("victim")
    assert circuits.backoff_cap_reached("victim")
    clock.advance(3)  # wait == 0 so the request reaches the Tor-attempt path

    # At the cap with fallback disabled: BackoffCapReachedError, no clearnet.
    n_before = len(built)
    async with TorHttpClient(
        settings, circuits, "victim", max_attempts=1, client_factory=factory
    ) as client:
        with pytest.raises(BackoffCapReachedError):
            await client.get(CLEARNET)
    assert len(built) == n_before + 1  # one Tor attempt, no clearnet
    assert None not in built  # no clearnet leak

    # Even with fallback enabled and the cap reached, an onion target never
    # falls back to clearnet.
    enabled = manager(
        clock,
        backoff_base_seconds=1,
        backoff_cap_seconds=2,
        fallback_policy=ClearnetFallbackPolicy(enabled=True),
    )
    while not enabled.backoff_cap_reached("victim"):
        enabled.record_failure("victim")
    clock.advance(3)  # wait == 0 so the onion request reaches the policy check
    async with TorHttpClient(
        settings, enabled, "victim", max_attempts=1, client_factory=factory
    ) as client:
        with pytest.raises(ClearnetFallbackForbiddenError, match="only over Tor"):
            await client.get(ONION)
    assert None not in built


async def test_source_disabled_after_24h_at_cap_sends_nothing(socks: FakeSocks5) -> None:
    socks.failures = 10
    clock = FakeClock()
    circuits = manager(
        clock,
        backoff_base_seconds=1,
        backoff_cap_seconds=2,
        fallback_policy=ClearnetFallbackPolicy(enabled=False),
    )
    settings = tor_settings(tor_socks_port=socks.port)
    factory, built = mock_factory(tor_down, clearnet_direct)

    async with TorHttpClient(
        settings, circuits, "victim", max_attempts=1, client_factory=factory
    ) as client:
        with pytest.raises(TorError):
            await client.get(CLEARNET)
    while not circuits.backoff_cap_reached("victim"):
        circuits.record_failure("victim")

    clock.advance(DISABLE_AFTER_CAP_SECONDS - 1)
    assert not circuits.is_disabled("victim")
    clock.advance(1)
    assert circuits.is_disabled("victim")

    # A disabled source sends nothing: snapshot the request log before and after.
    n_before = len(built)
    async with TorHttpClient(
        settings, circuits, "victim", max_attempts=1, client_factory=factory
    ) as client:
        with pytest.raises(SourceDisabledError):
            await client.get(CLEARNET)
    assert len(built) == n_before
    assert None not in built  # no clearnet leak


async def test_backoff_never_exceeds_the_six_hour_cap() -> None:
    clock = FakeClock()
    circuits = manager(clock)
    delays = [circuits.record_failure("s") for _ in range(200)]
    assert max(delays) == BACKOFF_CAP_SECONDS
    assert all(d <= BACKOFF_CAP_SECONDS for d in delays)
    assert circuits.backoff_cap_reached("s")


async def test_circuit_failure_rotates_only_the_failing_source(socks: FakeSocks5) -> None:
    socks.failures = 1
    settings = tor_settings(tor_socks_port=socks.port)
    circuits = manager()
    bystander = circuits.credentials("bystander")

    async with TorHttpClient(settings, circuits, "src") as client:
        response = await client.get(ONION)

    assert response.status_code == 200
    assert [r.username for r in socks.requests] == ["sf:src:0", "sf:src:1"]
    assert circuits.credentials("bystander") == bystander
    assert circuits.failures("src") == 0


# ================================================================
# 3. NEWNYM storm / cooldown attack
# ================================================================


async def test_newnym_storm_sends_one_signal_per_cooldown_window(
    control: FakeControlPort,
) -> None:
    clock = FakeClock()
    circuits = manager(clock, cooldown_seconds=60)
    async with client_for(control) as client:
        results = await asyncio.gather(
            *(circuits.request_newnym(client) for _ in range(20)), return_exceptions=True
        )
    successes = [r for r in results if r is None]
    failures = [r for r in results if r is not None]
    assert len(successes) == 1
    assert all(isinstance(r, CircuitInCooldownError) for r in failures)
    assert control.commands.count("SIGNAL NEWNYM") == 1

    # While cooling down, every further burst is blocked.
    for _ in range(10):
        with pytest.raises(CircuitInCooldownError):
            await circuits.request_newnym(client)
    assert control.commands.count("SIGNAL NEWNYM") == 1

    # After the window elapses, exactly one more signal is allowed.
    clock.advance(60)
    await circuits.request_newnym(client)
    assert control.commands.count("SIGNAL NEWNYM") == 2


async def test_concurrent_newnym_claims_the_slot_before_signalling(
    control: FakeControlPort,
) -> None:
    circuits = manager(cooldown_seconds=60)
    async with client_for(control) as client:
        results = await asyncio.gather(
            *(circuits.request_newnym(client) for _ in range(8)), return_exceptions=True
        )
    assert sum(r is None for r in results) == 1
    assert all(isinstance(r, CircuitInCooldownError) for r in results if r is not None)
    assert control.commands.count("SIGNAL NEWNYM") == 1


async def test_failed_newnym_does_not_consume_the_cooldown_slot(
    control: FakeControlPort,
) -> None:
    control.fail_newnym = True
    circuits = manager(cooldown_seconds=60)
    async with client_for(control) as client:
        with pytest.raises(TorControlError, match="552"):
            await circuits.request_newnym(client)
    # A failed NEWNYM must not start the cooldown: the source can retry immediately.
    assert circuits.newnym_cooldown_remaining() == 0.0
    # One signal was attempted and refused.
    assert control.commands.count("SIGNAL NEWNYM") == 1


# ================================================================
# 4. Circuit exhaustion & per-source isolation
# ================================================================


def test_exhausting_source_a_blocks_only_source_a_source_b_still_isolated() -> None:
    clock = FakeClock()
    circuits = manager(clock, max_circuits_per_source=3, circuit_window_seconds=600)

    circuits.credentials("source-a")
    clock.advance(100)
    circuits.rotate_source_circuit("source-a")
    circuits.rotate_source_circuit("source-a")

    with pytest.raises(CircuitExhaustedError) as exc:
        circuits.rotate_source_circuit("source-a")
    assert exc.value.source_id == "source-a"
    assert exc.value.max_circuits == 3
    assert exc.value.retry_after_seconds == pytest.approx(500)

    # Source B is unaffected and obtains fresh isolated credentials.
    creds_b = circuits.rotate_source_circuit("source-b")
    assert creds_b.username == "sf:source-b:1"
    assert circuits.credentials("source-b") == creds_b
    assert circuits.credentials("source-a").username == "sf:source-a:2"

    # Source A recovers after its window elapses while B keeps its circuit.
    clock.advance(600)
    assert circuits.rotate_source_circuit("source-a").username == "sf:source-a:3"
    assert circuits.credentials("source-b") == creds_b


def test_source_ids_cannot_forge_another_sources_credentials() -> None:
    circuits = manager()
    with pytest.raises(ValueError, match="source_id"):
        circuits.credentials("source-a:0")  # colon could mimic the "sf:a:g" pattern
    with pytest.raises(ValueError, match="source_id"):
        circuits.credentials("source-a sf:source-b:0")  # space injection
    legit = circuits.credentials("source-a")
    assert legit.username == "sf:source-a:0"
    assert "password" not in repr(legit)


def test_concurrent_rotations_respect_the_per_source_budget() -> None:
    circuits = CircuitManager(max_circuits_per_source=5, circuit_window_seconds=3600)
    circuits.credentials("src")

    def rotate(_: int) -> bool:
        try:
            circuits.rotate_source_circuit("src")
        except CircuitExhaustedError:
            return False
        return True

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(rotate, range(64)))

    assert results.count(True) == 4
    assert circuits.credentials("src").generation == 4


# ================================================================
# 5. ControlPort protocol injection & secret hygiene
# ================================================================


def test_quote_control_string_refuses_line_breaks_and_escapes_secrets() -> None:
    secret = 'DO-NOT-LEAK-pw"with\\back\r\nSIGNAL SHUTDOWN'
    with pytest.raises(TorControlError, match="CR or LF"):
        quote_control_string(secret)
    safe = quote_control_string('DO-NOT-LEAK-pw"quote\\back')
    assert safe == '"DO-NOT-LEAK-pw\\"quote\\\\back"'


async def test_password_with_quotes_backslashes_is_scrubbed_from_auth_errors(
    control: FakeControlPort,
) -> None:
    nasty = 'DO-NOT-LEAK-pw"quote\\backslash'
    control.echo_auth_failure = True
    control.password = nasty
    wrong = "DO-NOT-LEAK-wrong-Hk2Pq9Xs"
    client = TorControlClient("127.0.0.1", control.port, wrong, timeout=2.0)
    try:
        with pytest.raises(TorControlError, match="515") as exc:
            await client.authenticate()
        message = str(exc.value) + repr(exc.value)
        assert nasty not in message
        assert wrong not in message
        assert PASSWORD not in message
        assert "***" in message
    finally:
        await client.close()


async def test_health_detail_never_carries_the_control_password(control: FakeControlPort) -> None:
    control.echo_auth_failure = True
    control.password = "DO-NOT-LEAK-other-Mz4Wq8Rt"
    settings = tor_settings(tor_control_port=control.port)

    health = await check_tor_health(settings)

    assert health.status == "error"
    assert health.detail is not None
    assert "515" in health.detail
    json_dump = health.model_dump_json()
    assert control.password not in json_dump
    assert PASSWORD not in json_dump
    assert "DO-NOT-LEAK" not in json_dump


async def test_malformed_control_port_banner_raises_without_leaking_secret(
    control: FakeControlPort,
) -> None:
    # A garbage answer breaks the protocol; the error must be a scrubbed TorControlError.
    control.summary = 'DO-NOT-LEAK-banner"with\\newline\r\nSIGNAL HALT'
    client = client_for(control)
    try:
        with pytest.raises(TorControlError):
            await client.bootstrap_phase()
    finally:
        await client.close()
    text = str(control.commands[-1]) if control.commands else ""
    assert PASSWORD not in text


def test_control_client_repr_hides_the_password() -> None:
    client = TorControlClient("tor", 9051, SecretStr(PASSWORD))
    assert PASSWORD not in repr(client)
    assert PASSWORD not in str(client)
    creds = SocksCredentials("sf:a:0", "g0", 0)
    socks_url = socks_proxy_url(tor_settings(tor_host="tor"), creds)
    assert PASSWORD not in socks_url
    assert "sf%3Aa%3A0" in socks_url


# ================================================================
# 6. Streaming body bomb against get_capped
# ================================================================


class CountingBomb(httpx.AsyncByteStream):
    def __init__(self, chunk: bytes, count: int) -> None:
        self._chunk = chunk
        self._count = count
        self.bytes_yielded = 0
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for _ in range(self._count):
            self.bytes_yielded += len(self._chunk)
            yield self._chunk

    async def aclose(self) -> None:
        self.closed = True


async def test_get_capped_stops_reading_an_oversized_stream_at_max_bytes() -> None:
    chunk = b"x" * 65_536
    bomb = CountingBomb(chunk, 1_000)  # ~64 MiB on offer
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            headers={"content-type": "text/html", "content-length": str(65_536 * 1_000)},
            stream=bomb,
        )

    factory, built = mock_factory(handler)
    async with TorHttpClient(tor_settings(), manager(), "src", client_factory=factory) as client:
        response = await client.get_capped(ONION, max_bytes=524_288, follow_redirects=False)

    assert response.status_code == 200
    assert response.content == b"x" * 524_288
    assert response.headers["content-length"] == "524288"
    assert response.headers["content-type"] == "text/html"
    assert bomb.bytes_yielded <= 524_288 + 65_536
    assert bomb.closed
    assert len(seen) == 1
    assert built
    assert None not in built


async def test_get_capped_shares_the_circuit_failure_and_cooldown_rules() -> None:
    clock = FakeClock()
    circuits = manager(clock)
    factory, built = mock_factory(tor_down, clearnet_direct)
    async with TorHttpClient(
        tor_settings(), circuits, "src", max_attempts=2, client_factory=factory
    ) as client:
        with pytest.raises(TorError, match="failed over Tor"):
            await client.get_capped(ONION, max_bytes=1_024)
        assert circuits.failures("src") == 2
        with pytest.raises(CircuitInCooldownError):
            await client.get_capped(ONION, max_bytes=1_024)
        with pytest.raises(ValueError, match="max_bytes"):
            await client.get_capped(ONION, max_bytes=0)
    assert None not in built
