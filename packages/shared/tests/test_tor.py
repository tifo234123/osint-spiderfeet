from __future__ import annotations

import asyncio
import json
import random
import struct
from collections.abc import AsyncIterator, Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from sentinelforge_shared.config import SharedSettings
from sentinelforge_shared.schemas import TorHealthStatus
from sentinelforge_shared.tor import (
    BackoffCapReachedError,
    CircuitExhaustedError,
    CircuitInCooldownError,
    CircuitManager,
    ClearnetFallbackForbiddenError,
    ClearnetFallbackPolicy,
    SourceDisabledError,
    TorControlClient,
    TorControlError,
    TorError,
    TorHttpClient,
    build_playwright_proxy,
    check_tor_health,
    is_onion,
    normalize_fingerprint,
    parse_bootstrap_phase,
    quote_control_string,
    socks_proxy_url,
)

PASSWORD = "DO-NOT-LEAK-Tq8Vn2Lx5Rb7Kw3Z"
FP_A = "A" * 40
FP_B = "0123456789abcdef0123456789abcdef01234567"
ONION = "http://exampleonionservicexyzexampleonionservicexyzabcd.onion/page"


class FakeClock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class MaxRandom(random.Random):
    def uniform(self, a: float, b: float) -> float:
        return b


class MinRandom(random.Random):
    def uniform(self, a: float, b: float) -> float:
        return a


def manager(clock: FakeClock | None = None, **kwargs: Any) -> CircuitManager:
    return CircuitManager(clock=clock or FakeClock(), rng=kwargs.pop("rng", MaxRandom()), **kwargs)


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
        f"1 BUILT ${FP_A}~relay1,${FP_A}~relay2 PURPOSE=GENERAL",
        "2 EXTENDED $" + "B" * 40 + "~relay3 PURPOSE=GENERAL",
        f"3 BUILT ${FP_A}~relay4 PURPOSE=GENERAL",
    )
    commands: list[str] = field(default_factory=list)
    connections: int = 0
    port: int = 0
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
    """Answers with ``fail_with`` (a SOCKS5 reply code) for the first ``failures`` requests."""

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


# ---------------------------------------------------------------- fallback policy


@pytest.mark.parametrize(
    "target",
    [
        ONION,
        "abcdefghijklmnop.onion",
        "ABCDEFGHIJKLMNOP.ONION.",
        "abcdefghijklmnop.onion:8080",
        "https://user@sub.abcdefghijklmnop.onion/x",
        httpx.URL("http://abcdefghijklmnop.onion/"),
    ],
)
def test_fallback_policy_always_refuses_an_onion_target(target: str | httpx.URL) -> None:
    policy = ClearnetFallbackPolicy(enabled=True)
    assert is_onion(target)
    with pytest.raises(ClearnetFallbackForbiddenError, match="only over Tor"):
        policy.check(target, backoff_cap_reached=True)
    assert not policy.permits(target, backoff_cap_reached=True)


def test_fallback_policy_is_disabled_by_default() -> None:
    policy = ClearnetFallbackPolicy()
    assert policy.enabled is False
    with pytest.raises(ClearnetFallbackForbiddenError, match="disabled"):
        policy.check("https://example.com/", backoff_cap_reached=True)


def test_fallback_policy_needs_the_backoff_cap_when_enabled() -> None:
    policy = ClearnetFallbackPolicy(enabled=True)
    with pytest.raises(ClearnetFallbackForbiddenError, match="backoff cap"):
        policy.check("https://example.com/", backoff_cap_reached=False)
    policy.check("https://example.com/", backoff_cap_reached=True)
    assert policy.permits("onion.example.com", backoff_cap_reached=True)


# ---------------------------------------------------------------- circuit isolation


def test_credentials_isolate_each_source_by_socks_username() -> None:
    circuits = manager()
    a = circuits.credentials("source-a")
    b = circuits.credentials("source-b")
    assert (a.username, b.username) == ("sf:source-a:0", "sf:source-b:0")
    assert circuits.credentials("source-a") == a
    assert "password" not in repr(a)


def test_rotating_one_source_leaves_every_other_source_on_its_circuit() -> None:
    circuits = manager()
    before = circuits.credentials("source-b")

    rotated = circuits.rotate_source_circuit("source-a")

    assert rotated.username == "sf:source-a:1"
    assert circuits.credentials("source-a").username == "sf:source-a:1"
    assert circuits.credentials("source-b") == before


def test_rotation_is_capped_at_max_circuits_per_source_within_the_window() -> None:
    clock = FakeClock()
    circuits = manager(clock, max_circuits_per_source=3, circuit_window_seconds=600)
    circuits.credentials("src")
    clock.advance(100)
    circuits.rotate_source_circuit("src")
    circuits.rotate_source_circuit("src")

    with pytest.raises(CircuitExhaustedError) as exc:
        circuits.rotate_source_circuit("src")
    assert exc.value.max_circuits == 3
    assert exc.value.retry_after_seconds == pytest.approx(500)
    assert circuits.credentials("src").generation == 2
    assert circuits.rotate_source_circuit("other").generation == 1

    clock.advance(500)
    assert circuits.rotate_source_circuit("src").username == "sf:src:3"


def test_from_settings_takes_the_circuit_budget_and_cooldown() -> None:
    circuits = CircuitManager.from_settings(
        tor_settings(tor_max_circuits_per_source=1, tor_circuit_cooldown_seconds=15)
    )
    assert (circuits.max_circuits_per_source, circuits.cooldown_seconds) == (1, 15.0)
    with pytest.raises(CircuitExhaustedError):
        circuits.rotate_source_circuit("src")


def test_concurrent_rotations_never_exceed_the_budget() -> None:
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


@pytest.mark.parametrize("source_id", ["", "a:b", "has space", "x" * 129, "a/b", "ü"])
def test_a_source_id_that_could_forge_another_username_is_refused(source_id: str) -> None:
    with pytest.raises(ValueError, match="source_id"):
        manager().credentials(source_id)


def test_constructor_rejects_an_impossible_budget() -> None:
    with pytest.raises(ValueError, match="max_circuits_per_source"):
        CircuitManager(max_circuits_per_source=0)
    with pytest.raises(ValueError, match="backoff cap"):
        CircuitManager(backoff_base_seconds=10, backoff_cap_seconds=5)


# ---------------------------------------------------------------- backoff and exclusion


def test_backoff_grows_exponentially_with_jitter_inside_half_to_full_ceiling() -> None:
    clock = FakeClock()
    high = manager(clock, rng=MaxRandom(), backoff_base_seconds=1, backoff_cap_seconds=3600)
    low = manager(clock, rng=MinRandom(), backoff_base_seconds=1, backoff_cap_seconds=3600)

    assert [high.record_failure("s") for _ in range(5)] == [1.0, 2.0, 4.0, 8.0, 16.0]
    assert [low.record_failure("s") for _ in range(5)] == [0.5, 1.0, 2.0, 4.0, 8.0]

    jitter = random.Random(7)  # noqa: S311 - reproducible jitter, not a secret
    seeded = manager(clock, rng=jitter, backoff_base_seconds=1, backoff_cap_seconds=3600)
    for n in range(1, 10):
        delay = seeded.record_failure("s")
        assert 2 ** (n - 1) / 2 <= delay <= 2 ** (n - 1)


def test_backoff_seconds_counts_down_and_success_resets_it() -> None:
    clock = FakeClock()
    circuits = manager(clock)
    assert circuits.backoff_seconds("s") == 0.0
    circuits.record_failure("s")
    circuits.record_failure("s")
    assert circuits.backoff_seconds("s") == pytest.approx(2.0)
    clock.advance(1.5)
    assert circuits.backoff_seconds("s") == pytest.approx(0.5)
    clock.advance(1)
    assert circuits.backoff_seconds("s") == 0.0

    circuits.record_failure("s")
    circuits.record_success("s")
    assert (circuits.failures("s"), circuits.backoff_seconds("s")) == (0, 0.0)


def test_backoff_is_capped_and_a_source_is_disabled_a_day_after_reaching_the_cap() -> None:
    clock = FakeClock()
    circuits = manager(clock, backoff_base_seconds=1, backoff_cap_seconds=8)
    delays = [circuits.record_failure("s") for _ in range(3)]
    assert delays == [1.0, 2.0, 4.0]
    assert not circuits.backoff_cap_reached("s")

    assert circuits.record_failure("s") == 8.0
    assert circuits.record_failure("s") == 8.0
    assert circuits.backoff_cap_reached("s")
    assert not circuits.is_disabled("s")

    clock.advance(24 * 3600 - 1)
    circuits.record_failure("s")
    assert not circuits.is_disabled("s")
    clock.advance(1)
    assert circuits.is_disabled("s")
    assert not circuits.is_disabled("other")

    circuits.record_success("s")
    assert not circuits.is_disabled("s")
    assert not circuits.backoff_cap_reached("s")


def test_default_backoff_cap_is_six_hours() -> None:
    circuits = manager()
    delays = [circuits.record_failure("s") for _ in range(80)]
    assert max(delays) == 6 * 3600
    assert circuits.backoff_cap_reached("s")


def test_failing_nodes_are_normalized_into_the_excluded_set() -> None:
    circuits = manager()
    circuits.record_failure("s", node_fingerprint=f"${FP_B}~nickname")
    circuits.record_failure("s", node_fingerprint=FP_B.upper())
    circuits.exclude_node(FP_A.lower())
    assert circuits.excluded_nodes == frozenset({FP_A, FP_B.upper()})

    with pytest.raises(ValueError, match="fingerprint"):
        circuits.record_failure("s", node_fingerprint="not-a-fingerprint")
    with pytest.raises(ValueError, match="fingerprint"):
        normalize_fingerprint("A" * 39)
    assert circuits.failures("s") == 2


async def test_excluded_nodes_are_pushed_to_tor_with_setconf(control: FakeControlPort) -> None:
    circuits = manager()
    async with client_for(control) as client:
        await circuits.apply_excluded_nodes(client)
        circuits.exclude_node(FP_B)
        circuits.exclude_node(FP_A)
        await circuits.apply_excluded_nodes(client)

    assert "RESETCONF ExcludeNodes" in control.commands
    assert f"SETCONF ExcludeNodes=${min(FP_A, FP_B.upper())},${max(FP_A, FP_B.upper())}" in (
        control.commands
    )


# ---------------------------------------------------------------- NEWNYM


async def test_newnym_is_sent_authenticated_and_then_cools_down(control: FakeControlPort) -> None:
    clock = FakeClock()
    circuits = manager(clock, cooldown_seconds=60)
    async with client_for(control) as client:
        await circuits.request_newnym(client)
        assert control.commands[:2] == [
            f"AUTHENTICATE {quote_control_string(PASSWORD)}",
            "SIGNAL NEWNYM",
        ]

        clock.advance(20)
        with pytest.raises(CircuitInCooldownError) as exc:
            await circuits.request_newnym(client)
        assert exc.value.retry_after_seconds == pytest.approx(40)
        assert circuits.newnym_cooldown_remaining() == pytest.approx(40)
        assert control.commands.count("SIGNAL NEWNYM") == 1

        clock.advance(40)
        await circuits.request_newnym(client)
    assert control.commands.count("SIGNAL NEWNYM") == 2


async def test_a_refused_newnym_does_not_start_the_cooldown(control: FakeControlPort) -> None:
    control.fail_newnym = True
    circuits = manager(cooldown_seconds=60)
    async with client_for(control) as client:
        with pytest.raises(TorControlError, match="552"):
            await circuits.request_newnym(client)
    assert circuits.newnym_cooldown_remaining() == 0.0


async def test_concurrent_newnym_requests_send_one_signal(control: FakeControlPort) -> None:
    circuits = manager(cooldown_seconds=60)
    async with client_for(control) as client:
        results = await asyncio.gather(
            *(circuits.request_newnym(client) for _ in range(5)), return_exceptions=True
        )
    assert sum(r is None for r in results) == 1
    assert all(isinstance(r, CircuitInCooldownError) for r in results if r is not None)
    assert control.commands.count("SIGNAL NEWNYM") == 1


# ---------------------------------------------------------------- control client


def test_quote_control_string_escapes_and_refuses_line_breaks() -> None:
    assert quote_control_string('a"b\\c') == '"a\\"b\\\\c"'
    with pytest.raises(TorControlError, match="CR or LF"):
        quote_control_string("pw\r\nSIGNAL SHUTDOWN")


def test_parse_bootstrap_phase_reads_progress_tag_and_summary() -> None:
    phase = parse_bootstrap_phase(
        'WARN BOOTSTRAP PROGRESS=45 TAG=loading_descriptors SUMMARY="Loading \\"relay\\" data"'
    )
    assert (phase.progress, phase.tag, phase.summary, phase.severity) == (
        45,
        "loading_descriptors",
        'Loading "relay" data',
        "WARN",
    )
    with pytest.raises(TorControlError, match="PROGRESS"):
        parse_bootstrap_phase("NOTICE BOOTSTRAP TAG=done")


def test_control_client_repr_hides_the_password() -> None:
    client = TorControlClient("tor", 9051, SecretStr(PASSWORD))
    assert PASSWORD not in repr(client)
    assert PASSWORD not in str(client)
    assert TorControlClient.from_settings(tor_settings()).address == "127.0.0.1:9051"


async def test_control_client_reads_bootstrap_and_counts_built_circuits(
    control: FakeControlPort,
) -> None:
    async with client_for(control) as client:
        phase = await client.bootstrap_phase()
        assert (phase.progress, phase.tag, phase.summary) == (100, "done", "Done")
        assert await client.built_circuits() == 2
    assert control.commands.count(f"AUTHENTICATE {quote_control_string(PASSWORD)}") == 1
    assert control.commands[-1] == "QUIT"


async def test_wrong_password_fails_without_leaking_either_password(
    control: FakeControlPort,
) -> None:
    control.echo_auth_failure = True
    wrong = "DO-NOT-LEAK-wrong-Hk2Pq9Xs"
    async with client_for(control, password=wrong) as client:
        with pytest.raises(TorControlError, match="515") as exc:
            await client.authenticate()
    message = str(exc.value) + repr(exc.value)
    assert wrong not in message
    assert PASSWORD not in message
    assert "***" in message


async def test_unreachable_control_port_is_a_tor_control_error() -> None:
    server = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    server.close()
    await server.wait_closed()
    # Windows retries a refused loopback connect for about two seconds before failing.
    client = TorControlClient("127.0.0.1", port, PASSWORD, timeout=10.0)
    with pytest.raises(TorControlError, match="unreachable") as exc:
        await client.bootstrap_phase()
    assert PASSWORD not in str(exc.value)
    assert exc.value.__cause__ is None


async def test_a_silent_control_port_times_out(control: FakeControlPort) -> None:
    control.hang = True
    client = client_for(control, timeout=0.2)
    with pytest.raises(TorControlError, match=r"AUTHENTICATE timed out after 0.2s") as exc:
        await client.authenticate()
    assert PASSWORD not in str(exc.value)
    await client.close()


async def test_getinfo_rejects_keys_that_would_inject_a_command(control: FakeControlPort) -> None:
    async with client_for(control) as client:
        with pytest.raises(TorControlError, match="GETINFO keys"):
            await client.get_info("version\r\nSIGNAL HALT")
    assert control.commands == ["QUIT"]


# ---------------------------------------------------------------- httpx over SOCKS5h


def test_proxy_url_is_socks5h_with_percent_encoded_isolation_credentials() -> None:
    circuits = manager()
    url = socks_proxy_url(tor_settings(tor_host="tor"), circuits.credentials("src-1"))
    assert url == "socks5h://sf%3Asrc-1%3A0:g0@tor:9050"
    proxy = httpx.Proxy(url)
    assert proxy.auth == ("sf:src-1:0", "g0")


async def test_requests_reach_tor_with_the_source_username_and_an_unresolved_host(
    socks: FakeSocks5,
) -> None:
    settings = tor_settings(tor_socks_port=socks.port)
    circuits = manager()
    async with (
        TorHttpClient(settings, circuits, "src-a") as a,
        TorHttpClient(settings, circuits, "src-b") as b,
    ):
        first = await a.get(ONION)
        second = await b.get(ONION)

    assert (first.status_code, first.text, second.text) == (200, "onion", "onion")
    assert [(r.username, r.password) for r in socks.requests] == [
        ("sf:src-a:0", "g0"),
        ("sf:src-b:0", "g0"),
    ]
    assert all(r.atyp == 0x03 for r in socks.requests)
    assert socks.requests[0].host == httpx.URL(ONION).host
    assert socks.requests[0].port == 80


async def test_a_socks_failure_rotates_only_this_source_and_retries(socks: FakeSocks5) -> None:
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


async def test_exhausted_attempts_raise_and_start_the_backoff(socks: FakeSocks5) -> None:
    socks.failures = 10
    clock = FakeClock()
    circuits = manager(clock)
    settings = tor_settings(tor_socks_port=socks.port)

    async with TorHttpClient(settings, circuits, "src", max_attempts=3) as client:
        with pytest.raises(TorError, match="failed over Tor") as exc:
            await client.get(ONION)
        assert isinstance(exc.value.__cause__, httpx.ProxyError)
        assert circuits.failures("src") == 3
        assert circuits.backoff_seconds("src") == pytest.approx(4.0)

        with pytest.raises(CircuitInCooldownError):
            await client.get(ONION)
        assert len(socks.requests) == 3

        clock.advance(4)
        with pytest.raises(TorError):
            await client.get(ONION)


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


async def test_circuit_budget_exhaustion_stops_the_retries() -> None:
    circuits = manager(max_circuits_per_source=1)
    factory, built = mock_factory(tor_down)
    client = TorHttpClient(tor_settings(), circuits, "src", max_attempts=5, client_factory=factory)
    with pytest.raises(TorError):
        await client.get(ONION)
    assert circuits.failures("src") == 1
    assert built == ["socks5h://sf%3Asrc%3A0:g0@127.0.0.1:9050"]
    await client.aclose()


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


async def test_clearnet_fallback_is_used_only_for_a_clearnet_host_at_the_cap() -> None:
    clock = FakeClock()
    circuits = capped(clock, fallback=True)
    factory, built = mock_factory(tor_down, lambda r: httpx.Response(200, text="direct"))
    client = TorHttpClient(tor_settings(), circuits, "src", client_factory=factory)

    response = await client.get("https://clearnet.example.com/feed")
    assert response.text == "direct"
    assert built == [None]

    with pytest.raises(ClearnetFallbackForbiddenError, match="only over Tor") as exc:
        await client.get(ONION)
    assert isinstance(exc.value.__cause__, httpx.ProxyError)
    assert built == [
        None,
        "socks5h://sf%3Asrc%3A0:g0@127.0.0.1:9050",
        "socks5h://sf%3Asrc%3A1:g1@127.0.0.1:9050",
    ]
    await client.aclose()


async def test_at_the_cap_without_fallback_the_source_reports_the_cap() -> None:
    clock = FakeClock()
    circuits = capped(clock, fallback=False)
    factory, built = mock_factory(tor_down)
    client = TorHttpClient(tor_settings(), circuits, "src", client_factory=factory)

    with pytest.raises(BackoffCapReachedError):
        await client.get("https://clearnet.example.com/feed")
    with pytest.raises(ClearnetFallbackForbiddenError, match="disabled"):
        await client.request_clearnet("GET", "https://clearnet.example.com/feed")
    assert None not in built
    await client.aclose()


async def test_a_disabled_source_sends_nothing() -> None:
    clock = FakeClock()
    circuits = capped(clock, fallback=True)
    clock.advance(24 * 3600)
    factory, built = mock_factory(tor_down)
    client = TorHttpClient(tor_settings(), circuits, "src", client_factory=factory)
    with pytest.raises(SourceDisabledError):
        await client.get("https://clearnet.example.com/")
    assert built == []


def test_http_client_validates_arguments() -> None:
    with pytest.raises(ValueError, match="source_id"):
        TorHttpClient(tor_settings(), manager(), "a:b")
    with pytest.raises(ValueError, match="max_attempts"):
        TorHttpClient(tor_settings(), manager(), "a", max_attempts=0)


# ---------------------------------------------------------------- playwright


def test_playwright_proxy_uses_the_source_circuit_credentials() -> None:
    circuits = manager()
    circuits.rotate_source_circuit("src")
    config = build_playwright_proxy("src", circuits, tor_settings(tor_host="tor"))

    assert config.proxy == {
        "server": "socks5://tor:9050",
        "username": "sf:src:1",
        "password": "g1",
    }
    assert config.launch_args == ["--proxy-server=socks5://tor:9050"]
    assert config.server == "socks5://tor:9050"


# ---------------------------------------------------------------- health


async def test_health_is_unconfigured_when_tor_is_disabled_or_has_no_password() -> None:
    disabled = await check_tor_health(tor_settings(tor_enabled=False))
    assert (disabled.enabled, disabled.status, disabled.detail) == (
        False,
        "unconfigured",
        "TOR_ENABLED is false",
    )
    no_password = await check_tor_health(tor_settings(tor_control_password=None))
    assert (no_password.status, no_password.detail) == (
        "unconfigured",
        "TOR_CONTROL_PASSWORD is not set",
    )


async def test_health_is_ok_after_bootstrap(control: FakeControlPort) -> None:
    clock = FakeClock()
    circuits = manager(clock, cooldown_seconds=60, fallback_policy=ClearnetFallbackPolicy(True))
    circuits.exclude_node(FP_A)
    async with client_for(control) as client:
        await circuits.request_newnym(client)
    clock.advance(15)

    health = await check_tor_health(tor_settings(tor_control_port=control.port), circuits)

    assert health == TorHealthStatus(
        enabled=True,
        status="ok",
        bootstrap_progress=100,
        socks_port=9050,
        http_tunnel_port=8118,
        active_circuits=2,
        excluded_nodes=1,
        newnym_cooldown_remaining_s=45.0,
        clearnet_fallback_enabled=True,
        detail=None,
    )
    assert control.commands[-1] == "QUIT"


async def test_health_reports_bootstrapping_progress(control: FakeControlPort) -> None:
    control.progress, control.summary = 45, "Loading relay descriptors"
    health = await check_tor_health(tor_settings(tor_control_port=control.port))
    assert (health.status, health.bootstrap_progress, health.detail) == (
        "bootstrapping",
        45,
        "Loading relay descriptors",
    )


async def test_health_error_never_carries_the_password(control: FakeControlPort) -> None:
    control.echo_auth_failure = True
    control.password = "DO-NOT-LEAK-other-Mz4Wq8Rt"
    settings = tor_settings(tor_control_port=control.port)

    health = await check_tor_health(settings)

    assert health.status == "error"
    assert health.detail is not None
    assert "515" in health.detail
    assert PASSWORD not in health.model_dump_json()


async def test_health_reports_an_unreachable_or_silent_tor(control: FakeControlPort) -> None:
    server = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    server.close()
    await server.wait_closed()
    down = await check_tor_health(tor_settings(tor_control_port=port), timeout_s=10.0)
    assert down.status == "error"
    assert down.detail is not None
    assert down.detail.startswith("TorControlError")

    control.hang = True
    silent = await check_tor_health(tor_settings(tor_control_port=control.port), timeout_s=0.2)
    assert silent.status == "error"


async def test_health_leaves_a_caller_owned_client_open(control: FakeControlPort) -> None:
    async with client_for(control) as client:
        health = await check_tor_health(tor_settings(tor_control_password=None), None, client)
        assert health.status == "ok"
        assert await client.built_circuits() == 2
    assert control.connections == 1


def test_tor_health_status_is_a_closed_wire_model() -> None:
    body = TorHealthStatus(enabled=True, status="ok", socks_port=9050, http_tunnel_port=8118)
    assert json.loads(body.model_dump_json())["bootstrap_progress"] == 0
    with pytest.raises(ValueError, match="extra"):
        TorHealthStatus.model_validate({**body.model_dump(), "password": "x"})
    with pytest.raises(ValueError, match="less than or equal"):
        TorHealthStatus(
            enabled=True, status="ok", socks_port=1, http_tunnel_port=1, bootstrap_progress=101
        )
    with pytest.raises(ValueError, match="status"):
        TorHealthStatus.model_validate({**body.model_dump(), "status": "degraded"})


def test_settings_expose_the_tor_host_and_switch() -> None:
    settings = SharedSettings(_env_file=None)
    assert (settings.tor_host, settings.tor_enabled) == ("tor", True)
    assert PASSWORD not in repr(tor_settings())
