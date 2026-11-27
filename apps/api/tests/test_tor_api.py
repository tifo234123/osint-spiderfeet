from __future__ import annotations

import socketserver
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import pytest
from conftest import ClientFactory, FakeProbes, build_settings
from sentinelforge_shared.schemas import SystemStatusResponse, TorHealthStatus

TOR_PASSWORD = "DO-NOT-LEAK-Tw6Hc1Ny8Qe4Vu2B"


@dataclass
class ControlPortState:
    password: str = TOR_PASSWORD
    progress: int = 100
    echo_auth_failure: bool = False
    commands: list[str] = field(default_factory=list)


class _ControlHandler(socketserver.StreamRequestHandler):
    server: _ControlServer

    def handle(self) -> None:
        state = self.server.state
        authenticated = False
        while raw := self.rfile.readline():
            line = raw.decode().rstrip("\r\n")
            state.commands.append(line)
            verb = line.split(" ", 1)[0]
            if verb == "QUIT":
                self.wfile.write(b"250 closing connection\r\n")
                return
            if verb == "AUTHENTICATE":
                if line == f'AUTHENTICATE "{state.password}"':
                    authenticated = True
                    self.wfile.write(b"250 OK\r\n")
                    continue
                echoed = f" {line}" if state.echo_auth_failure else ""
                self.wfile.write(f"515 Authentication failed{echoed}\r\n".encode())
                return
            if not authenticated:
                self.wfile.write(b"514 Authentication required.\r\n")
                return
            if line == "GETINFO status/bootstrap-phase":
                tag, summary = ("done", "Done") if state.progress >= 100 else ("conn", "Connecting")
                self.wfile.write(
                    f"250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS={state.progress} "
                    f'TAG={tag} SUMMARY="{summary}"\r\n250 OK\r\n'.encode()
                )
            elif line == "GETINFO circuit-status":
                rows = "".join(
                    f"{n} BUILT ${'C' * 40}~relay PURPOSE=GENERAL\r\n" for n in (1, 2, 3)
                )
                self.wfile.write(f"250+circuit-status=\r\n{rows}.\r\n250 OK\r\n".encode())
            else:
                self.wfile.write(b"510 Unrecognized command\r\n")


class _ControlServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, state: ControlPortState) -> None:
        super().__init__(("127.0.0.1", 0), _ControlHandler)
        self.state = state


@dataclass
class FakeTor:
    state: ControlPortState
    port: int

    def settings(self, **overrides: Any) -> Any:
        values: dict[str, Any] = {
            "tor_host": "127.0.0.1",
            "tor_control_port": self.port,
            "tor_control_password": TOR_PASSWORD,
        }
        values.update(overrides)
        return build_settings(**values)


@pytest.fixture
def fake_tor() -> Iterator[FakeTor]:
    state = ControlPortState()
    server = _ControlServer(state)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield FakeTor(state, server.server_address[1])
    server.shutdown()
    server.server_close()


def assert_no_password_fragment(body: str) -> None:
    for start in range(len(TOR_PASSWORD) - 3):
        assert TOR_PASSWORD[start : start + 4] not in body


# ---------------------------------------------------------------- /api/v1/tor/health


def test_tor_health_reports_bootstrap_and_circuits(
    make_client: ClientFactory, fake_tor: FakeTor
) -> None:
    response = make_client(settings=fake_tor.settings()).get("/api/v1/tor/health")

    assert response.status_code == 200
    assert TorHealthStatus.model_validate(response.json()) == TorHealthStatus(
        enabled=True,
        status="ok",
        bootstrap_progress=100,
        socks_port=9050,
        http_tunnel_port=8118,
        active_circuits=3,
        excluded_nodes=0,
        newnym_cooldown_remaining_s=0.0,
        clearnet_fallback_enabled=False,
        detail=None,
    )
    assert fake_tor.state.commands[0] == f'AUTHENTICATE "{TOR_PASSWORD}"'
    assert_no_password_fragment(response.text)


def test_tor_health_is_200_and_bootstrapping_while_tor_starts(
    make_client: ClientFactory, fake_tor: FakeTor
) -> None:
    fake_tor.state.progress = 30
    body = make_client(settings=fake_tor.settings()).get("/api/v1/tor/health").json()
    assert (body["status"], body["bootstrap_progress"], body["detail"]) == (
        "bootstrapping",
        30,
        "Connecting",
    )


def test_tor_health_error_never_leaks_the_control_password(
    make_client: ClientFactory, fake_tor: FakeTor
) -> None:
    fake_tor.state.password = "DO-NOT-LEAK-server-side-Jx3Pm7Kd"
    fake_tor.state.echo_auth_failure = True

    response = make_client(settings=fake_tor.settings()).get("/api/v1/tor/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "error"
    assert "515" in body["detail"]
    assert_no_password_fragment(response.text)


def test_tor_health_error_never_leaks_internal_host_or_port(
    make_client: ClientFactory, fake_tor: FakeTor
) -> None:
    internal_host = "tor-internal.svc.local"
    settings = fake_tor.settings(tor_host=internal_host, tor_control_port=1)
    client = make_client(settings=settings)

    health_resp = client.get("/api/v1/tor/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["status"] == "error"
    assert internal_host not in health_resp.text
    assert_no_password_fragment(health_resp.text)

    status_resp = client.get("/api/v1/system/status")
    assert status_resp.status_code == 200
    assert internal_host not in status_resp.text
    assert_no_password_fragment(status_resp.text)


def test_tor_health_without_a_password_is_unconfigured_and_sends_nothing(
    make_client: ClientFactory, fake_tor: FakeTor
) -> None:
    client = make_client(settings=fake_tor.settings(tor_control_password=None))
    body = client.get("/api/v1/tor/health").json()
    assert (body["enabled"], body["status"], body["detail"]) == (
        True,
        "unconfigured",
        "TOR_CONTROL_PASSWORD is not set",
    )
    assert fake_tor.state.commands == []


def test_tor_health_when_disabled_reports_it(make_client: ClientFactory, fake_tor: FakeTor) -> None:
    body = make_client(settings=fake_tor.settings(tor_enabled=False)).get("/api/v1/tor/health")
    assert (body.json()["enabled"], body.json()["status"]) == (False, "unconfigured")
    assert fake_tor.state.commands == []


def test_tor_health_sends_no_store(make_client: ClientFactory) -> None:
    response = make_client().get("/api/v1/tor/health")
    assert response.headers["cache-control"] == "no-store"


# ---------------------------------------------------------------- /api/v1/system/status


def test_system_status_includes_a_healthy_tor(
    make_client: ClientFactory, fake_tor: FakeTor
) -> None:
    response = make_client(settings=fake_tor.settings()).get("/api/v1/system/status")

    body = SystemStatusResponse.model_validate(response.json())
    assert body.status == "ok"
    assert set(body.checks) == {"postgres", "redis", "minio", "worker", "tor"}
    assert body.checks["tor"].status == "ok"
    assert body.checks["tor"].latency_ms is not None
    assert_no_password_fragment(response.text)


def test_system_status_is_degraded_while_tor_bootstraps(
    make_client: ClientFactory, fake_tor: FakeTor
) -> None:
    fake_tor.state.progress = 30
    body = make_client(settings=fake_tor.settings()).get("/api/v1/system/status").json()
    assert body["status"] == "degraded"
    assert body["checks"]["tor"] == {
        "status": "error",
        "latency_ms": body["checks"]["tor"]["latency_ms"],
        "detail": "bootstrapping 30%: Connecting",
    }


def test_system_status_is_degraded_when_tor_refuses_the_password(
    make_client: ClientFactory, fake_tor: FakeTor
) -> None:
    fake_tor.state.password = "DO-NOT-LEAK-server-side-Jx3Pm7Kd"
    fake_tor.state.echo_auth_failure = True
    response = make_client(settings=fake_tor.settings()).get("/api/v1/system/status")
    assert response.json()["status"] == "degraded"
    assert response.json()["checks"]["tor"]["status"] == "error"
    assert_no_password_fragment(response.text)


def test_unconfigured_tor_does_not_degrade_the_system_status(make_client: ClientFactory) -> None:
    body = make_client().get("/api/v1/system/status").json()
    assert body["status"] == "ok"
    assert body["checks"]["tor"] == {
        "status": "unconfigured",
        "latency_ms": None,
        "detail": "TOR_CONTROL_PASSWORD is not set",
    }


def test_system_status_omits_tor_when_disabled(make_client: ClientFactory) -> None:
    client = make_client(FakeProbes(), settings=build_settings(tor_enabled=False))
    assert "tor" not in client.get("/api/v1/system/status").json()["checks"]
