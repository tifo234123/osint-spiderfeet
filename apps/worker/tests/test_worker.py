from __future__ import annotations

import asyncio
import json
import threading
from datetime import datetime
from typing import Any

import httpx
import pytest
from sentinelforge_shared.config import SharedSettings
from sentinelforge_shared.llm_router import LLMRouter
from sentinelforge_shared.tor import CircuitManager, TorControlClient

from sentinelforge_worker import tasks
from sentinelforge_worker.celery_app import UnsafeConfigurationError, app, create_celery_app

ANTHROPIC_KEY = "DO-NOT-LEAK-Qz7XwK9pVr3mLb8T"


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in SharedSettings.model_fields:
        monkeypatch.delenv(name.upper(), raising=False)


@pytest.fixture
def eager() -> Any:
    previous = (app.conf.task_always_eager, app.conf.task_eager_propagates)
    app.conf.task_always_eager = True
    app.conf.task_eager_propagates = True
    yield app
    app.conf.task_always_eager, app.conf.task_eager_propagates = previous


def settings_with(**overrides: Any) -> SharedSettings:
    values: dict[str, Any] = {"app_version": "0.1.0", "llm_monthly_cost_cap_usd": 10.0}
    values.update(overrides)
    return SharedSettings(_env_file=None, **values)


def use_settings(monkeypatch: pytest.MonkeyPatch, settings: SharedSettings) -> None:
    monkeypatch.setattr(tasks, "get_settings", lambda: settings)


# ---------------------------------------------------------------- configuration


def test_celery_reads_broker_and_backend_from_settings() -> None:
    configured = create_celery_app(
        settings_with(
            celery_broker_url="redis://broker.test:6379/1",
            celery_result_backend="redis://broker.test:6379/2",
        )
    )
    assert configured.conf.broker_url == "redis://broker.test:6379/1"
    assert configured.conf.result_backend == "redis://broker.test:6379/2"


def test_celery_accepts_json_only_and_acks_late() -> None:
    conf = create_celery_app(settings_with()).conf
    assert conf.task_serializer == "json"
    assert conf.result_serializer == "json"
    assert list(conf.accept_content) == ["json"]
    assert list(conf.result_accept_content) == ["json"]
    assert conf.task_acks_late is True
    assert conf.worker_prefetch_multiplier == 1
    assert conf.timezone == "UTC"
    assert conf.enable_utc is True


def test_tasks_are_registered_under_stable_names() -> None:
    app.loader.import_default_modules()
    assert {"sentinelforge.ping", "sentinelforge.llm_probe", "sentinelforge.tor_health"} <= set(
        app.tasks
    )


# ---------------------------------------------------------------- ping


def test_ping_returns_status_version_and_a_utc_timestamp(
    eager: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_settings(monkeypatch, settings_with(app_version="1.2.3"))

    result = tasks.ping.delay().get(timeout=5)

    assert {k: result[k] for k in ("status", "service", "version")} == {
        "status": "ok",
        "service": "worker",
        "version": "1.2.3",
    }
    offset = datetime.fromisoformat(result["timestamp"]).utcoffset()
    assert offset is not None
    assert offset.total_seconds() == 0
    json.dumps(result)


# ---------------------------------------------------------------- llm_probe


def test_llm_probe_reports_an_unconfigured_provider_without_network(
    eager: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_settings(monkeypatch, settings_with())

    def no_network(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"unexpected request to {request.url}")

    monkeypatch.setattr(
        tasks,
        "build_router",
        lambda s: LLMRouter(
            settings=s, client=httpx.AsyncClient(transport=httpx.MockTransport(no_network))
        ),
    )

    result = tasks.llm_probe.delay("Gemini").get(timeout=5)

    assert result["provider"] == "gemini"
    assert result["status"] == "unconfigured"
    json.dumps(result)


def test_llm_probe_calls_the_configured_provider_and_never_returns_the_key(
    eager: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = settings_with(
        anthropic_api_key=ANTHROPIC_KEY, llm_fallback_anthropic_model="test-model-a"
    )
    use_settings(monkeypatch, settings)
    seen: list[httpx.Request] = []

    def anthropic(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={
                "content": [{"type": "text", "text": "ok"}],
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 5, "output_tokens": 1},
            },
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(anthropic))
    monkeypatch.setattr(tasks, "build_router", lambda s: LLMRouter(settings=s, client=client))

    result = tasks.llm_probe.delay("anthropic").get(timeout=5)

    assert result["provider"] == "anthropic"
    assert result["status"] == "ok"
    assert len(seen) == 1
    assert json.loads(seen[0].content)["model"] == "test-model-a"
    assert ANTHROPIC_KEY not in json.dumps(result)


def test_llm_probe_reports_a_provider_error(eager: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = settings_with(
        anthropic_api_key=ANTHROPIC_KEY,
        llm_fallback_anthropic_model="test-model-a",
        llm_max_retries=0,
    )
    use_settings(monkeypatch, settings)
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(401, json={"error": "denied"}))
    )
    monkeypatch.setattr(tasks, "build_router", lambda s: LLMRouter(settings=s, client=client))

    result = tasks.llm_probe.delay("anthropic").get(timeout=5)

    assert result["status"] == "error"
    assert "401" in result["detail"]
    assert ANTHROPIC_KEY not in json.dumps(result)


def test_llm_probe_rejects_an_unknown_provider(eager: Any) -> None:
    with pytest.raises(ValueError, match="unknown provider 'openai'"):
        tasks.llm_probe.delay("openai").get(timeout=5)


def test_worker_refuses_placeholder_secrets_in_production() -> None:
    with pytest.raises(UnsafeConfigurationError) as tor_err:
        create_celery_app(
            settings_with(
                app_env="production",
                tor_control_password="change-me-in-production",
            )
        )
    assert "TOR_CONTROL_PASSWORD" in str(tor_err.value)
    assert "change-me-in-production" not in str(tor_err.value)

    with pytest.raises(UnsafeConfigurationError) as pg_err:
        create_celery_app(
            settings_with(
                app_env="production",
                postgres_password="CHANGE-ME-IN-PRODUCTION",
            )
        )
    assert "POSTGRES_PASSWORD" in str(pg_err.value)
    assert "CHANGE-ME-IN-PRODUCTION" not in str(pg_err.value)

    safe = create_celery_app(
        settings_with(
            app_env="production",
            postgres_password="DO-NOT-LEAK-prod-pg-secret",
            minio_root_password="DO-NOT-LEAK-prod-minio-secret",
            tor_control_password="DO-NOT-LEAK-prod-tor-secret",
            database_url="postgresql+asyncpg://sf:DO-NOT-LEAK-prod-pg-secret@postgres:5432/sf",
        )
    )
    assert safe.conf.task_serializer == "json"


# ---------------------------------------------------------------- tor_health

TOR_PASSWORD = "DO-NOT-LEAK-Wr5Jt9Bc2Xn7Lp4F"


class FakeControlPort:
    """Speaks just enough ControlPort for one health check, on its own event loop."""

    def __init__(self, progress: int = 100) -> None:
        self.progress = progress
        self.commands: list[str] = []

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        while raw := await reader.readline():
            line = raw.decode().rstrip("\r\n")
            self.commands.append(line)
            if line == f'AUTHENTICATE "{TOR_PASSWORD}"' or line == "SIGNAL NEWNYM":
                writer.write(b"250 OK\r\n")
            elif line == "GETINFO status/bootstrap-phase":
                writer.write(
                    f"250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS={self.progress} "
                    'TAG=x SUMMARY="Loading"\r\n250 OK\r\n'.encode()
                )
            elif line == "GETINFO circuit-status":
                circuit = b"1 BUILT $" + b"D" * 40 + b"~relay PURPOSE=GENERAL\r\n"
                writer.write(b"250+circuit-status=\r\n" + circuit + b".\r\n250 OK\r\n")
            else:
                writer.write(b"250 closing connection\r\n")
                break
            await writer.drain()
        writer.close()


def run_with_control_port(fake: FakeControlPort, body: Any) -> Any:
    """Runs a Celery task (which calls asyncio.run itself) while a fake ControlPort listens."""
    ready = threading.Event()
    stop: list[Any] = []
    port: list[int] = []

    def serve() -> None:
        async def main() -> None:
            server = await asyncio.start_server(fake.handle, "127.0.0.1", 0)
            port.append(server.sockets[0].getsockname()[1])
            done = asyncio.Event()
            stop.append((asyncio.get_running_loop(), done))
            ready.set()
            async with server:
                await done.wait()

        asyncio.run(main())

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    assert ready.wait(5)
    try:
        return body(port[0])
    finally:
        loop, done = stop[0]
        loop.call_soon_threadsafe(done.set)
        thread.join(5)


def test_tor_health_reports_unconfigured_without_a_password(
    eager: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_settings(monkeypatch, settings_with())
    monkeypatch.setattr(tasks, "circuit_manager", lambda: CircuitManager())

    result = tasks.tor_health.delay().get(timeout=5)

    assert {k: result[k] for k in ("enabled", "status", "detail", "socks_port")} == {
        "enabled": True,
        "status": "unconfigured",
        "detail": "TOR_CONTROL_PASSWORD is not set",
        "socks_port": 9050,
    }
    assert datetime.fromisoformat(result["timestamp"]).utcoffset() is not None
    json.dumps(result)


def test_tor_health_queries_the_control_port_and_never_returns_the_password(
    eager: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeControlPort(progress=100)
    manager = CircuitManager(cooldown_seconds=60)
    monkeypatch.setattr(tasks, "circuit_manager", lambda: manager)

    def body(port: int) -> Any:
        settings = settings_with(
            tor_host="127.0.0.1", tor_control_port=port, tor_control_password=TOR_PASSWORD
        )
        use_settings(monkeypatch, settings)
        asyncio.run(manager.request_newnym(TorControlClient.from_settings(settings)))
        return tasks.tor_health.delay().get(timeout=10)

    result = run_with_control_port(fake, body)

    assert result["status"] == "ok"
    assert result["bootstrap_progress"] == 100
    assert result["active_circuits"] == 1
    assert 0 < result["newnym_cooldown_remaining_s"] <= 60
    assert fake.commands.count(f'AUTHENTICATE "{TOR_PASSWORD}"') == 2
    assert TOR_PASSWORD not in json.dumps(result)


def test_tor_health_reports_bootstrapping(eager: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tasks, "circuit_manager", lambda: CircuitManager())

    def body(port: int) -> Any:
        use_settings(
            monkeypatch,
            settings_with(
                tor_host="127.0.0.1", tor_control_port=port, tor_control_password=TOR_PASSWORD
            ),
        )
        return tasks.tor_health.delay().get(timeout=10)

    result = run_with_control_port(FakeControlPort(progress=60), body)

    assert (result["status"], result["bootstrap_progress"], result["detail"]) == (
        "bootstrapping",
        60,
        "Loading",
    )


def test_circuit_manager_is_built_once_from_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    tasks.circuit_manager.cache_clear()
    use_settings(monkeypatch, settings_with(tor_max_circuits_per_source=2))
    try:
        first = tasks.circuit_manager()
        assert first is tasks.circuit_manager()
        assert first.max_circuits_per_source == 2
    finally:
        tasks.circuit_manager.cache_clear()
