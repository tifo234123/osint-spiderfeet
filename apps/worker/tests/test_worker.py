from __future__ import annotations

import json
from datetime import datetime
from typing import Any

import httpx
import pytest
from sentinelforge_shared.config import SharedSettings
from sentinelforge_shared.llm_router import LLMRouter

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
    assert {"sentinelforge.ping", "sentinelforge.llm_probe"} <= set(app.tasks)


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
