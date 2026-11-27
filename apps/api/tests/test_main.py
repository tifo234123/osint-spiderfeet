from __future__ import annotations

import json
import re
import uuid

import pytest
from conftest import (
    ANTHROPIC_KEY,
    GEMINI_KEY,
    HANG,
    MINIO_PASSWORD,
    NVIDIA_KEY,
    POSTGRES_PASSWORD,
    ClientFactory,
    FakeProbes,
    build_settings,
)
from fastapi.testclient import TestClient
from sentinelforge_shared.schemas import (
    HealthLiveResponse,
    HealthReadyResponse,
    LLMProvidersResponse,
    SystemStatusResponse,
)

from sentinelforge_api.main import UnsafeConfigurationError, check_production_safety, create_app
from sentinelforge_api.probes import ProbeNotConfiguredError

SECRETS = (ANTHROPIC_KEY, NVIDIA_KEY, GEMINI_KEY, POSTGRES_PASSWORD, MINIO_PASSWORD)


def assert_no_secret_fragments(body: str) -> None:
    for secret in SECRETS:
        for start in range(len(secret) - 3):
            fragment = secret[start : start + 4]
            assert fragment not in body, f"body leaks a fragment of a configured secret: {fragment}"


# ---------------------------------------------------------------- /health/live


def test_health_live_returns_exact_body_without_touching_dependencies(
    make_client: ClientFactory,
) -> None:
    probes = FakeProbes(postgres=HANG, redis=HANG, minio=HANG)
    client = make_client(probes)
    probes.calls.clear()

    response = client.get("/health/live")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "api", "version": "0.1.0"}
    HealthLiveResponse.model_validate(response.json())
    assert probes.calls == []


def test_health_live_falls_back_to_default_version(make_client: ClientFactory) -> None:
    client = make_client(settings=build_settings(app_version="  "))
    assert client.get("/health/live").json()["version"] == "0.0.0"


# ---------------------------------------------------------------- /health/ready


def test_health_ready_is_200_when_every_check_is_ok(make_client: ClientFactory) -> None:
    response = make_client().get("/health/ready")

    assert response.status_code == 200
    body = HealthReadyResponse.model_validate(response.json())
    assert body.status == "ready"
    assert set(body.checks) == {"postgres", "redis", "minio"}
    assert all(check.status == "ok" and check.detail is None for check in body.checks.values())
    assert body.timestamp.utcoffset() is not None
    assert body.timestamp.utcoffset().total_seconds() == 0  # type: ignore[union-attr]


def test_health_ready_is_503_with_the_same_shape_when_minio_is_down(
    make_client: ClientFactory,
) -> None:
    probes = FakeProbes(minio=ConnectionRefusedError("[Errno 111] Connection refused"))
    response = make_client(probes).get("/health/ready")

    assert response.status_code == 503
    body = HealthReadyResponse.model_validate(response.json())
    assert body.status == "degraded"
    assert body.checks["minio"].status == "error"
    assert body.checks["minio"].detail == "ConnectionRefusedError: [Errno 111] Connection refused"
    assert body.checks["postgres"].status == "ok"
    assert body.checks["redis"].status == "ok"


def test_health_ready_reports_a_timeout(make_client: ClientFactory) -> None:
    probes = FakeProbes(postgres=HANG, redis=HANG)
    response = make_client(probes, probe_timeout=0.2).get("/health/ready")

    assert response.status_code == 503
    checks = response.json()["checks"]
    for name in ("postgres", "redis"):
        assert checks[name] == {
            "status": "error",
            "latency_ms": 200.0,
            "detail": "timeout after 0.2s",
        }
    assert checks["minio"]["status"] == "ok"


def test_health_ready_sanitizes_credentials_in_errors(make_client: ClientFactory) -> None:
    error = OSError(
        f"could not connect to postgresql://sentinelforge:{POSTGRES_PASSWORD}@db:5432/sf "
        f"password={POSTGRES_PASSWORD}"
    )
    response = make_client(FakeProbes(postgres=error)).get("/health/ready")

    detail = response.json()["checks"]["postgres"]["detail"]
    assert POSTGRES_PASSWORD not in detail
    assert "postgresql://***@db:5432/sf" in detail
    assert_no_secret_fragments(response.text)


# ---------------------------------------------------------------- /api/v1/system/status


def test_system_status_is_ok_when_dependencies_and_worker_are_ok(
    make_client: ClientFactory,
) -> None:
    response = make_client().get("/api/v1/system/status")

    assert response.status_code == 200
    body = SystemStatusResponse.model_validate(response.json())
    assert body.status == "ok"
    assert body.service == "api"
    assert body.version == "0.1.0"
    assert body.environment == "test"
    assert set(body.checks) == {"postgres", "redis", "minio", "worker", "tor"}
    assert body.checks["tor"].status == "unconfigured"
    assert [p.provider for p in body.llm.providers] == ["anthropic", "nvidia", "gemini"]
    assert_no_secret_fragments(response.text)


def test_system_status_is_200_and_degraded_when_the_worker_is_unreachable(
    make_client: ClientFactory,
) -> None:
    probes = FakeProbes(worker=RuntimeError("no worker replied within 2.0s"))
    response = make_client(probes).get("/api/v1/system/status")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "degraded"
    assert body["checks"]["worker"]["status"] == "error"
    assert body["checks"]["worker"]["detail"] == "RuntimeError: no worker replied within 2.0s"
    assert body["checks"]["postgres"]["status"] == "ok"


def test_system_status_is_degraded_when_a_datastore_is_down(make_client: ClientFactory) -> None:
    response = make_client(FakeProbes(redis=ConnectionError("refused"))).get(
        "/api/v1/system/status"
    )
    assert response.status_code == 200
    assert response.json()["status"] == "degraded"


# ---------------------------------------------------------------- /api/v1/llm/providers


def test_llm_providers_reports_configuration_and_never_a_secret(
    make_client: ClientFactory,
) -> None:
    response = make_client().get("/api/v1/llm/providers")

    assert response.status_code == 200
    body = LLMProvidersResponse.model_validate(response.json())
    assert body.fallback_chain == ["anthropic", "nvidia", "gemini"]
    assert body.monthly_cost_cap_usd == 250.0
    by_name = {p.provider: p for p in body.providers}
    assert by_name["anthropic"].configured is True
    assert by_name["anthropic"].roles == ["architect"]
    assert by_name["anthropic"].models == ["test-model-a"]
    assert by_name["gemini"].roles == ["scout"]
    assert by_name["nvidia"].roles == ["corpus_analyst"]
    assert_no_secret_fragments(response.text)
    assert "integrate.api.nvidia.com" not in response.text


def test_llm_providers_reports_missing_keys_as_unconfigured(make_client: ClientFactory) -> None:
    settings = build_settings(anthropic_api_key="", nvidia_api_key="", gemini_api_key=" ")
    response = make_client(settings=settings).get("/api/v1/llm/providers")

    assert response.status_code == 200
    assert [p["configured"] for p in response.json()["providers"]] == [False, False, False]


# ---------------------------------------------------------------- middleware


def test_request_id_is_echoed_when_valid(make_client: ClientFactory) -> None:
    response = make_client().get("/health/live", headers={"X-Request-ID": "abc.DEF_123-x"})
    assert response.headers["X-Request-ID"] == "abc.DEF_123-x"


@pytest.mark.parametrize("candidate", ["has space", "a" * 129, "semi;colon", ""])
def test_request_id_is_replaced_by_a_uuid4_when_invalid(
    make_client: ClientFactory, candidate: str
) -> None:
    response = make_client().get("/health/live", headers={"X-Request-ID": candidate})
    generated = response.headers["X-Request-ID"]
    assert generated != candidate
    assert uuid.UUID(generated).version == 4


@pytest.mark.parametrize(
    "path", ["/health/live", "/health/ready", "/api/v1/system/status", "/api/v1/llm/providers"]
)
def test_every_endpoint_sends_no_store(make_client: ClientFactory, path: str) -> None:
    response = make_client().get(path)
    assert response.headers["Cache-Control"] == "no-store"
    assert re.fullmatch(r"[0-9a-f-]{36}", response.headers["X-Request-ID"])


def test_api_errors_use_the_envelope_with_the_request_id(make_client: ClientFactory) -> None:
    response = make_client().get("/api/v1/does-not-exist", headers={"X-Request-ID": "req-1"})

    assert response.status_code == 404
    assert response.json() == {
        "error": {"code": "not_found", "message": "Not Found", "request_id": "req-1"}
    }
    assert response.headers["Cache-Control"] == "no-store"


def test_api_method_not_allowed_uses_the_envelope(make_client: ClientFactory) -> None:
    response = make_client().post("/api/v1/llm/providers")
    assert response.status_code == 405
    assert response.json()["error"]["code"] == "method_not_allowed"


def test_unhandled_api_error_is_a_500_envelope_with_the_request_id() -> None:
    app = create_app(build_settings(), probes=FakeProbes())

    @app.get("/api/v1/boom")
    async def boom() -> None:
        raise RuntimeError(f"secret {POSTGRES_PASSWORD}")

    with TestClient(app) as client:
        response = client.get("/api/v1/boom", headers={"X-Request-ID": "req-500"})

    assert response.status_code == 500
    assert response.headers["X-Request-ID"] == "req-500"
    assert response.json() == {
        "error": {
            "code": "internal_error",
            "message": "Internal server error",
            "request_id": "req-500",
        }
    }


def test_non_api_404_keeps_the_default_body(make_client: ClientFactory) -> None:
    response = make_client().get("/nope")
    assert response.status_code == 404
    assert response.json() == {"detail": "Not Found"}


def test_cors_allows_only_configured_origins(make_client: ClientFactory) -> None:
    client = make_client()
    allowed = client.get("/health/live", headers={"Origin": "http://localhost:3000"})
    denied = client.get("/health/live", headers={"Origin": "https://evil.example.com"})

    assert allowed.headers["access-control-allow-origin"] == "http://localhost:3000"
    assert "access-control-allow-origin" not in denied.headers


def test_cors_preflight_carries_the_request_id(make_client: ClientFactory) -> None:
    response = make_client().options(
        "/api/v1/llm/providers",
        headers={"Origin": "http://localhost:3000", "Access-Control-Request-Method": "GET"},
    )
    assert response.status_code == 200
    assert "X-Request-ID" in response.headers


# ---------------------------------------------------------------- lifespan


def test_startup_ensures_every_bucket_and_shutdown_closes_probes(
    capsys: pytest.CaptureFixture[str],
) -> None:
    probes = FakeProbes()
    with TestClient(create_app(build_settings(), probes=probes)):
        assert probes.calls == ["ensure_buckets"]
    assert probes.closed is True

    events = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line[:1] == "{"]
    ready = [
        (e["bucket"], e["created"], e["object_lock"])
        for e in events
        if e["event"] == "bucket_ready"
    ]
    assert ready == [
        ("sentinelforge-evidence", True, True),
        ("sentinelforge-warc", False, True),
        ("sentinelforge-screenshots", False, False),
        ("sentinelforge-reports", False, None),
    ]
    unlocked = [e["bucket"] for e in events if e["event"] == "bucket_without_object_lock"]
    assert unlocked == ["sentinelforge-screenshots"]


def test_startup_continues_when_minio_is_unavailable(capsys: pytest.CaptureFixture[str]) -> None:
    probes = FakeProbes(
        ensure_buckets=ConnectionError(f"http://sentinelforge:{MINIO_PASSWORD}@minio:9000"),
        minio=ConnectionError("still down"),
    )
    with TestClient(create_app(build_settings(), probes=probes)) as client:
        response = client.get("/health/ready")

    assert response.status_code == 503
    assert response.json()["checks"]["minio"]["status"] == "error"
    logged = capsys.readouterr().out
    events = [json.loads(line) for line in logged.splitlines() if line.startswith("{")]
    warning = next(e for e in events if e["event"] == "buckets_unavailable")
    assert warning["level"] == "warning"
    assert warning["buckets"] == [
        "sentinelforge-evidence",
        "sentinelforge-warc",
        "sentinelforge-screenshots",
        "sentinelforge-reports",
    ]
    assert MINIO_PASSWORD not in logged


def test_startup_tolerates_a_hanging_minio() -> None:
    probes = FakeProbes(ensure_buckets=HANG)
    with TestClient(create_app(build_settings(), probes=probes, probe_timeout=0.05)) as client:
        assert client.get("/health/live").status_code == 200


# ---------------------------------------------------------------- schema status


def test_schema_status_reports_revision_counts_and_buckets(make_client: ClientFactory) -> None:
    response = make_client().get("/api/v1/system/schema")
    assert response.status_code == 200
    assert response.json() == {
        "alembic_revision": "0008",
        "tables": {"findings": 5, "users": 0},
        "buckets": [
            "sentinelforge-evidence",
            "sentinelforge-warc",
            "sentinelforge-screenshots",
            "sentinelforge-reports",
        ],
    }


def test_schema_status_lists_no_buckets_when_minio_is_down(make_client: ClientFactory) -> None:
    probes = FakeProbes(existing_buckets=ConnectionError("minio down"))
    body = make_client(probes=probes).get("/api/v1/system/schema").json()
    assert body["buckets"] == []
    assert body["alembic_revision"] == "0008"


@pytest.mark.parametrize(
    ("outcome", "message"),
    [
        (
            ConnectionError(f"postgresql://sf:{POSTGRES_PASSWORD}@db/sf refused"),
            "database unavailable",
        ),
        (ProbeNotConfiguredError("DATABASE_URL is not set"), "DATABASE_URL is not set"),
        (HANG, "database unavailable"),
    ],
)
def test_schema_status_is_503_with_the_envelope_when_postgres_fails(
    make_client: ClientFactory, outcome: object, message: str
) -> None:
    client = make_client(probes=FakeProbes(schema_summary=outcome), probe_timeout=0.05)
    response = client.get("/api/v1/system/schema")
    assert response.status_code == 503
    error = response.json()["error"]
    assert error["message"] == message
    assert POSTGRES_PASSWORD not in response.text


@pytest.mark.parametrize(
    ("overrides", "fragment"),
    [
        ({"postgres_password": "change-me-in-production"}, "POSTGRES_PASSWORD"),
        ({"minio_root_password": "change-me-in-production"}, "MINIO_ROOT_PASSWORD"),
        ({"tor_control_password": "change-me-in-production"}, "TOR_CONTROL_PASSWORD"),
        (
            {"database_url": "postgresql+asyncpg://u:change-me-in-production@db/sf"},
            "DATABASE_URL",
        ),
        ({"cors_origins": "https://app.example.com, *"}, "CORS_ORIGINS"),
    ],
)
def test_production_refuses_to_start_on_unsafe_configuration(
    overrides: dict[str, str], fragment: str
) -> None:
    settings = build_settings(app_env="production", **overrides)
    app = create_app(settings, probes=FakeProbes())

    with pytest.raises(UnsafeConfigurationError, match=fragment) as excinfo, TestClient(app):
        pass
    assert "change-me-in-production" not in str(excinfo.value)


def test_production_starts_with_safe_configuration() -> None:
    settings = build_settings(app_env="Production", cors_origins="https://app.example.com")
    check_production_safety(settings)
    with TestClient(create_app(settings, probes=FakeProbes())) as client:
        assert client.get("/health/live").status_code == 200


def test_placeholders_are_allowed_outside_production() -> None:
    check_production_safety(
        build_settings(
            app_env="development",
            postgres_password="change-me-in-production",
            cors_origins="*",
        )
    )
