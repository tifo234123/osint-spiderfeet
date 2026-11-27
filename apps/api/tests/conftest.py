from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sentinelforge_shared.config import SharedSettings

from sentinelforge_api.main import create_app
from sentinelforge_api.probes import BucketState, SchemaSummary

# Random-looking with DO-NOT-LEAK marker so gitleaks allowlists them while still
# verifying no four-character run leaks into API responses or logs.
ANTHROPIC_KEY = "DO-NOT-LEAK-Qz7XwK9pVr3mLb8T"
NVIDIA_KEY = "DO-NOT-LEAK-Hj4NcY2fRu6dGs1W"
GEMINI_KEY = "DO-NOT-LEAK-Vb5MxE8kTq0zPa3J"
POSTGRES_PASSWORD = "DO-NOT-LEAK-Pw9GhZr2Kx7Yn4Lq"
MINIO_PASSWORD = "DO-NOT-LEAK-Mn3QsV8bJw1Xt6Rc"

HANG = object()


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch: pytest.MonkeyPatch) -> None:
    # A developer shell may export real provider keys; no test may read them.
    for name in SharedSettings.model_fields:
        monkeypatch.delenv(name.upper(), raising=False)


def build_settings(**overrides: Any) -> SharedSettings:
    values: dict[str, Any] = {
        "app_env": "test",
        "app_version": "0.1.0",
        "cors_origins": "http://localhost:3000",
        "postgres_password": POSTGRES_PASSWORD,
        "minio_root_user": "sentinelforge",
        "minio_root_password": MINIO_PASSWORD,
        "database_url": f"postgresql+asyncpg://sentinelforge:{POSTGRES_PASSWORD}@db:5432/sf",
        "redis_url": "redis://redis:6379/0",
        "celery_broker_url": "redis://redis:6379/1",
        "minio_endpoint": "minio:9000",
        "anthropic_api_key": ANTHROPIC_KEY,
        "nvidia_api_key": NVIDIA_KEY,
        "gemini_api_key": GEMINI_KEY,
        "llm_architect_provider": "anthropic",
        "llm_architect_model": "test-model-a",
        "llm_architect_effort": "high",
        "llm_scout_provider": "gemini",
        "llm_scout_model": "test-model-b",
        "llm_corpus_analyst_provider": "nvidia",
        "llm_corpus_analyst_model": "test-model-b",
        "llm_fallback_anthropic_model": "test-model-a",
        "llm_fallback_chain": "anthropic,nvidia,gemini",
        "llm_monthly_cost_cap_usd": 250.0,
    }
    values.update(overrides)
    return SharedSettings(_env_file=None, **values)


class FakeProbes:
    """Each check maps to ``None`` (ok), an exception to raise, or ``HANG``."""

    def __init__(self, **outcomes: object) -> None:
        self.outcomes: dict[str, object] = {
            "postgres": None,
            "redis": None,
            "minio": None,
            "worker": None,
            "ensure_buckets": None,
            "existing_buckets": None,
            "schema_summary": None,
        }
        self.outcomes.update(outcomes)
        self.calls: list[str] = []
        self.closed = False
        self.bucket_states = [
            BucketState("sentinelforge-evidence", created=True, object_lock=True),
            BucketState("sentinelforge-warc", created=False, object_lock=True),
            BucketState("sentinelforge-screenshots", created=False, object_lock=False),
            BucketState("sentinelforge-reports", created=False, object_lock=None),
        ]
        self.summary = SchemaSummary(alembic_revision="0008", tables={"findings": 5, "users": 0})

    async def _run(self, name: str) -> None:
        self.calls.append(name)
        outcome = self.outcomes[name]
        if outcome is HANG:
            await asyncio.sleep(30)
        if isinstance(outcome, BaseException):
            raise outcome

    async def postgres(self) -> None:
        await self._run("postgres")

    async def redis(self) -> None:
        await self._run("redis")

    async def minio(self) -> None:
        await self._run("minio")

    async def worker(self, timeout_s: float) -> None:
        await self._run("worker")

    async def ensure_buckets(self) -> list[BucketState]:
        await self._run("ensure_buckets")
        return list(self.bucket_states)

    async def existing_buckets(self) -> list[str]:
        await self._run("existing_buckets")
        return [state.name for state in self.bucket_states]

    async def schema_summary(self) -> SchemaSummary:
        await self._run("schema_summary")
        return self.summary

    async def aclose(self) -> None:
        self.closed = True


ClientFactory = Callable[..., TestClient]


@pytest.fixture
def make_client() -> Iterator[ClientFactory]:
    opened: list[TestClient] = []

    def _make(
        probes: FakeProbes | None = None,
        settings: SharedSettings | None = None,
        probe_timeout: float = 2.0,
    ) -> TestClient:
        app = create_app(
            settings or build_settings(),
            probes=probes or FakeProbes(),
            probe_timeout=probe_timeout,
        )
        client = TestClient(app)
        client.__enter__()
        opened.append(client)
        return client

    yield _make
    for client in opened:
        client.__exit__(None, None, None)
