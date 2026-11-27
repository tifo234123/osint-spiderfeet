from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from sentinelforge_shared.config import SharedSettings

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch: pytest.MonkeyPatch) -> None:
    # A developer shell may export real provider keys; no test may read them.
    for name in SharedSettings.model_fields:
        monkeypatch.delenv(name.upper(), raising=False)


@pytest.fixture
def make_settings() -> Callable[..., SharedSettings]:
    def _make(**overrides: Any) -> SharedSettings:
        values: dict[str, Any] = {
            "llm_monthly_cost_cap_usd": 100.0,
            "llm_max_retries": 2,
            "llm_request_timeout_seconds": 5.0,
            "llm_fallback_chain": "anthropic,nvidia,gemini",
        }
        values.update(overrides)
        return SharedSettings(_env_file=None, **values)

    return _make


@pytest.fixture(scope="session")
def breach_sample() -> dict[str, Any]:
    with (FIXTURES / "synthetic_breach_sample.json").open(encoding="utf-8") as fh:
        data: dict[str, Any] = json.load(fh)
    return data
