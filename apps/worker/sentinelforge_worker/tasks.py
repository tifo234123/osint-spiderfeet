"""Worker tasks. Every argument and result is JSON-serializable."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any

import structlog
from sentinelforge_shared.config import SharedSettings, get_settings
from sentinelforge_shared.llm_router import LLMRouter
from sentinelforge_shared.schemas import LLMProvider
from sentinelforge_shared.tor import CircuitManager, check_tor_health

from .celery_app import app

log = structlog.get_logger(__name__)


def build_router(settings: SharedSettings) -> LLMRouter:
    return LLMRouter(settings=settings)


@app.task(name="sentinelforge.ping")
def ping() -> dict[str, str]:
    settings = get_settings()
    return {
        "status": "ok",
        "service": "worker",
        "version": settings.app_version.strip() or "0.0.0",
        "timestamp": datetime.now(UTC).isoformat(),
    }


@app.task(name="sentinelforge.llm_probe")
def llm_probe(provider: str) -> dict[str, Any]:
    """Checks one provider's credential and model with a minimal call.

    Unconfigured providers answer ``unconfigured`` without any network traffic."""
    try:
        target = LLMProvider(provider.strip().lower())
    except ValueError as exc:
        known = ", ".join(p.value for p in LLMProvider)
        raise ValueError(f"unknown provider {provider!r}; expected one of {known}") from exc
    settings = get_settings()
    check = asyncio.run(_probe(settings, target))
    log.info("llm_probe", provider=target.value, status=check["status"])
    return {"provider": target.value, **check, "timestamp": datetime.now(UTC).isoformat()}


async def _probe(settings: SharedSettings, provider: LLMProvider) -> dict[str, Any]:
    async with build_router(settings) as router:
        result = await router.probe(provider)
    return result.model_dump(mode="json")


@lru_cache(maxsize=1)
def circuit_manager() -> CircuitManager:
    """One manager per worker process, so cooldown and backoff state outlive a single task."""
    return CircuitManager.from_settings(get_settings())


@app.task(name="sentinelforge.tor_health")
def tor_health() -> dict[str, Any]:
    """Tor bootstrap and circuit state as seen from the worker; never the control password."""
    status = asyncio.run(check_tor_health(get_settings(), circuit_manager()))
    log.info("tor_health", status=status.status, bootstrap_progress=status.bootstrap_progress)
    return {**status.model_dump(mode="json"), "timestamp": datetime.now(UTC).isoformat()}
