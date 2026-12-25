"""FastAPI application: health probes, system status, the LLM provider surface and breach lookup."""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Final

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sentinelforge_shared.config import SharedSettings, get_settings
from sentinelforge_shared.llm_router import LLMRouter
from sentinelforge_shared.schemas import (
    DependencyCheck,
    HealthLiveResponse,
    HealthReadyResponse,
    LLMProvidersResponse,
    SchemaStatusResponse,
    SystemStatusResponse,
    TorHealthStatus,
)
from sentinelforge_shared.tor import CircuitManager, check_tor_health

from . import __version__
from .breaches.router import router as breaches_router
from .breaches.service import BreachLookupService
from .crawler.router import router as crawler_router
from .crawler.service import CrawlerService
from .logging import configure_logging, get_logger
from .middleware import RequestContextMiddleware, install_error_handlers
from .parser.router import router as parser_router
from .parser.service import ParserService
from .probes import (
    CORE_CHECKS,
    PROBE_TIMEOUT_SECONDS,
    STATUS_CHECKS,
    DependencyProbes,
    ErrorSanitizer,
    ProbeNotConfiguredError,
    ProbeSet,
    run_checks,
)
from .scout.router import router as scout_router
from .scout.service import ScoutService

PLACEHOLDER_SECRET: Final = "change-me-in-production"  # noqa: S105 - the shipped placeholder
SERVICE_NAME: Final = "api"
TOR_CHECK_TIMEOUT_SECONDS: Final = 2.0

log = get_logger(__name__)


class UnsafeConfigurationError(RuntimeError):
    pass


def check_production_safety(settings: SharedSettings) -> None:
    """Refuses a production boot on shipped placeholder credentials or wildcard CORS.

    The message names the variables, never their values."""
    if settings.app_env.strip().lower() != "production":
        return
    problems: list[str] = []
    for variable, secret in (
        ("POSTGRES_PASSWORD", settings.postgres_password),
        ("MINIO_ROOT_PASSWORD", settings.minio_root_password),
        ("TOR_CONTROL_PASSWORD", settings.tor_control_password),
        ("PASSWORD_HMAC_KEY", settings.password_hmac_key),
    ):
        if secret is not None and secret.get_secret_value().strip().lower() == PLACEHOLDER_SECRET:
            problems.append(f"{variable} is still the placeholder value")
    if PLACEHOLDER_SECRET in settings.database_url.lower():
        problems.append("DATABASE_URL embeds the placeholder password")
    if "*" in settings.cors_origin_list:
        problems.append("CORS_ORIGINS must not contain '*'")
    if problems:
        raise UnsafeConfigurationError(
            "refusing to start with APP_ENV=production: " + "; ".join(problems)
        )


def _version(settings: SharedSettings) -> str:
    return settings.app_version.strip() or "0.0.0"


def create_app(
    settings: SharedSettings | None = None,
    *,
    probes: ProbeSet | None = None,
    probe_timeout: float = PROBE_TIMEOUT_SECONDS,
    breach_service: BreachLookupService | None = None,
    crawler_service: CrawlerService | None = None,
    scout_service: ScoutService | None = None,
    parser_service: ParserService | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    sanitize = ErrorSanitizer(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        check_production_safety(settings)
        active = probes if probes is not None else DependencyProbes(settings, timeout=probe_timeout)
        app.state.probes = active
        app.state.started_at = datetime.now(UTC)
        await _ensure_buckets(active, settings, sanitize, probe_timeout)
        router = LLMRouter(settings=settings)
        app.state.llm_router = router
        breaches = breach_service or BreachLookupService.from_settings(settings)
        app.state.breach_service = breaches
        crawler = crawler_service or CrawlerService.from_settings(settings)
        app.state.crawler_service = crawler
        scout = scout_service or ScoutService.from_settings(settings)
        app.state.scout_service = scout
        parser = parser_service or ParserService.from_settings(settings)
        app.state.parser_service = parser
        log.info(
            "api_started",
            version=_version(settings),
            environment=settings.app_env,
            configured_providers=[
                p.provider for p in settings.provider_summaries() if p.configured
            ],
        )
        try:
            yield
        finally:
            await parser.aclose()
            await scout.aclose()
            await crawler.aclose()
            await breaches.aclose()
            await router.aclose()
            await active.aclose()

    app = FastAPI(
        title="OSINT-SpiderFeet API",
        version=__version__,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.sanitize = sanitize
    app.state.probe_timeout = probe_timeout
    app.state.circuit_manager = CircuitManager.from_settings(settings)

    async def tor_health_status(request: Request) -> TorHealthStatus:
        status = await check_tor_health(
            settings, request.app.state.circuit_manager, timeout_s=TOR_CHECK_TIMEOUT_SECONDS
        )
        if status.detail is None:
            return status
        return status.model_copy(update={"detail": sanitize(status.detail)})

    async def tor_check(request: Request) -> DependencyCheck:
        started = time.perf_counter()
        status = await tor_health_status(request)
        latency = round(max(0.0, (time.perf_counter() - started) * 1000), 1)
        if status.status == "unconfigured":
            return DependencyCheck(status="unconfigured", detail=status.detail)
        if status.status == "bootstrapping":
            detail = f"bootstrapping {status.bootstrap_progress}%"
            if status.detail:
                detail = sanitize(f"{detail}: {status.detail}")
            check = DependencyCheck(status="error", latency_ms=latency, detail=detail)
        elif status.status == "error":
            check = DependencyCheck(status="error", latency_ms=latency, detail=status.detail)
        else:
            return DependencyCheck(status="ok", latency_ms=latency)
        log.warning(
            "dependency_check_failed", check="tor", status=check.status, detail=check.detail
        )
        return check

    install_error_handlers(app)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        expose_headers=["X-Request-ID"],
    )
    app.add_middleware(RequestContextMiddleware)

    @app.get("/health/live", response_model=HealthLiveResponse, tags=["health"])
    async def health_live() -> HealthLiveResponse:
        return HealthLiveResponse(service=SERVICE_NAME, version=_version(settings))

    @app.get(
        "/health/ready",
        response_model=HealthReadyResponse,
        responses={503: {"model": HealthReadyResponse}},
        tags=["health"],
    )
    async def health_ready(request: Request) -> JSONResponse:
        checks = await run_checks(
            request.app.state.probes, CORE_CHECKS, timeout_s=probe_timeout, sanitize=sanitize
        )
        ready = all(check.status == "ok" for check in checks.values())
        body = HealthReadyResponse(
            status="ready" if ready else "degraded",
            checks=checks,
            timestamp=datetime.now(UTC),
        )
        return JSONResponse(body.model_dump(mode="json"), status_code=200 if ready else 503)

    @app.get("/api/v1/system/status", response_model=SystemStatusResponse, tags=["system"])
    async def system_status(request: Request) -> SystemStatusResponse:
        dependencies = run_checks(
            request.app.state.probes, STATUS_CHECKS, timeout_s=probe_timeout, sanitize=sanitize
        )
        if settings.tor_enabled:
            checks, tor = await asyncio.gather(dependencies, tor_check(request))
            checks["tor"] = tor
        else:
            checks = await dependencies
        # Tor without a control password is a deployment choice, not an outage.
        healthy = all(
            check.status == "ok" or (name == "tor" and check.status == "unconfigured")
            for name, check in checks.items()
        )
        return SystemStatusResponse(
            service=SERVICE_NAME,
            version=_version(settings),
            environment=settings.app_env.strip() or "development",
            status="ok" if healthy else "degraded",
            checks=checks,
            llm=settings.llm_providers_response(),
            timestamp=datetime.now(UTC),
        )

    @app.get("/api/v1/system/schema", response_model=SchemaStatusResponse, tags=["system"])
    async def system_schema(request: Request) -> SchemaStatusResponse:
        """Applied revision and row count per table; no row content ever leaves here."""
        active: ProbeSet = request.app.state.probes
        try:
            summary = await asyncio.wait_for(active.schema_summary(), timeout=probe_timeout)
        except ProbeNotConfiguredError as exc:
            raise HTTPException(status_code=503, detail=sanitize(str(exc))) from exc
        except Exception as exc:
            detail = f"timeout after {probe_timeout}s" if isinstance(exc, TimeoutError) else None
            log.warning("schema_status_failed", detail=detail or sanitize.describe(exc))
            raise HTTPException(status_code=503, detail="database unavailable") from exc
        try:
            buckets = await asyncio.wait_for(active.existing_buckets(), timeout=probe_timeout)
        except Exception as exc:
            # Bucket listing is informative here; /health/ready is where MinIO errors surface.
            log.warning("schema_buckets_unavailable", detail=sanitize.describe(exc))
            buckets = []
        return SchemaStatusResponse(
            alembic_revision=summary.alembic_revision,
            tables=summary.tables,
            buckets=buckets,
        )

    @app.get("/api/v1/tor/health", response_model=TorHealthStatus, tags=["tor"])
    async def tor_health(request: Request) -> TorHealthStatus:
        return await tor_health_status(request)

    @app.get("/api/v1/llm/providers", response_model=LLMProvidersResponse, tags=["llm"])
    async def llm_providers() -> LLMProvidersResponse:
        return settings.llm_providers_response()

    app.include_router(breaches_router)
    app.include_router(crawler_router)
    app.include_router(scout_router)
    app.include_router(parser_router)

    return app


async def _ensure_buckets(
    probes: ProbeSet, settings: SharedSettings, sanitize: ErrorSanitizer, timeout_s: float
) -> None:
    """Startup continues on failure: ``/health/ready`` then reports the MinIO error."""
    # Up to four buckets, each a few round trips.
    budget = timeout_s * max(1, len(settings.minio_buckets))
    try:
        states = await asyncio.wait_for(probes.ensure_buckets(), timeout=budget)
    except Exception as exc:
        detail = f"timeout after {budget}s" if isinstance(exc, TimeoutError) else None
        log.warning(
            "buckets_unavailable",
            buckets=list(settings.minio_buckets),
            detail=detail or sanitize.describe(exc),
        )
        return
    for state in states:
        log.info(
            "bucket_ready", bucket=state.name, created=state.created, object_lock=state.object_lock
        )
        if state.object_lock is False:
            log.warning("bucket_without_object_lock", bucket=state.name)


app = create_app()
