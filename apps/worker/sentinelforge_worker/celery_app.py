"""Celery application: ``celery -A sentinelforge_worker.celery_app worker``."""

from __future__ import annotations

import logging
import sys
from typing import Any

import structlog
from celery import Celery
from sentinelforge_shared.config import SharedSettings, get_settings


def configure_logging(level: str = "INFO") -> None:
    numeric = logging.getLevelNamesMapping().get(level.upper(), logging.INFO)
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(numeric),
        logger_factory=structlog.PrintLoggerFactory(sys.stdout),
        cache_logger_on_first_use=False,
    )


PLACEHOLDER_SECRET = "change-me-in-production"  # noqa: S105 - shipped placeholder


class UnsafeConfigurationError(RuntimeError):
    pass


def check_production_safety(settings: SharedSettings) -> None:
    """Refuses a production boot on shipped placeholder credentials."""
    if settings.app_env.strip().lower() != "production":
        return
    problems: list[str] = []
    for variable, secret in (
        ("POSTGRES_PASSWORD", settings.postgres_password),
        ("MINIO_ROOT_PASSWORD", settings.minio_root_password),
        ("TOR_CONTROL_PASSWORD", settings.tor_control_password),
    ):
        if secret is not None and secret.get_secret_value().strip().lower() == PLACEHOLDER_SECRET:
            problems.append(f"{variable} is still the placeholder value")
    if PLACEHOLDER_SECRET in settings.database_url.lower():
        problems.append("DATABASE_URL embeds the placeholder password")
    if problems:
        raise UnsafeConfigurationError(
            "refusing to start worker with APP_ENV=production: " + "; ".join(problems)
        )


def create_celery_app(settings: SharedSettings) -> Any:
    check_production_safety(settings)
    app = Celery(
        "sentinelforge",
        broker=settings.celery_broker_url or None,
        backend=settings.celery_result_backend or None,
        include=["sentinelforge_worker.tasks"],
    )
    app.conf.update(
        # JSON only: a pickle payload from anyone who can write to the broker is
        # remote code execution in the worker.
        task_serializer="json",
        result_serializer="json",
        accept_content=["json"],
        result_accept_content=["json"],
        timezone="UTC",
        enable_utc=True,
        task_acks_late=True,
        task_reject_on_worker_lost=True,
        worker_prefetch_multiplier=1,
        broker_connection_retry_on_startup=True,
        worker_hijack_root_logger=False,
        result_expires=3600,
    )
    return app


settings = get_settings()
configure_logging(settings.log_level)
app = create_celery_app(settings)
celery_app = app
