from __future__ import annotations

import asyncio
import time

import pytest
from conftest import MINIO_PASSWORD, POSTGRES_PASSWORD, FakeProbes, build_settings

from sentinelforge_api.probes import (
    BucketMissingError,
    BucketObjectLockError,
    DependencyProbes,
    ErrorSanitizer,
    ProbeNotConfiguredError,
    asyncpg_dsn,
    run_checks,
    run_probe,
)


@pytest.fixture
def sanitize() -> ErrorSanitizer:
    return ErrorSanitizer(build_settings(redis_url="redis://:Rd5TfW2nHx8Kp@redis:6379/0"))


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (
            "connect postgresql+asyncpg://admin:hunter22@db:5432/sf failed",
            "connect postgresql+asyncpg://***@db:5432/sf failed",
        ),
        ("redis://user@cache:6379 refused", "redis://***@cache:6379 refused"),
        ("dsn host=db password=hunter22 user=x", "dsn host=db password=*** user=x"),
        ("?access_key=AKIA1234&secret_key=abcd1234", "?access_key=***&secret_key=***"),
        ("Authorization token=abc.def.ghi", "Authorization token=***"),
        ("KeyError: 'bucket'", "KeyError: 'bucket'"),
    ],
)
def test_sanitizer_masks_userinfo_and_credential_pairs(
    sanitize: ErrorSanitizer, raw: str, expected: str
) -> None:
    assert sanitize(raw) == expected


def test_sanitizer_masks_every_configured_secret_value(sanitize: ErrorSanitizer) -> None:
    raw = f"auth failed for {POSTGRES_PASSWORD} / {MINIO_PASSWORD} / Rd5TfW2nHx8Kp"
    assert sanitize(raw) == "auth failed for *** / *** / ***"


def test_sanitizer_truncates_to_200_characters(sanitize: ErrorSanitizer) -> None:
    assert len(sanitize("x" * 500)) == 200


def test_sanitizer_masks_before_truncating(sanitize: ErrorSanitizer) -> None:
    raw = "x" * 190 + POSTGRES_PASSWORD
    assert POSTGRES_PASSWORD[:4] not in sanitize(raw)


def test_describe_prefixes_the_exception_class(sanitize: ErrorSanitizer) -> None:
    assert sanitize.describe(ConnectionError("line1\nline2")) == "ConnectionError: line1 line2"
    assert sanitize.describe(TimeoutError()) == "TimeoutError"


async def test_run_probe_reports_ok_with_latency(sanitize: ErrorSanitizer) -> None:
    async def ok() -> None:
        return None

    result = await run_probe(ok, timeout_s=1.0, sanitize=sanitize)
    assert result.status == "ok"
    assert result.detail is None
    assert result.latency_ms is not None
    assert result.latency_ms >= 0


async def test_run_probe_reports_unconfigured(sanitize: ErrorSanitizer) -> None:
    async def missing() -> None:
        raise ProbeNotConfiguredError("REDIS_URL is not set")

    result = await run_probe(missing, timeout_s=1.0, sanitize=sanitize)
    assert (result.status, result.detail, result.latency_ms) == (
        "unconfigured",
        "REDIS_URL is not set",
        None,
    )


async def test_run_probe_timeout_has_the_exact_contract_message(sanitize: ErrorSanitizer) -> None:
    async def hang() -> None:
        await asyncio.sleep(30)

    result = await run_probe(hang, timeout_s=0.05, sanitize=sanitize)
    assert (result.status, result.detail, result.latency_ms) == (
        "error",
        "timeout after 0.05s",
        50.0,
    )


async def test_run_checks_runs_probes_concurrently(sanitize: ErrorSanitizer) -> None:
    class Slow(FakeProbes):
        async def _run(self, name: str) -> None:
            await asyncio.sleep(0.3)

    started = time.perf_counter()
    checks = await run_checks(
        Slow(), ("postgres", "redis", "minio", "worker"), timeout_s=2.0, sanitize=sanitize
    )
    elapsed = time.perf_counter() - started

    assert all(check.status == "ok" for check in checks.values())
    # Sequential execution would take at least 1.2 s.
    assert elapsed < 1.1


async def test_real_probes_report_missing_endpoints_as_unconfigured(
    sanitize: ErrorSanitizer,
) -> None:
    probes = DependencyProbes(
        build_settings(database_url="", redis_url="", minio_endpoint="", celery_broker_url="")
    )
    checks = await run_checks(
        probes, ("postgres", "redis", "minio", "worker"), timeout_s=1.0, sanitize=sanitize
    )
    assert {name: check.status for name, check in checks.items()} == {
        "postgres": "unconfigured",
        "redis": "unconfigured",
        "minio": "unconfigured",
        "worker": "unconfigured",
    }
    await probes.aclose()


async def test_real_postgres_probe_never_leaks_the_password_on_failure() -> None:
    # Port 9 (discard) on loopback refuses immediately on every CI runner.
    settings = build_settings(
        database_url=f"postgresql+asyncpg://sentinelforge:{POSTGRES_PASSWORD}@127.0.0.1:9/sf"
    )
    probes = DependencyProbes(settings, timeout=1.0)
    result = await run_probe(probes.postgres, timeout_s=1.0, sanitize=ErrorSanitizer(settings))
    await probes.aclose()

    assert result.status == "error"
    assert result.detail is not None
    assert POSTGRES_PASSWORD not in result.detail


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("postgresql+asyncpg://u:p@h/db", "postgresql://u:p@h/db"),
        ("postgres+psycopg://u@h/db", "postgresql://u@h/db"),
        ("postgresql://u@h/db", "postgresql://u@h/db"),
    ],
)
def test_asyncpg_dsn_strips_the_driver_suffix(url: str, expected: str) -> None:
    assert asyncpg_dsn(url) == expected


# ---------------------------------------------------------------- buckets


class FakeBucket:
    def __init__(self, name: str) -> None:
        self.name = name


class FakeMinio:
    """``lock_error`` is the S3 code returned when a bucket is created with object lock."""

    def __init__(self, existing: dict[str, bool] | None = None, lock_error: str | None = None):
        self.buckets: dict[str, bool] = dict(existing or {})
        self.lock_error = lock_error
        self.made: list[tuple[str, bool]] = []

    def bucket_exists(self, name: str) -> bool:
        return name in self.buckets

    def list_buckets(self) -> list[FakeBucket]:
        return [FakeBucket(name) for name in self.buckets]

    def make_bucket(self, name: str, object_lock: bool = False) -> None:
        self.made.append((name, object_lock))
        if object_lock and self.lock_error:
            raise _s3_error(self.lock_error)
        self.buckets[name] = object_lock

    def get_object_lock_config(self, name: str) -> object:
        if not self.buckets[name]:
            raise _s3_error("ObjectLockConfigurationNotFoundError")
        return object()


def _s3_error(code: str) -> Exception:
    from minio.error import S3Error

    return S3Error(None, code, code, "resource", "request-id", "host-id")  # type: ignore[arg-type]


def _probes_with(client: FakeMinio) -> DependencyProbes:
    probes = DependencyProbes(build_settings())
    probes._minio = client  # type: ignore[assignment]
    return probes


async def test_ensure_buckets_creates_all_four_and_locks_only_evidence_buckets() -> None:
    client = FakeMinio()
    states = await _probes_with(client).ensure_buckets()

    assert client.made == [
        ("sentinelforge-evidence", True),
        ("sentinelforge-warc", True),
        ("sentinelforge-screenshots", True),
        ("sentinelforge-reports", False),
    ]
    assert [(s.name, s.created, s.object_lock) for s in states] == [
        ("sentinelforge-evidence", True, True),
        ("sentinelforge-warc", True, True),
        ("sentinelforge-screenshots", True, True),
        ("sentinelforge-reports", True, None),
    ]


async def test_ensure_buckets_is_idempotent_and_reports_an_unlocked_legacy_bucket() -> None:
    client = FakeMinio(
        existing={
            "sentinelforge-evidence": False,
            "sentinelforge-warc": True,
            "sentinelforge-screenshots": True,
            "sentinelforge-reports": False,
        }
    )
    states = await _probes_with(client).ensure_buckets()

    assert client.made == []
    assert [(s.created, s.object_lock) for s in states] == [
        (False, False),
        (False, True),
        (False, True),
        (False, None),
    ]


async def test_ensure_buckets_fails_closed_without_lock_support() -> None:
    from minio.error import S3Error

    client = FakeMinio(lock_error="NotImplemented")
    with pytest.raises(S3Error):
        await _probes_with(client).ensure_buckets()


async def test_minio_readiness_fails_when_evidence_bucket_lacks_object_lock() -> None:
    client = FakeMinio(
        existing={
            "sentinelforge-evidence": False,
            "sentinelforge-warc": True,
            "sentinelforge-screenshots": True,
            "sentinelforge-reports": False,
        }
    )
    with pytest.raises(BucketObjectLockError, match="sentinelforge-evidence"):
        await _probes_with(client).minio()


async def test_ensure_buckets_treats_a_lost_creation_race_as_existing() -> None:
    client = FakeMinio()

    def racing_make(name: str, object_lock: bool = False) -> None:
        # Another replica creates the bucket between our exists check and our create.
        client.buckets[name] = object_lock
        raise _s3_error("BucketAlreadyOwnedByYou")

    client.make_bucket = racing_make  # type: ignore[method-assign]
    states = await _probes_with(client).ensure_buckets()
    assert [s.created for s in states] == [False, False, False, False]


async def test_minio_readiness_names_every_missing_bucket() -> None:
    client = FakeMinio(existing={"sentinelforge-evidence": True, "sentinelforge-reports": False})
    with pytest.raises(BucketMissingError, match="sentinelforge-warc, sentinelforge-screenshots"):
        await _probes_with(client).minio()


async def test_minio_readiness_passes_when_every_bucket_exists() -> None:
    client = FakeMinio()
    probes = _probes_with(client)
    await probes.ensure_buckets()
    await probes.minio()
    assert await probes.existing_buckets() == [
        "sentinelforge-evidence",
        "sentinelforge-warc",
        "sentinelforge-screenshots",
        "sentinelforge-reports",
    ]


async def test_schema_summary_requires_a_database_url() -> None:
    probes = DependencyProbes(build_settings(database_url=""))
    with pytest.raises(ProbeNotConfiguredError, match="DATABASE_URL"):
        await probes.schema_summary()
