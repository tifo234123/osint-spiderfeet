from __future__ import annotations

import io
import re
from collections.abc import Iterator
from contextlib import redirect_stdout
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sentinelforge_shared.config import get_settings

from sentinelforge_api.db import TABLE_NAMES

API_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def alembic_config() -> Config:
    return Config(str(API_ROOT / "alembic.ini"))


@pytest.fixture
def offline_url(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://u:p@127.0.0.1:9/sf")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _render(config: Config, *args: str) -> str:
    out = io.StringIO()
    config.output_buffer = out
    with redirect_stdout(out):
        if args[0] == "upgrade":
            command.upgrade(config, args[1], sql=True)
        else:
            command.downgrade(config, args[1], sql=True)
    return out.getvalue()


def test_revision_chain_is_linear_0001_to_0008(alembic_config: Config) -> None:
    scripts = ScriptDirectory.from_config(alembic_config)
    assert scripts.get_heads() == ["0008"]
    chain = [rev.revision for rev in scripts.walk_revisions("base", "heads")]
    assert chain == ["0008", "0007", "0006", "0005", "0004", "0003", "0002", "0001"]


@pytest.mark.usefixtures("offline_url")
def test_offline_upgrade_creates_every_table_trigger_and_function(alembic_config: Config) -> None:
    sql = _render(alembic_config, "upgrade", "head")

    created = re.findall(r"CREATE TABLE (\w+)", sql)
    assert sorted(created) == sorted([*TABLE_NAMES, "alembic_version"])
    functions = set(re.findall(r"CREATE FUNCTION (sf_\w+)", sql))
    assert len(functions) == 8
    assert "CREATE EXTENSION IF NOT EXISTS pg_trgm" in sql
    assert sql.count("SET LOCAL lock_timeout = '5s'") == 8
    for trigger in (
        "trg_audit_log_append_only",
        "trg_llm_runs_append_only",
        "trg_raw_documents_frozen",
        "trg_raw_documents_write_once",
        "trg_raw_documents_no_delete",
        "trg_findings_span_documents",
    ):
        assert f"TRIGGER {trigger}" in sql


@pytest.mark.usefixtures("offline_url")
def test_offline_downgrade_drops_tables_in_reverse_and_never_cascades(
    alembic_config: Config,
) -> None:
    sql = _render(alembic_config, "downgrade", "0008:base")

    dropped = re.findall(r"DROP TABLE (\w+)", sql)
    assert dropped == [
        "notifications",
        "alert_rules",
        "watchlist",
        "findings",
        "breach_accounts",
        "breach_events",
        "entities",
        "raw_documents",
        "crawl_jobs",
        "sources",
        "source_candidates",
        "llm_runs",
        "audit_log",
        "users",
    ]
    assert len(re.findall(r"DROP FUNCTION sf_\w+", sql)) == 8
    assert "CASCADE" not in sql
    assert "DROP EXTENSION" not in sql
