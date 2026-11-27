from __future__ import annotations

import io
from contextlib import redirect_stdout
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory

API_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def alembic_config() -> Config:
    return Config(str(API_ROOT / "alembic.ini"))


def test_script_directory_loads_with_no_revisions_yet(alembic_config: Config) -> None:
    assert ScriptDirectory.from_config(alembic_config).get_heads() == []


def test_offline_upgrade_head_renders_without_a_database(
    alembic_config: Config, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://u:p@127.0.0.1:9/sf")
    from sentinelforge_shared.config import get_settings

    get_settings.cache_clear()
    out = io.StringIO()
    alembic_config.output_buffer = out
    with redirect_stdout(out):
        command.upgrade(alembic_config, "head", sql=True)
    get_settings.cache_clear()
    assert out.getvalue().split() == ["BEGIN;", "COMMIT;"]
