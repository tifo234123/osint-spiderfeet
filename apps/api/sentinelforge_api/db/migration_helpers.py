"""Helpers shared by the hand-written Alembic revisions in ``apps/api/alembic/versions``."""

from __future__ import annotations

from collections.abc import Iterable

import sqlalchemy as sa
from alembic import context, op

ALLOW_DATA_LOSS_FLAG = "allow_data_loss"


class DataLossRefusedError(RuntimeError):
    pass


def set_lock_timeout() -> None:
    """A migration against a busy database fails fast instead of queueing every query."""
    op.execute("SET LOCAL lock_timeout = '5s'")


def run_statements(statements: Iterable[str]) -> None:
    # asyncpg prepares each statement, so a script with several statements is split up front.
    for statement in statements:
        op.execute(statement)


def data_loss_allowed() -> bool:
    flags = context.get_x_argument(as_dictionary=True)
    return flags.get(ALLOW_DATA_LOSS_FLAG, "").strip().lower() == "true"


def guard_data_loss(tables: Iterable[str]) -> None:
    """Refuses to drop a table holding rows unless ``-x allow_data_loss=true`` was passed."""
    if context.is_offline_mode() or data_loss_allowed():
        return
    bind = op.get_bind()
    populated = [
        table
        for table in tables
        # Table names come from the revision itself, never from input.
        if bind.execute(sa.text(f"SELECT EXISTS (SELECT 1 FROM {table})")).scalar()  # noqa: S608
    ]
    if populated:
        raise DataLossRefusedError(
            f"refusing to drop non-empty table(s) {', '.join(populated)}; "
            f"rerun with -x {ALLOW_DATA_LOSS_FLAG}=true to accept the data loss"
        )
