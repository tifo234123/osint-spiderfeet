"""Declarative base whose naming convention reproduces the constraint names of the migrations."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Final

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import DeclarativeBase

NAMING_CONVENTION: Final = {
    "pk": "pk_%(table_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "fk": "fk_%(table_name)s_%(column_0_N_name)s_%(referred_table_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
}

# JSON on SQLite keeps the models importable by tooling without PostgreSQL; the schema
# itself is only ever built by the Alembic revisions.
JSONB: Final = postgresql.JSONB().with_variant(sa.JSON(), "sqlite")


class Base(DeclarativeBase):
    metadata = sa.MetaData(naming_convention=NAMING_CONVENTION)


def closed_set(enum: type[StrEnum], length: int) -> sa.Enum:
    """A ``varchar(length)`` holding a member of ``enum``; the CHECK is declared separately."""
    return sa.Enum(
        enum,
        native_enum=False,
        create_constraint=False,
        length=length,
        values_callable=_enum_values,
        validate_strings=True,
    )


def _enum_values(enum: type[StrEnum]) -> list[str]:
    return [member.value for member in enum]


def in_check(column: str, values: Any) -> str:
    """``column IN ('a', 'b')`` for a closed set, in declaration order."""
    rendered = ", ".join(f"'{value}'" for value in values)
    return f"{column} IN ({rendered})"
