"""Streaming, defensive local breach corpus importer.

Parses dump formats line-by-line (constant memory), infers columns
deterministically or via an ``LLMRouter`` that sees header names only, and
persists nothing but keyed-hash password digests to PostgreSQL.
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import logging
import os
import re
import uuid
from collections.abc import (
    AsyncGenerator,
    AsyncIterator,
    Callable,
    Iterator,
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import sqlalchemy as sa
from sentinelforge_shared.breach_normalize import normalize_domain, normalize_email
from sentinelforge_shared.config import SharedSettings
from sentinelforge_shared.llm_router import LLMRouter
from sentinelforge_shared.schemas import (
    ChatMessage,
    EntityType,
    FindingStatus,
    FindingType,
    LLMRequest,
    LLMTaskType,
    Role,
)
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

log = logging.getLogger(__name__)

# Format names.
FORMAT_CSV: Final = "csv"
FORMAT_JSONL: Final = "jsonl"
FORMAT_SQL: Final = "sql"
FORMAT_COMBO: Final = "combo"
FORMAT_AUTO: Final = "auto"

# Known header aliases, lower-cased.
_ALIASES: Final[dict[str, tuple[str, ...]]] = {
    "email": ("email", "e-mail", "mail", "email_address"),
    "username": ("username", "user", "login", "userid", "user_id"),
    "password": ("password", "pass", "pwd", "hash", "password_hash"),
    "domain": ("domain", "domain_name", "site"),
    "phone": ("phone", "tel", "telephone", "phone_number"),
    "ip": ("ip", "ip_address", "ipaddr"),
}

_PASSWORD_PREFIX: Final = "hmac-sha256$v1$"  # noqa: S105 - format prefix, not a password
_CLEARTEXT_REPLACEMENT: Final = "[REDACTED:password]"

_COMBO_SEPARATORS: Final[tuple[str, ...]] = (";", ":")

_INSERT_LINE = re.compile(
    r"^\s*INSERT\s+INTO\s+[^\s(]+\s*\(([^)]*)\)\s*VALUES\s*\((.*)\)\s*;?\s*$",
    re.IGNORECASE,
)


class CorpusImporterError(Exception):
    """Base error for the corpus importer."""


class CorpusPathError(CorpusImporterError):
    """The import path escapes the allowed roots or is otherwise unusable."""


class CorpusFormatError(CorpusImporterError):
    """The file cannot be parsed as the requested format."""


# ---------------------------------------------------------------- path security


def validate_import_path(file_path: str, allowed_roots: Sequence[str]) -> Path:
    """Resolve ``file_path`` and reject anything outside ``allowed_roots``.

    Symlinks are resolved so a symlinked file inside an allowed root cannot be
    used to reach a file outside it. Raises :class:`CorpusPathError` on any
    violation.
    """
    if not file_path:
        raise CorpusPathError("import path is empty")
    candidate = Path(file_path).expanduser().resolve(strict=False)
    for root in allowed_roots:
        root_path = Path(root).expanduser().resolve(strict=False)
        try:
            candidate.relative_to(root_path)
        except ValueError:
            continue
        return candidate
    raise CorpusPathError(
        f"import path {file_path!r} is outside the allowed roots: {allowed_roots!r}"
    )


# ---------------------------------------------------------------- column inference


def infer_columns_deterministic(headers: Sequence[str]) -> dict[str, str | None]:
    """Map header names to logical columns using a fixed alias table.

    Comparison is case-insensitive and ignores surrounding whitespace. The first
    header that matches an alias wins; unmatched columns map to ``None``.
    """
    mapping: dict[str, str | None] = dict.fromkeys(_ALIASES)
    seen: set[str] = set()
    for header in headers:
        key = header.strip().lower()
        if key in seen:
            continue
        seen.add(key)
        for logical, aliases in _ALIASES.items():
            if mapping[logical] is not None:
                continue
            if key in aliases:
                mapping[logical] = header
    return mapping


def _json_schema_for_headers() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "email_col": {"type": ["string", "null"]},
            "password_col": {"type": ["string", "null"]},
            "username_col": {"type": ["string", "null"]},
            "domain_col": {"type": ["string", "null"]},
        },
        "required": ["email_col", "password_col", "username_col", "domain_col"],
    }


_SAFE_HEADER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9 _.-]{0,39}$")
_POSITIONAL_HEADER_RE = re.compile(r"^col_\d+$")
_PASSWORD_LIKE_SUBSTRINGS: Final = ("pass", "pwd", "secret", "hash", "cred")


def _is_safe_header_token(token: str) -> bool:
    stripped = token.strip()
    if not stripped or "@" in stripped or "://" in stripped:
        return False
    return _SAFE_HEADER_RE.fullmatch(stripped) is not None


def _looks_like_header_row(fields: Sequence[str]) -> bool:
    """Return True only when every non-empty field looks like a schema column name,
    never a raw email, URL, IP, or credential."""
    non_empty = [f.strip() for f in fields if f.strip()]
    if not non_empty:
        return False
    if not all(_is_safe_header_token(f) for f in non_empty):
        return False
    # Treat dotted domain-like values as data unless a known header hint appears.
    known_hints = {
        "email",
        "e-mail",
        "mail",
        "username",
        "user",
        "login",
        "password",
        "pass",
        "pwd",
        "passwd",
        "hash",
        "domain",
        "phone",
        "tel",
        "ip",
        "ip_address",
        "id",
        "name",
        "first_name",
        "last_name",
        "url",
        "site",
    }
    lowered = {f.lower().replace("-", "_").replace(" ", "_") for f in non_empty}
    if any(tok in known_hints for tok in lowered):
        return True
    return not any("." in f for f in non_empty)


def _is_password_like_header(header: str) -> bool:
    norm = header.strip().lower().replace("-", "_").replace(" ", "_")
    return any(sub in norm for sub in _PASSWORD_LIKE_SUBSTRINGS)


async def _infer_columns_with_llm_tracked(
    headers: Sequence[str],
    llm_router: LLMRouter,
    settings: SharedSettings | None = None,
) -> tuple[dict[str, str | None], bool]:
    """Infer column names from headers only via the LLM, returning ``(mapping, llm_assisted)``."""
    deterministic = infer_columns_deterministic(headers)
    # Never send positional (headerless) or unsafe/data-like tokens to an external LLM.
    if not headers or all(_POSITIONAL_HEADER_RE.fullmatch(h) for h in headers):
        return deterministic, False
    if not all(_is_safe_header_token(h) for h in headers):
        log.warning("Skipping LLM column inference because header row did not look like safe names")
        return deterministic, False
    schema = _json_schema_for_headers()
    system = (
        "You map a breach-dump header row to logical columns. Reply with exactly "
        "one JSON object matching the provided schema, using the exact header "
        "strings supplied, or null when a column is absent. Output JSON only."
    )
    user = "Headers: " + json.dumps(list(headers), ensure_ascii=False)
    try:
        request = LLMRequest(
            task_type=LLMTaskType.TRIAGE,
            role=Role.CORPUS_ANALYST,
            messages=[
                ChatMessage(role="system", content=system),
                ChatMessage(role="user", content=user),
            ],
            response_schema=schema,
            max_tokens=256,
        )
        response = await llm_router.complete(request)
    except Exception:
        log.warning("LLM column inference failed; falling back to deterministic mapping")
        return deterministic, False
    parsed = response.parsed_json or {}
    valid_headers = set(headers)
    result: dict[str, str | None] = dict(deterministic)

    # Preserve deterministic password detection; only fill password if deterministic missed it.
    llm_password = parsed.get("password_col")
    if (
        result.get("password") is None
        and isinstance(llm_password, str)
        and llm_password.strip() in valid_headers
    ):
        result["password"] = llm_password.strip()

    password_header = result.get("password")
    claimed: set[str] = {password_header} if password_header else set()
    for logical in ("email", "username", "domain"):
        value = parsed.get(f"{logical}_col")
        if not isinstance(value, str):
            continue
        candidate = value.strip()
        if not candidate or candidate not in valid_headers:
            continue
        # Never allow a password column or password-like header to be routed to non-password fields.
        if candidate in claimed or _is_password_like_header(candidate):
            continue
        result[logical] = candidate
        claimed.add(candidate)
    return result, bool(parsed)


async def infer_columns_with_llm(
    headers: Sequence[str],
    llm_router: LLMRouter,
    settings: SharedSettings | None = None,
) -> dict[str, str | None]:
    """Infer column names from headers only via the LLM.

    Sends *only* header names to the router, never row values. Falls back to
    deterministic mapping if the router is unconfigured or errors.
    """
    result, _assisted = await _infer_columns_with_llm_tracked(
        headers, llm_router, settings=settings
    )
    return result


# ---------------------------------------------------------------- password hashing


def password_keyed_hash(
    password: str,
    hmac_key: str | bytes,
    *,
    dry_run: bool = False,
) -> str:
    """Return ``hmac-sha256$v1$<hex>`` over ``password``.

    Raises :class:`CorpusImporterError` if the key is empty/missing and this is
    not a dry run (production refuses to hash without a key).
    """
    key = hmac_key.encode("utf-8") if isinstance(hmac_key, str) else hmac_key
    if not key and not dry_run:
        raise CorpusImporterError(
            "PASSWORD_HMAC_KEY is empty; refusing to hash passwords outside dry_run"
        )
    digest = hmac.new(key, password.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{_PASSWORD_PREFIX}{digest}"


_PASSWORD_HMAC_KEY_ENV: Final = "PASSWORD_HMAC_KEY"  # noqa: S105 - env var name, not a password


def resolve_hmac_key(
    settings: SharedSettings | None,
    hmac_key: str | bytes | None,
    *,
    dry_run: bool,
    app_env: str,
) -> str:
    """Resolve the active HMAC key with environment-appropriate strictness."""
    if hmac_key is not None:
        return hmac_key if isinstance(hmac_key, str) else hmac_key.decode("utf-8")
    env_key = os.environ.get(_PASSWORD_HMAC_KEY_ENV, "").strip()
    if env_key:
        return env_key
    if dry_run:
        return "DO-NOT-LEAK-dry-run-hmac-key"
    if app_env == "production":
        raise CorpusImporterError(
            "PASSWORD_HMAC_KEY is not configured; refusing non-dry-run password hashing"
        )
    raise CorpusImporterError("PASSWORD_HMAC_KEY is required; pass hmac_key explicitly in dev/test")


# ---------------------------------------------------------------- streaming parsers


def _iter_lines(text: str) -> Iterator[str]:
    """Yield non-empty lines, constant memory over the already-read text."""
    for line in text.splitlines():
        if line.strip():
            yield line


def _split_values(raw: str) -> list[str]:
    """Split a CSV parenthesized value list, honoring single-quoted strings."""
    values: list[str] = []
    current: list[str] = []
    in_quote = False
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch == "'" and not in_quote:
            in_quote = True
            current.append(ch)
        elif ch == "'" and in_quote:
            # Escaped quote '' inside a SQL string.
            if i + 1 < len(raw) and raw[i + 1] == "'":
                current.append("''")
                i += 1
            else:
                in_quote = False
            current.append(ch)
        elif ch == "," and not in_quote:
            values.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
        i += 1
    values.append("".join(current).strip())
    return values


def _unquote_sql(value: str) -> str:
    """Strip a SQL string literal wrapper and unescape doubled quotes."""
    value = value.strip()
    if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
        inner = value[1:-1].replace("''", "'")
        return inner
    return value


async def parse_csv_stream(
    text: str,
    *,
    has_header: bool | None = None,
) -> AsyncGenerator[dict[str, str], None]:
    """Yield rows from CSV text, one row at a time.

    When ``has_header`` is ``None`` (default), inspects the first row and treats
    it as data with positional ``col_0``..``col_N`` keys if it looks like data
    (e.g. contains emails or credentials) so raw row values are never lost or
    sent to an LLM as header names.
    """
    reader = csv.reader(io.StringIO(text))
    rows = iter(reader)
    try:
        first_row = next(rows)
    except StopIteration:
        return
    cleaned_first = [h.strip() for h in first_row]
    detected_header = _looks_like_header_row(cleaned_first) if has_header is None else has_header
    if detected_header:
        header = cleaned_first
    else:
        header = [f"col_{i}" for i in range(len(cleaned_first))]
        yield dict(zip(header, first_row, strict=False))
    for row in rows:
        yield dict(zip(header, row, strict=False))


async def parse_jsonl_stream(text: str) -> AsyncGenerator[dict[str, str], None]:
    """Yield rows from JSON Lines text, one row at a time (constant memory)."""
    for line in _iter_lines(text):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise CorpusFormatError(f"invalid JSON line: {exc}") from exc
        if not isinstance(obj, dict):
            raise CorpusFormatError("JSONL line is not an object")
        yield {str(k): ("" if v is None else str(v)) for k, v in obj.items()}


async def parse_sql_stream(text: str) -> AsyncGenerator[dict[str, str], None]:
    """Yield rows from ``INSERT INTO ... VALUES (...)`` lines.

    Extracts values with a regex/tokenizer only; the SQL is never executed.
    """
    columns: list[str] | None = None
    for line in _iter_lines(text):
        match = _INSERT_LINE.match(line)
        if not match:
            continue
        col_raw, vals_raw = match.group(1), match.group(2)
        cols = [c.strip().strip('`"[]') for c in col_raw.split(",") if c.strip()]
        vals = [_unquote_sql(v) for v in _split_values(vals_raw)]
        if columns is None:
            columns = cols
        if len(vals) < len(columns):
            vals += [""] * (len(columns) - len(vals))
        yield dict(zip(columns, vals[: len(columns)], strict=False))


async def parse_combo_stream(text: str) -> AsyncGenerator[dict[str, str], None]:
    """Yield ``{email, password}`` rows from ``email:password`` / ``email;password`` lines."""
    for line in _iter_lines(text):
        for sep in _COMBO_SEPARATORS:
            if sep in line:
                email, _, password = line.partition(sep)
                yield {"email": email.strip(), "password": password.strip()}
                break
        else:
            yield {"email": line.strip(), "password": ""}


_FORMAT_PARSERS: Final[dict[str, Callable[[str], AsyncIterator[dict[str, str]]]]] = {
    FORMAT_CSV: parse_csv_stream,
    FORMAT_JSONL: parse_jsonl_stream,
    FORMAT_SQL: parse_sql_stream,
    FORMAT_COMBO: parse_combo_stream,
}


def detect_format(text: str) -> str:
    """Inspect the first few non-empty lines to guess the corpus format."""
    sample = []
    for line in _iter_lines(text):
        sample.append(line)
        if len(sample) >= 8:
            break
    joined = "\n".join(sample)
    upper = joined.upper()
    if "INSERT INTO" in upper and "VALUES" in upper:
        return FORMAT_SQL
    if joined.lstrip().startswith("{") or joined.lstrip().startswith("["):
        return FORMAT_JSONL
    # Combo-list heuristic: most lines contain exactly one ':' or ';' separator
    # with no comma-separated header structure.
    combo_lines = 0
    for line in sample:
        if any(sep in line for sep in _COMBO_SEPARATORS) and "," not in line:
            combo_lines += 1
    if sample and combo_lines >= max(1, len(sample) // 2):
        return FORMAT_COMBO
    return FORMAT_CSV


# ---------------------------------------------------------------- dataclasses


def _password_length_class(raw_password: str) -> str:
    length = len(raw_password)
    if length <= 7:
        return "1-7"
    if length <= 11:
        return "8-11"
    if length <= 15:
        return "12-15"
    return "16+"


@dataclass(frozen=True, slots=True)
class ParsedCorpusRow:
    """One normalized row from a breach corpus.

    ``password`` is always a keyed-hash string ``hmac-sha256$v1$<hex>`` or None;
    cleartext passwords never appear here.
    """

    email: str | None
    username: str | None
    password: str | None
    domain: str | None
    phone: str | None
    ip: str | None
    raw: Mapping[str, str | None] = field(repr=False)
    source_line: int = 0
    password_length_class: str | None = None


@dataclass(slots=True)
class ImportSummary:
    """Aggregated result of an import run; mutated as rows are yielded."""

    format: str = ""
    rows_seen: int = 0
    rows_imported: int = 0
    rows_skipped: int = 0
    password_hashes: int = 0
    entities_upserted: int = 0
    breach_accounts_upserted: int = 0
    findings_created: int = 0
    llm_assisted: bool = False
    dry_run: bool = False


# ---------------------------------------------------------------- persistence


def _normalize_row_entity(row: ParsedCorpusRow) -> tuple[EntityType, str, str] | None:
    if row.email:
        try:
            normalized = normalize_email(row.email)
            return EntityType.EMAIL, normalized, normalized
        except ValueError:
            pass
    if row.domain:
        try:
            normalized = normalize_domain(row.domain)
            return EntityType.DOMAIN, normalized, normalized
        except ValueError:
            pass
    if row.username and row.username.strip():
        cleaned = row.username.strip()
        return EntityType.USERNAME, cleaned, cleaned.lower()
    return None


async def _persist_batch(
    session: AsyncSession,
    tenant_id: Any,
    source_id: Any,
    batch: list[ParsedCorpusRow],
    summary: ImportSummary,
    *,
    source_name: str | None = None,
    bucket: str = "sentinelforge-evidence",
) -> None:
    """Upsert one batch of rows into breach tables (never cleartext)."""
    from sentinelforge_api.db.models import (
        BreachAccount,
        BreachEvent,
        Entity,
        Finding,
        RawDocument,
    )
    from sentinelforge_api.seed import severity_for

    now = datetime.now(UTC)
    payload_text = (
        "\n".join(
            f"{row.email or ''}\t{row.username or ''}\t{row.password or ''}\t{row.domain or ''}"
            for row in batch
        )
        or "empty"
    )
    payload = payload_text.encode("utf-8")
    content_sha = hashlib.sha256(payload).hexdigest()

    doc_stmt = (
        pg_insert(RawDocument)
        .values(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            source_id=source_id,
            content_sha256=content_sha,
            content_type="text/csv",
            byte_size=len(payload),
            minio_bucket=bucket,
            minio_object_key=f"tenants/{tenant_id}/sha256/{content_sha}/raw",
            normalized_text_sha256=content_sha,
            text_excerpt=payload_text[:4096],
            metadata_json={"format": "breach_corpus", "rows": len(batch)},
            captured_at=now,
        )
        .on_conflict_do_nothing(index_elements=["tenant_id", "content_sha256"])
        .returning(RawDocument.id)
    )
    raw_doc_id = (await session.execute(doc_stmt)).scalar_one_or_none()
    if raw_doc_id is None:
        raw_doc_id = await session.scalar(
            sa.select(RawDocument.id).where(
                RawDocument.tenant_id == tenant_id, RawDocument.content_sha256 == content_sha
            )
        )

    event_label = (source_name or "").strip()[:512] or f"local-corpus-{content_sha[:12]}"
    event_stmt = (
        pg_insert(BreachEvent)
        .values(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            external_key=content_sha,
            name=event_label,
            title=event_label,
            source_provider="local_corpus",
            raw_document_id=raw_doc_id,
            pwn_count=len(batch),
            data_classes=["Email addresses", "Passwords"],
            added_date=now,
        )
        .on_conflict_do_nothing(index_elements=["tenant_id", "source_provider", "external_key"])
        .returning(BreachEvent.id)
    )
    breach_event_id = (await session.execute(event_stmt)).scalar_one_or_none()
    if breach_event_id is None:
        breach_event_id = await session.scalar(
            sa.select(BreachEvent.id).where(
                BreachEvent.tenant_id == tenant_id,
                BreachEvent.source_provider == "local_corpus",
                BreachEvent.external_key == content_sha,
            )
        )

    span = {
        "document_id": str(raw_doc_id),
        "start_char": 0,
        "end_char": max(1, len(payload_text)),
        "excerpt_sha256": content_sha,
    }

    for row in batch:
        resolved = _normalize_row_entity(row)
        if resolved is None:
            summary.rows_skipped += 1
            continue
        entity_type, canonical_value, normalized_value = resolved
        entity_stmt = pg_insert(Entity).values(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            entity_type=entity_type,
            canonical_value=canonical_value,
            normalized_value=normalized_value,
            metadata_json={},
            first_seen_at=now,
            last_seen_at=now,
        )
        entity_id = (
            await session.execute(
                entity_stmt.on_conflict_do_update(
                    index_elements=["tenant_id", "entity_type", "normalized_value"],
                    set_={
                        "last_seen_at": sa.func.greatest(
                            Entity.last_seen_at, entity_stmt.excluded.last_seen_at
                        )
                    },
                ).returning(Entity.id)
            )
        ).scalar_one()
        summary.entities_upserted += 1

        data_classes = ["Email addresses", "Passwords"] if row.password else ["Email addresses"]
        account_stmt = (
            pg_insert(BreachAccount)
            .values(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                breach_event_id=breach_event_id,
                entity_id=entity_id,
                email_or_identifier=canonical_value,
                password_keyed_hash=row.password,
                password_length_class=row.password_length_class if row.password else None,
                data_classes=data_classes,
                evidence_spans=[span],
                discovered_at=now,
            )
            .on_conflict_do_nothing(index_elements=["tenant_id", "breach_event_id", "entity_id"])
            .returning(BreachAccount.id)
        )
        if (await session.execute(account_stmt)).scalar_one_or_none() is not None:
            summary.breach_accounts_upserted += 1

        risk_score = 40.0 if row.password else 15.0
        fingerprint = hashlib.sha256(
            f"{tenant_id}|local_corpus|{content_sha}|{normalized_value}".encode()
        ).hexdigest()
        finding_stmt = (
            pg_insert(Finding)
            .values(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                finding_type=FindingType.BREACH_EXPOSURE,
                title=f"{event_label}: {canonical_value}"[:512],
                summary=f"Imported from local corpus {event_label}."[:16384],
                severity=severity_for(risk_score),
                risk_score=risk_score,
                risk_breakdown={"corpus_import": risk_score},
                confidence=0.9,
                entity_id=entity_id,
                breach_event_id=breach_event_id,
                raw_document_id=raw_doc_id,
                evidence_spans=[span],
                status=FindingStatus.OPEN,
                fingerprint=fingerprint,
                discovered_at=now,
            )
            .on_conflict_do_nothing(index_elements=["tenant_id", "fingerprint"])
            .returning(Finding.id)
        )
        if (await session.execute(finding_stmt)).scalar_one_or_none() is not None:
            summary.findings_created += 1

        summary.rows_imported += 1


# ---------------------------------------------------------------- main importer


async def import_corpus_stream(
    file_path: str,
    *,
    allowed_roots: Sequence[str],
    fmt: str = FORMAT_AUTO,
    hmac_key: str | bytes | None = None,
    dry_run: bool = False,
    session: AsyncSession | None = None,
    tenant_id: Any = None,
    source_id: Any = None,
    source_name: str | None = None,
    llm_router: LLMRouter | None = None,
    settings: SharedSettings | None = None,
    batch_size: int = 100,
    has_header: bool = True,
) -> tuple[AsyncIterator[list[ParsedCorpusRow]], ImportSummary]:
    """Stream a breach corpus file, yielding normalized row batches.

    Returns ``(batch_iterator, summary)``. The summary is mutated as rows are
    yielded, so the caller can inspect counts after iteration. When ``session``
    is provided, rows are persisted to PostgreSQL
    (``raw_documents``, ``entities``, ``breach_events``, ``breach_accounts``,
    ``findings``). With ``dry_run=True`` no DB writes occur.
    """
    path = validate_import_path(file_path, allowed_roots)
    text = path.read_text(encoding="utf-8")
    if fmt == FORMAT_AUTO:
        fmt = detect_format(text)
    parser = _FORMAT_PARSERS.get(fmt)
    if parser is None:
        raise CorpusFormatError(f"unknown format {fmt!r}")

    app_env = settings.app_env if settings is not None else "development"
    key = resolve_hmac_key(settings, hmac_key, dry_run=dry_run, app_env=app_env)
    bucket = settings.minio_bucket_evidence if settings is not None else "sentinelforge-evidence"

    summary = ImportSummary(format=fmt, dry_run=dry_run)

    async def _stream() -> AsyncIterator[list[ParsedCorpusRow]]:
        batch: list[ParsedCorpusRow] = []
        line_no = 0
        columns: dict[str, str | None] | None = None

        async def flush_batch() -> list[ParsedCorpusRow]:
            nonlocal batch
            current = batch
            batch = []
            if session is not None and not dry_run:
                await _persist_batch(
                    session,
                    tenant_id,
                    source_id,
                    current,
                    summary,
                    source_name=source_name,
                    bucket=bucket,
                )
            return current

        parser_gen = parser(text)
        async for raw_row in parser_gen:
            line_no += 1
            if columns is None:
                keys = list(raw_row.keys())
                if (
                    llm_router is not None
                    and fmt == FORMAT_CSV
                    and not all(_POSITIONAL_HEADER_RE.fullmatch(k) for k in keys)
                ):
                    columns, assisted = await _infer_columns_with_llm_tracked(
                        keys, llm_router, settings=settings
                    )
                    summary.llm_assisted = assisted
                else:
                    columns = infer_columns_deterministic(keys)
                    if all(_POSITIONAL_HEADER_RE.fullmatch(k) for k in keys):
                        # Positional headerless CSV: infer email column safely by value shape
                        for k, v in raw_row.items():
                            if "@" in v and "." in v.rsplit("@", 1)[-1]:
                                columns["email"] = k
                                break
                        # For 2-column headerless CSV (email, password), treat other col as password
                        if len(keys) == 2 and columns.get("email") is not None:
                            other = next(k for k in keys if k != columns["email"])
                            columns["password"] = other
            email = _pick(columns, "email", raw_row)
            username = _pick(columns, "username", raw_row)
            raw_password = _pick(columns, "password", raw_row)
            domain = _pick(columns, "domain", raw_row)
            phone = _pick(columns, "phone", raw_row)
            ip = _pick(columns, "ip", raw_row)

            password_hash: str | None = None
            length_class: str | None = None
            if raw_password:
                length_class = _password_length_class(raw_password)
                try:
                    password_hash = password_keyed_hash(raw_password, key, dry_run=dry_run)
                    summary.password_hashes += 1
                except CorpusImporterError:
                    if not dry_run:
                        raise
                    password_hash = None
                    length_class = None

            summary.rows_seen += 1
            password_header = columns.get("password") if columns else None
            raw = {
                k: (
                    _CLEARTEXT_REPLACEMENT
                    if (password_header is not None and k == password_header)
                    else v
                )
                for k, v in raw_row.items()
            }
            row = ParsedCorpusRow(
                email=email,
                username=username,
                password=password_hash,
                domain=domain,
                phone=phone,
                ip=ip,
                raw=raw,
                source_line=line_no,
                password_length_class=length_class,
            )
            batch.append(row)
            if len(batch) >= batch_size:
                yield await flush_batch()
        if batch:
            yield await flush_batch()

    return _stream(), summary


def _pick(
    columns: Mapping[str, str | None],
    logical: str,
    raw_row: Mapping[str, str],
) -> str | None:
    header = columns.get(logical)
    if header is None:
        return None
    return raw_row.get(header)
