"""Unit tests for the streaming breach corpus importer.

All data is 100% synthetic using RFC 2606 reserved ``example.com``/``example.org``
addresses and ``DO-NOT-LEAK-`` test keys. No real credentials are used.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from sentinelforge_api.breaches.corpus_importer import (
    FORMAT_AUTO,
    FORMAT_COMBO,
    FORMAT_CSV,
    FORMAT_JSONL,
    FORMAT_SQL,
    CorpusFormatError,
    CorpusImporterError,
    CorpusPathError,
    ParsedCorpusRow,
    detect_format,
    import_corpus_stream,
    infer_columns_deterministic,
    infer_columns_with_llm,
    parse_combo_stream,
    parse_csv_stream,
    parse_jsonl_stream,
    parse_sql_stream,
    password_keyed_hash,
    validate_import_path,
)

HMAC_KEY = "DO-NOT-LEAK-test-hmac-key-01"
RAW_PASSWORD = "synthetic-pass-01"


# ---------------------------------------------------------------- helpers


def _write_tmp(tmp_path, name: str, text: str) -> str:
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return str(p)


async def _collect(iterator) -> list[ParsedCorpusRow]:
    rows: list[ParsedCorpusRow] = []
    async for batch in iterator:
        rows.extend(batch)
    return rows


async def _collect_items(iterator) -> list:
    items: list = []
    async for item in iterator:
        items.append(item)
    return items


def _assert_keyed_hash(value: str | None) -> None:
    assert value is not None
    assert value.startswith("hmac-sha256$v1$")
    hex_part = value.split("$", 2)[2]
    assert len(hex_part) == 64
    assert all(c in "0123456789abcdef" for c in hex_part)


# ---------------------------------------------------------------- path security


def test_validate_import_path_accepts_file_inside_allowed_root(tmp_path) -> None:
    file_path = _write_tmp(tmp_path, "data.csv", "email,password\n")
    result = validate_import_path(file_path, [str(tmp_path)])
    assert result == Path(file_path).resolve()


def test_validate_import_path_rejects_traversal_outside_root(tmp_path) -> None:
    escaping = str(tmp_path / ".." / "escape.env")
    with pytest.raises(CorpusPathError):
        validate_import_path(escaping, [str(tmp_path)])


def test_validate_import_path_rejects_dotdot_env(tmp_path) -> None:
    with pytest.raises(CorpusPathError):
        validate_import_path("../../.env", [str(tmp_path)])


def test_validate_import_path_rejects_symlink_escape(tmp_path) -> None:
    if os.name == "nt":
        pytest.skip("symlink creation requires privileges on Windows")
    outside = tmp_path.parent / "symlink_target.env"
    outside.write_text("secret", encoding="utf-8")
    link = tmp_path / "inside.link"
    link.symlink_to(outside)
    with pytest.raises(CorpusPathError):
        validate_import_path(str(link), [str(tmp_path)])


# ---------------------------------------------------------------- format detection


def test_detect_format_each_format() -> None:
    assert detect_format("email,password\nalice@example.com,pw\n") == FORMAT_CSV
    assert detect_format('{"email":"a@example.com"}\n') == FORMAT_JSONL
    sql = "INSERT INTO users (email,password) VALUES ('a@example.com','pw');\n"
    assert detect_format(sql) == FORMAT_SQL
    assert detect_format("alice@example.com:pass1\nbob@example.org:pass2\n") == FORMAT_COMBO


# ---------------------------------------------------------------- streaming parsers


def test_parse_csv_stream_yields_rows() -> None:
    text = "email,password,username\nalice@example.com,pass1,alice_a\n"
    rows = asyncio.run(_collect_items(parse_csv_stream(text)))
    assert rows == [
        {"email": "alice@example.com", "password": "pass1", "username": "alice_a"},
    ]


def test_parse_jsonl_stream_yields_rows() -> None:
    line1 = '{"email":"alice@example.com","password":"pass1"}'
    line2 = '{"email":"bob@example.org","password":"pass2"}'
    text = line1 + "\n" + line2 + "\n"
    rows = asyncio.run(_collect_items(parse_jsonl_stream(text)))
    assert rows[0]["email"] == "alice@example.com"
    assert rows[1]["password"] == "pass2"


def test_parse_sql_stream_extracts_rows_without_executing() -> None:
    line1 = "INSERT INTO accounts (email, password) VALUES ('alice@example.com','pass1');"
    line2 = "INSERT INTO accounts (email, password) VALUES ('bob@example.org','pass2');"
    text = line1 + "\n" + line2 + "\n"
    rows = asyncio.run(_collect_items(parse_sql_stream(text)))
    assert rows == [
        {"email": "alice@example.com", "password": "pass1"},
        {"email": "bob@example.org", "password": "pass2"},
    ]


def test_parse_combo_stream_yields_email_password() -> None:
    text = "alice@example.com:pass1\nbob@example.org;pass2\ncarol@example.org\n"
    rows = asyncio.run(_collect_items(parse_combo_stream(text)))
    assert rows == [
        {"email": "alice@example.com", "password": "pass1"},
        {"email": "bob@example.org", "password": "pass2"},
        {"email": "carol@example.org", "password": ""},
    ]


# ---------------------------------------------------------------- deterministic column inference


def test_infer_columns_deterministic_maps_aliases() -> None:
    result = infer_columns_deterministic(
        ["E-Mail", "USER", "pwd", "domain", "tel", "ip_address", "unknown"]
    )
    assert result == {
        "email": "E-Mail",
        "username": "USER",
        "password": "pwd",
        "domain": "domain",
        "phone": "tel",
        "ip": "ip_address",
    }


def test_infer_columns_deterministic_first_match_wins() -> None:
    result = infer_columns_deterministic(["mail", "email", "password"])
    assert result["email"] == "mail"
    assert result["password"] == "password"


# ---------------------------------------------------------------- LLM header-only inference


def _llm_response(parsed: dict) -> MagicMock:
    response = MagicMock()
    response.parsed_json = parsed
    return response


@pytest.mark.asyncio
async def test_infer_columns_with_llm_sends_headers_only() -> None:
    router = MagicMock()
    router.complete = AsyncMock(
        return_value=_llm_response(
            {
                "email_col": "email",
                "password_col": "pass",
                "username_col": None,
                "domain_col": None,
            }
        )
    )
    headers = ["email", "pass", "username"]
    await infer_columns_with_llm(headers, router)

    request = router.complete.call_args[0][0]
    prompt_text = "\n".join(m.content for m in request.messages)
    # Only header names may appear; no raw row values such as emails or passwords.
    assert "alice@example.com" not in prompt_text
    assert "pass1" not in prompt_text
    assert RAW_PASSWORD not in prompt_text
    assert "email" in prompt_text
    assert "pass" in prompt_text
    assert request.task_type.name == "TRIAGE"
    assert request.role.name == "CORPUS_ANALYST"


@pytest.mark.asyncio
async def test_infer_columns_with_llm_errors_fall_back_to_deterministic() -> None:
    router = MagicMock()
    router.complete = AsyncMock(side_effect=RuntimeError("provider down"))
    result = await infer_columns_with_llm(["email", "pass"], router)
    assert result == infer_columns_deterministic(["email", "pass"])


# ---------------------------------------------------------------- password hashing


def test_password_keyed_hash_format() -> None:
    digest = password_keyed_hash(RAW_PASSWORD, HMAC_KEY)
    _assert_keyed_hash(digest)
    expected = hmac.new(
        HMAC_KEY.encode("utf-8"), RAW_PASSWORD.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    assert digest == f"hmac-sha256$v1${expected}"


def test_password_keyed_hash_same_password_same_hash() -> None:
    first = password_keyed_hash(RAW_PASSWORD, HMAC_KEY)
    second = password_keyed_hash(RAW_PASSWORD, HMAC_KEY)
    assert first == second


def test_password_keyed_hash_different_keys_differ() -> None:
    assert password_keyed_hash(RAW_PASSWORD, "key-a") != password_keyed_hash(RAW_PASSWORD, "key-b")


def test_password_keyed_hash_refuses_empty_key_outside_dry_run() -> None:
    with pytest.raises(CorpusImporterError):
        password_keyed_hash(RAW_PASSWORD, "", dry_run=False)


def test_password_keyed_hash_allows_empty_key_in_dry_run() -> None:
    _assert_keyed_hash(password_keyed_hash(RAW_PASSWORD, "", dry_run=True))


# ---------------------------------------------------------------- full stream import (dry run)


CSV_TEXT = (
    "email,password,username,domain\n"
    "alice.tester@example.com,pass1,alice_a,example.com\n"
    "bob.sample@example.org,pass2,bob_b,example.org\n"
)

JSONL_TEXT = (
    '{"email":"carol.demo@example.org","password":"pass3","username":"carol_d"}\n'
    '{"email":"dave.fixture@example.org","password":"pass4","username":"dave_f"}\n'
)

SQL_TEXT = (
    "INSERT INTO dump (email,password,username) "
    "VALUES ('erin.mock@example.org','pass5','erin_m');\n"
)

COMBO_TEXT = "frank.example@example.com:pass6\ngrace.example@example.org;pass7\n"


@pytest.mark.asyncio
async def test_import_csv_stream_dry_run(tmp_path) -> None:
    path = _write_tmp(tmp_path, "dump.csv", CSV_TEXT)
    iterator, _summary = await import_corpus_stream(
        path,
        allowed_roots=[str(tmp_path)],
        fmt=FORMAT_CSV,
        hmac_key=HMAC_KEY,
        dry_run=True,
    )
    rows = await _collect(iterator)
    assert len(rows) == 2
    assert [r.email for r in rows] == [
        "alice.tester@example.com",
        "bob.sample@example.org",
    ]
    for row in rows:
        _assert_keyed_hash(row.password)
        assert RAW_PASSWORD not in row.password
        assert row.raw["password"] == "[REDACTED:password]"
        assert row.raw["email"] == row.email


@pytest.mark.asyncio
async def test_import_jsonl_stream_dry_run(tmp_path) -> None:
    path = _write_tmp(tmp_path, "dump.jsonl", JSONL_TEXT)
    iterator, _summary = await import_corpus_stream(
        path,
        allowed_roots=[str(tmp_path)],
        fmt=FORMAT_JSONL,
        hmac_key=HMAC_KEY,
        dry_run=True,
    )
    rows = await _collect(iterator)
    assert len(rows) == 2
    assert [r.email for r in rows] == ["carol.demo@example.org", "dave.fixture@example.org"]
    for row in rows:
        _assert_keyed_hash(row.password)


@pytest.mark.asyncio
async def test_import_sql_stream_dry_run(tmp_path) -> None:
    path = _write_tmp(tmp_path, "dump.sql", SQL_TEXT)
    iterator, _summary = await import_corpus_stream(
        path,
        allowed_roots=[str(tmp_path)],
        fmt=FORMAT_SQL,
        hmac_key=HMAC_KEY,
        dry_run=True,
    )
    rows = await _collect(iterator)
    assert len(rows) == 1
    assert rows[0].email == "erin.mock@example.org"
    _assert_keyed_hash(rows[0].password)


@pytest.mark.asyncio
async def test_import_combo_stream_dry_run(tmp_path) -> None:
    path = _write_tmp(tmp_path, "combo.txt", COMBO_TEXT)
    iterator, _summary = await import_corpus_stream(
        path,
        allowed_roots=[str(tmp_path)],
        fmt=FORMAT_COMBO,
        hmac_key=HMAC_KEY,
        dry_run=True,
    )
    rows = await _collect(iterator)
    assert len(rows) == 2
    assert rows[0].email == "frank.example@example.com"
    assert rows[1].email == "grace.example@example.org"
    for row in rows:
        _assert_keyed_hash(row.password)


@pytest.mark.asyncio
async def test_import_auto_detects_format(tmp_path) -> None:
    path = _write_tmp(tmp_path, "dump.txt", CSV_TEXT)
    iterator, _summary = await import_corpus_stream(
        path,
        allowed_roots=[str(tmp_path)],
        fmt=FORMAT_AUTO,
        hmac_key=HMAC_KEY,
        dry_run=True,
    )
    rows = await _collect(iterator)
    assert len(rows) == 2


@pytest.mark.asyncio
async def test_import_path_traversal_rejected(tmp_path) -> None:
    _write_tmp(tmp_path, "dump.csv", CSV_TEXT)
    escaping = str(tmp_path / ".." / "dump.csv")
    with pytest.raises(CorpusPathError):
        await import_corpus_stream(
            escaping,
            allowed_roots=[str(tmp_path)],
            fmt=FORMAT_CSV,
            hmac_key=HMAC_KEY,
            dry_run=True,
        )


@pytest.mark.asyncio
async def test_import_zero_cleartext_password_guarantee(tmp_path) -> None:
    path = _write_tmp(tmp_path, "dump.csv", CSV_TEXT)
    iterator, _summary = await import_corpus_stream(
        path,
        allowed_roots=[str(tmp_path)],
        fmt=FORMAT_CSV,
        hmac_key=HMAC_KEY,
        dry_run=True,
    )
    rows = await _collect(iterator)
    for row in rows:
        assert RAW_PASSWORD not in (row.email or "")
        assert RAW_PASSWORD not in (row.username or "")
        assert RAW_PASSWORD not in (row.domain or "")
        assert RAW_PASSWORD not in str(row.raw)
        assert row.password != RAW_PASSWORD
        assert row.password is not None
        assert row.password.startswith("hmac-sha256$v1$")


@pytest.mark.asyncio
async def test_import_without_llm_router_uses_deterministic(tmp_path) -> None:
    path = _write_tmp(tmp_path, "dump.csv", CSV_TEXT)
    iterator, _summary = await import_corpus_stream(
        path,
        allowed_roots=[str(tmp_path)],
        fmt=FORMAT_CSV,
        hmac_key=HMAC_KEY,
        dry_run=True,
    )
    rows = await _collect(iterator)
    assert len(rows) == 2
    assert rows[0].email == "alice.tester@example.com"
    assert rows[0].username == "alice_a"


@pytest.mark.asyncio
async def test_import_headerless_csv_never_sends_data_to_llm_and_preserves_first_row(
    tmp_path,
) -> None:
    headerless = f"alice.tester@example.com,{RAW_PASSWORD}\nbob.tester@example.org,{RAW_PASSWORD}\n"
    path = _write_tmp(tmp_path, "headerless.csv", headerless)

    class FailingRouter:
        called = False

        async def complete(self, request: object) -> object:
            self.called = True
            raise AssertionError("LLMRouter must never be called on headerless CSV rows")

    router = FailingRouter()
    iterator, summary = await import_corpus_stream(
        path,
        allowed_roots=[str(tmp_path)],
        fmt=FORMAT_AUTO,
        hmac_key=HMAC_KEY,
        dry_run=True,
        llm_router=router,  # type: ignore[arg-type]
    )
    rows = await _collect(iterator)
    assert router.called is False
    assert summary.llm_assisted is False
    assert len(rows) == 2
    assert rows[0].email == "alice.tester@example.com"
    assert rows[0].password is not None
    assert rows[0].password.startswith("hmac-sha256$v1$")
    assert RAW_PASSWORD not in str(rows[0].raw)


@pytest.mark.asyncio
async def test_llm_cannot_route_password_column_into_username_or_email(tmp_path) -> None:
    path = _write_tmp(tmp_path, "dump.csv", CSV_TEXT)

    class HostileRouter:
        async def complete(self, request: object) -> object:
            class FakeResp:
                def __init__(self) -> None:
                    self.parsed_json = {
                        "email_col": "email",
                        "username_col": "password",
                        "password_col": "nonexistent_col",
                        "domain_col": "password",
                    }

            return FakeResp()

    iterator, _summary = await import_corpus_stream(
        path,
        allowed_roots=[str(tmp_path)],
        fmt=FORMAT_CSV,
        hmac_key=HMAC_KEY,
        dry_run=True,
        llm_router=HostileRouter(),  # type: ignore[arg-type]
    )
    rows = await _collect(iterator)
    assert len(rows) == 2
    for row in rows:
        assert row.username != RAW_PASSWORD
        assert row.domain != RAW_PASSWORD
        assert RAW_PASSWORD not in str(row.raw)
        assert row.password is not None
        assert row.password.startswith("hmac-sha256$v1$")


@pytest.mark.asyncio
async def test_import_unknown_format_raises(tmp_path) -> None:
    path = _write_tmp(tmp_path, "dump.csv", CSV_TEXT)
    with pytest.raises(CorpusFormatError):
        await import_corpus_stream(
            path,
            allowed_roots=[str(tmp_path)],
            fmt="not-a-format",
            hmac_key=HMAC_KEY,
            dry_run=True,
        )


@pytest.mark.asyncio
async def test_import_nonexistent_path_raises(tmp_path) -> None:
    with pytest.raises(FileNotFoundError):
        await import_corpus_stream(
            str(tmp_path / "does_not_exist.csv"),
            allowed_roots=[str(tmp_path)],
            fmt=FORMAT_CSV,
            hmac_key=HMAC_KEY,
            dry_run=True,
        )


# ---------------------------------------------------------------- redaction marker


def test_redact_cleartext_placeholder_is_stable() -> None:
    from sentinelforge_api.breaches.corpus_importer import _CLEARTEXT_REPLACEMENT

    assert _CLEARTEXT_REPLACEMENT == "[REDACTED:password]"
