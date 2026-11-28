"""WARC/1.1 response records (ISO 28500) via warcio, archived content-addressed in MinIO."""

from __future__ import annotations

import io
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from http import HTTPStatus
from typing import Any, Final, Protocol

from warcio.statusandheaders import StatusAndHeaders
from warcio.warcwriter import WARCWriter

WARC_CONTENT_TYPE: Final = "application/warc"
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_TENANT = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
# The stored payload is the decoded body, so headers describing the wire encoding would make
# a replay tool decode it a second time.
_WIRE_HEADERS: Final = frozenset({"content-encoding", "transfer-encoding", "content-length"})


class ObjectWriter(Protocol):
    """The slice of ``minio.Minio`` the archiver uses."""

    def put_object(
        self,
        bucket_name: str,
        object_name: str,
        data: Any,
        length: int,
        content_type: str = ...,
    ) -> Any: ...


def _warc_date(captured_at: datetime) -> str:
    if captured_at.tzinfo is None:
        raise ValueError("captured_at must be timezone-aware")
    return captured_at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _status_line(status_code: int) -> str:
    try:
        reason = HTTPStatus(status_code).phrase
    except ValueError:
        reason = "Unknown"
    return f"{status_code} {reason}"


def build_warc_record(
    url: str,
    status_code: int,
    headers: Iterable[tuple[str, str]],
    body_bytes: bytes,
    captured_at: datetime,
    *,
    truncated: bool = False,
) -> bytes:
    """One gzipped WARC/1.1 ``response`` record; ``truncated`` sets ``WARC-Truncated: length``."""
    http_headers = [(k, v) for k, v in headers if k.lower() not in _WIRE_HEADERS]
    http_headers.append(("Content-Length", str(len(body_bytes))))
    warc_headers = {"WARC-Target-URI": url, "WARC-Date": _warc_date(captured_at)}
    if truncated:
        warc_headers["WARC-Truncated"] = "length"
    buffer = io.BytesIO()
    writer = WARCWriter(buffer, gzip=True, warc_version="1.1")
    record = writer.create_warc_record(
        url,
        "response",
        payload=io.BytesIO(body_bytes),
        http_headers=StatusAndHeaders(_status_line(status_code), http_headers, protocol="HTTP/1.1"),
        warc_headers_dict=warc_headers,
    )
    writer.write_record(record)
    return buffer.getvalue()


def warc_object_key(tenant_id: str, content_sha256: str) -> str:
    # "." and ".." pass the character class but resolve to a parent prefix in most S3 clients.
    if not _TENANT.fullmatch(tenant_id) or ".." in tenant_id or not tenant_id.strip("."):
        raise ValueError(
            "tenant_id must be 1-128 characters of letters, digits, '.', '_' or '-', "
            "not only dots and without '..'"
        )
    if not _SHA256.fullmatch(content_sha256):
        raise ValueError("content_sha256 must be 64 lower-case hex characters")
    return f"tenants/{tenant_id}/sha256/{content_sha256}/capture.warc.gz"


def archive_warc_to_minio(
    minio_client: ObjectWriter,
    bucket: str,
    tenant_id: str,
    content_sha256: str,
    warc_bytes: bytes,
) -> str:
    """Uploads the capture and returns its object key; same content, same key, so idempotent."""
    key = warc_object_key(tenant_id, content_sha256)
    minio_client.put_object(
        bucket,
        key,
        io.BytesIO(warc_bytes),
        length=len(warc_bytes),
        content_type=WARC_CONTENT_TYPE,
    )
    return key
