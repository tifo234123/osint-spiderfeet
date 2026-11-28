"""Parser persistence: a text-bearing raw document in, llm_runs, entities and findings out.

Spans are offsets into the normalized text whose digest ``raw_documents`` records, so
the full text read from MinIO is used only when it hashes to that digest. Otherwise the
stored excerpt, a prefix of the same text, is parsed instead and the spans still hold.
Findings are insert-only: a fingerprint already present is left as the analyst has it.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Final, Literal, Protocol

import structlog

from ..crawler.state import asyncpg_dsn
from ..scout.query_proposer import LLMRunAudit
from ..scout.store import LLMRunRow
from .schemas import ExtractedFinding, breakdown_mode
from .span_verifier import is_document_id

log = structlog.get_logger(__name__)

MAX_TEXT_OBJECT_BYTES: Final = 16 * 1024 * 1024

TextSource = Literal["minio", "excerpt"]


class ObjectReader(Protocol):
    """The slice of ``minio.Minio`` the store reads with."""

    def get_object(self, bucket_name: str, object_name: str) -> Any: ...


@dataclass(frozen=True, slots=True)
class RawDocumentText:
    document_id: str
    tenant_id: str
    content_sha256: str
    normalized_text_sha256: str
    text: str
    source: TextSource

    @property
    def complete(self) -> bool:
        return self.source == "minio"


class ParserStore(Protocol):
    async def load_document(self, tenant_id: str, document_id: str) -> RawDocumentText | None: ...

    async def record_llm_run(self, tenant_id: str, audit: LLMRunAudit) -> str: ...

    async def persist_findings(
        self,
        tenant_id: str,
        document_id: str,
        findings: Sequence[ExtractedFinding],
        llm_run_id: str | None,
    ) -> tuple[int, int]:
        """``(entities_upserted, findings_upserted)``; a finding already stored counts 0."""
        ...

    async def close(self) -> None: ...


def text_object_key(tenant_id: str, content_sha256: str) -> str:
    return f"tenants/{tenant_id}/sha256/{content_sha256}/text.txt"


def _uuid(value: str, what: str) -> uuid.UUID:
    try:
        return uuid.UUID(value)
    except (ValueError, AttributeError, TypeError) as exc:
        raise ValueError(f"{what} must be a UUID") from exc


def _check_document_id(document_id: str) -> str:
    if not is_document_id(document_id):
        raise ValueError("document_id must be a canonical lower-case UUID")
    return document_id


@dataclass(frozen=True, slots=True)
class FindingRow:
    """The columns a parsed finding writes, already fitted to every ``findings`` CHECK."""

    finding_type: str
    title: str
    summary: str
    severity: str
    risk_score: float
    risk_breakdown: str
    confidence: float
    entity_type: str
    entity_value: str
    evidence_spans: str
    llm_run_id: str | None
    fingerprint: str

    @classmethod
    def from_finding(
        cls, finding: ExtractedFinding, document_id: str, llm_run_id: str | None
    ) -> FindingRow:
        if any(span.document_id != document_id for span in finding.evidence_spans):
            raise ValueError("every evidence span must cite the parsed document")
        # A finding is tied to the model run only when the model produced it.
        run = llm_run_id if breakdown_mode(finding.risk_breakdown) in ("llm", "hybrid") else None
        return cls(
            finding_type=finding.finding_type.value,
            title=finding.title,
            summary=finding.summary,
            severity=finding.severity.value,
            risk_score=finding.risk_score,
            risk_breakdown=json.dumps(finding.risk_breakdown, sort_keys=True),
            confidence=finding.confidence,
            entity_type=finding.entity_type.value,
            entity_value=finding.entity_value,
            evidence_spans=json.dumps(
                [span.model_dump(mode="json") for span in finding.evidence_spans]
            ),
            llm_run_id=run,
            fingerprint=finding.fingerprint,
        )


_LOAD_DOCUMENT: Final = """
SELECT id::text AS id, content_sha256, minio_bucket, normalized_text_sha256, text_excerpt
  FROM raw_documents
 WHERE tenant_id = $1 AND id = $2 AND normalized_text_sha256 IS NOT NULL
"""

_INSERT_LLM_RUN: Final = """
INSERT INTO llm_runs (
  tenant_id, role, task_type, provider, model, effort, prompt_sha256, response_sha256,
  prompt_tokens, completion_tokens, estimated_cost_usd, latency_ms, attempts,
  fallback_depth, status, error_detail
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
RETURNING id::text AS id
"""

# canonical_value is set on insert only: a later sighting moves last_seen_at, never
# first_seen_at, and GREATEST keeps first_seen_at <= last_seen_at.
_UPSERT_ENTITY: Final = """
INSERT INTO entities (
  tenant_id, entity_type, canonical_value, normalized_value, first_seen_at, last_seen_at
) VALUES ($1, $2, $3, $3, $4, $4)
ON CONFLICT (tenant_id, entity_type, normalized_value) DO UPDATE SET
  last_seen_at = GREATEST(entities.last_seen_at, EXCLUDED.last_seen_at)
RETURNING id::text AS id
"""

_INSERT_FINDING: Final = """
INSERT INTO findings (
  tenant_id, finding_type, title, summary, severity, risk_score, risk_breakdown,
  confidence, entity_id, raw_document_id, evidence_spans, llm_run_id, fingerprint,
  discovered_at
) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10, $11::jsonb, $12, $13, $14)
ON CONFLICT (tenant_id, fingerprint) DO NOTHING
RETURNING id::text AS id
"""


class PostgresParserStore:
    """Over one lazily opened asyncpg connection; MinIO is optional."""

    def __init__(
        self,
        database_url: str,
        *,
        minio: ObjectReader | None = None,
        connect: Callable[[str], Any] | None = None,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self._dsn = asyncpg_dsn(database_url)
        self._connect = connect
        self._minio = minio
        self._now = now or (lambda: datetime.now(UTC))
        self._conn: Any = None

    async def _connection(self) -> Any:
        if self._conn is None:
            if self._connect is None:
                import asyncpg

                self._conn = await asyncpg.connect(self._dsn)
            else:
                self._conn = await self._connect(self._dsn)
        return self._conn

    async def load_document(self, tenant_id: str, document_id: str) -> RawDocumentText | None:
        tenant = _uuid(tenant_id, "tenant_id")
        document = _uuid(_check_document_id(document_id), "document_id")
        conn = await self._connection()
        row = await conn.fetchrow(_LOAD_DOCUMENT, tenant, document)
        if row is None:
            return None
        content_sha256 = str(row["content_sha256"])
        digest = str(row["normalized_text_sha256"])
        full = await self._read_text(
            str(row["minio_bucket"]), text_object_key(str(tenant), content_sha256), digest
        )
        return RawDocumentText(
            document_id=document_id,
            tenant_id=str(tenant),
            content_sha256=content_sha256,
            normalized_text_sha256=digest,
            text=full if full is not None else str(row["text_excerpt"] or ""),
            source="minio" if full is not None else "excerpt",
        )

    async def _read_text(self, bucket: str, key: str, digest: str) -> str | None:
        if self._minio is None:
            return None
        try:
            body = await asyncio.to_thread(_read_object, self._minio, bucket, key)
        except Exception as exc:
            log.warning("parser_text_unavailable", error=type(exc).__name__)
            return None
        if body is None or hashlib.sha256(body).hexdigest() != digest:
            log.warning("parser_text_rejected", reason="digest_mismatch_or_oversize")
            return None
        try:
            return body.decode("utf-8")
        except UnicodeDecodeError:
            log.warning("parser_text_rejected", reason="not_utf8")
            return None

    async def record_llm_run(self, tenant_id: str, audit: LLMRunAudit) -> str:
        tenant = _uuid(tenant_id, "tenant_id")
        row = LLMRunRow.from_audit(audit)
        conn = await self._connection()
        record = await conn.fetchrow(
            _INSERT_LLM_RUN,
            tenant,
            row.role,
            row.task_type,
            row.provider,
            row.model,
            row.effort,
            row.prompt_sha256,
            row.response_sha256,
            row.prompt_tokens,
            row.completion_tokens,
            Decimal(str(round(row.estimated_cost_usd, 6))),
            row.latency_ms,
            row.attempts,
            row.fallback_depth,
            row.status,
            row.error_detail,
        )
        return str(record["id"])

    async def persist_findings(
        self,
        tenant_id: str,
        document_id: str,
        findings: Sequence[ExtractedFinding],
        llm_run_id: str | None,
    ) -> tuple[int, int]:
        tenant = _uuid(tenant_id, "tenant_id")
        document = _uuid(_check_document_id(document_id), "document_id")
        run = _uuid(llm_run_id, "llm_run_id") if llm_run_id is not None else None
        rows = [FindingRow.from_finding(f, document_id, llm_run_id) for f in findings]
        if not rows:
            return 0, 0
        discovered_at = self._now()
        conn = await self._connection()
        entities: dict[tuple[str, str], str] = {}
        inserted = 0
        # One transaction, so the deferred span-document trigger checks every row at once
        # and a rejected finding leaves no orphan entity behind.
        async with conn.transaction():
            for row in rows:
                key = (row.entity_type, row.entity_value)
                if key not in entities:
                    record = await conn.fetchrow(
                        _UPSERT_ENTITY, tenant, row.entity_type, row.entity_value, discovered_at
                    )
                    entities[key] = str(record["id"])
                created = await conn.fetchrow(
                    _INSERT_FINDING,
                    tenant,
                    row.finding_type,
                    row.title,
                    row.summary,
                    row.severity,
                    row.risk_score,
                    row.risk_breakdown,
                    row.confidence,
                    uuid.UUID(entities[key]),
                    document,
                    row.evidence_spans,
                    run if row.llm_run_id is not None else None,
                    row.fingerprint,
                    discovered_at,
                )
                if created is not None:
                    inserted += 1
        return len(entities), inserted

    async def close(self) -> None:
        if self._conn is not None:
            conn, self._conn = self._conn, None
            await conn.close()


def _read_object(client: ObjectReader, bucket: str, key: str) -> bytes | None:
    """None when the object is larger than the parser will hold in memory."""
    response = client.get_object(bucket, key)
    try:
        body: bytes = response.read(MAX_TEXT_OBJECT_BYTES + 1)
    finally:
        response.close()
        release = getattr(response, "release_conn", None)
        if release is not None:
            release()
    return None if len(body) > MAX_TEXT_OBJECT_BYTES else body


@dataclass(slots=True)
class StoredEntity:
    id: str
    first_seen_at: datetime
    last_seen_at: datetime


@dataclass(slots=True)
class StoredFinding:
    id: str
    document_id: str
    entity_id: str
    row: FindingRow
    discovered_at: datetime


@dataclass(slots=True)
class InMemoryParserStore:
    """Same semantics as the Postgres store, for tests and a worker without a database."""

    documents: dict[tuple[str, str], RawDocumentText] = field(default_factory=dict)
    llm_runs: dict[str, tuple[str, LLMRunRow]] = field(default_factory=dict)
    entities: dict[tuple[str, str, str], StoredEntity] = field(default_factory=dict)
    findings: dict[tuple[str, str], StoredFinding] = field(default_factory=dict)
    now: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))
    closed: bool = False

    def add_document(
        self, tenant_id: str, document_id: str, text: str, *, content_sha256: str | None = None
    ) -> RawDocumentText:
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        document = RawDocumentText(
            document_id=_check_document_id(document_id),
            tenant_id=tenant_id,
            content_sha256=content_sha256 or digest,
            normalized_text_sha256=digest,
            text=text,
            source="minio",
        )
        self.documents[(tenant_id, document_id)] = document
        return document

    async def load_document(self, tenant_id: str, document_id: str) -> RawDocumentText | None:
        return self.documents.get((tenant_id, _check_document_id(document_id)))

    async def record_llm_run(self, tenant_id: str, audit: LLMRunAudit) -> str:
        run_id = str(uuid.uuid4())
        self.llm_runs[run_id] = (tenant_id, LLMRunRow.from_audit(audit))
        return run_id

    async def persist_findings(
        self,
        tenant_id: str,
        document_id: str,
        findings: Sequence[ExtractedFinding],
        llm_run_id: str | None,
    ) -> tuple[int, int]:
        _check_document_id(document_id)
        if (tenant_id, document_id) not in self.documents:
            raise ValueError("document is not a text-bearing raw document of this tenant")
        if llm_run_id is not None:
            owner = self.llm_runs.get(llm_run_id)
            if owner is None or owner[0] != tenant_id:
                raise ValueError("llm_run_id does not name an llm run of this tenant")
        rows = [FindingRow.from_finding(f, document_id, llm_run_id) for f in findings]
        now = self.now()
        touched: set[tuple[str, str, str]] = set()
        inserted = 0
        for row in rows:
            key = (tenant_id, row.entity_type, row.entity_value)
            entity = self.entities.get(key)
            if entity is None:
                entity = StoredEntity(str(uuid.uuid4()), now, now)
                self.entities[key] = entity
            else:
                entity.last_seen_at = max(entity.last_seen_at, now)
            touched.add(key)
            if (tenant_id, row.fingerprint) in self.findings:
                continue
            self.findings[(tenant_id, row.fingerprint)] = StoredFinding(
                str(uuid.uuid4()), document_id, entity.id, row, now
            )
            inserted += 1
        return len(touched), inserted

    async def close(self) -> None:
        self.closed = True


__all__ = [
    "MAX_TEXT_OBJECT_BYTES",
    "FindingRow",
    "InMemoryParserStore",
    "ObjectReader",
    "ParserStore",
    "PostgresParserStore",
    "RawDocumentText",
    "StoredEntity",
    "StoredFinding",
    "text_object_key",
]
