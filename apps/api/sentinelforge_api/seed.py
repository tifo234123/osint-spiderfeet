"""Verifies and loads the synthetic seed corpus: ``python -m sentinelforge_api.seed``.

Every document digest, finding and evidence span is verified first. With
``DATABASE_URL`` set the corpus is then written into one tenant: a seed source,
its documents, entities, one breach event with its accounts, and the findings.
Row ids are UUIDv5 of the tenant and the fixture key and every insert is
``ON CONFLICT DO NOTHING``, so a second run changes nothing.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import io
import json
import os
import sys
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Final, cast

import sentinelforge_shared
import sqlalchemy as sa
from minio import Minio
from minio.error import S3Error
from pydantic import ValidationError
from sentinelforge_shared.config import SharedSettings, get_settings
from sentinelforge_shared.schemas import (
    BreachFindingRecord,
    CandidateStatus,
    EntityType,
    FindingStatus,
    FindingType,
    NetworkTier,
    Severity,
    SourceType,
)
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncEngine

from .db.base import Base
from .db.models import (
    BreachAccount,
    BreachEvent,
    Entity,
    Finding,
    RawDocument,
    Source,
    SourceCandidate,
)
from .db.session import create_engine
from .probes import ErrorSanitizer

FIXTURE_ENV: Final = "SENTINELFORGE_SEED_FIXTURE"
FIXTURE_NAME: Final = "synthetic_breach_sample.json"
TENANT_ENV: Final = "SENTINELFORGE_SEED_TENANT_ID"
DEV_TENANT_ID: Final = uuid.UUID("00000000-0000-4000-8000-000000000001")
# Fixed namespace so a row's id depends only on the tenant and its fixture key.
SEED_NAMESPACE: Final = uuid.UUID("6f0c3b1e-6c2a-4f0e-9a51-5e3d2f1c0a77")
SEED_VERSION: Final = "seed-1"
CORPUS_HANDLE: Final = "local://fixtures/synthetic_breach_sample"
SEEDED_TABLES: Final = (
    SourceCandidate,
    Source,
    RawDocument,
    Entity,
    BreachEvent,
    BreachAccount,
    Finding,
)
# Fixture source_type of a document whose findings came from a breach dump.
_BREACH_DUMP_SOURCE: Final = "paste_site"


class SeedError(Exception):
    pass


def default_fixture_path() -> Path:
    override = os.environ.get(FIXTURE_ENV, "").strip()
    if override:
        return Path(override)
    shared_root = Path(sentinelforge_shared.__file__).resolve().parent.parent
    candidates = [shared_root / "fixtures" / FIXTURE_NAME]
    candidates += [
        parent / "packages" / "shared" / "fixtures" / FIXTURE_NAME
        for parent in Path(__file__).resolve().parents
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise SeedError(f"{FIXTURE_NAME} not found; set {FIXTURE_ENV}")


def seed_tenant_id() -> uuid.UUID:
    raw = os.environ.get(TENANT_ENV, "").strip()
    if not raw:
        return DEV_TENANT_ID
    try:
        return uuid.UUID(raw)
    except ValueError as exc:
        raise SeedError(f"{TENANT_ENV} is not a UUID") from exc


def verify_corpus(data: dict[str, Any]) -> dict[str, int]:
    if data.get("_meta", {}).get("synthetic") is not True:
        raise SeedError("refusing a corpus that is not marked _meta.synthetic = true")

    documents: dict[str, str] = {}
    for document in data.get("documents", []):
        document_id = document["document_id"]
        content = document["content"]
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        if digest != document["content_sha256"]:
            raise SeedError(f"document {document_id}: content_sha256 does not match content")
        if document_id in documents:
            raise SeedError(f"document {document_id}: duplicate document_id")
        documents[document_id] = content

    finding_ids: set[str] = set()
    spans = 0
    for raw in data.get("findings", []):
        try:
            finding = BreachFindingRecord.model_validate(raw)
        except ValidationError as exc:
            raise SeedError(f"finding {raw.get('finding_id', '?')}: {exc}") from exc
        if finding.finding_id in finding_ids:
            raise SeedError(f"finding {finding.finding_id}: duplicate finding_id")
        finding_ids.add(finding.finding_id)
        for span in finding.evidence_spans:
            content = documents.get(span.document_id)
            if content is None:
                raise SeedError(
                    f"finding {finding.finding_id}: unknown document {span.document_id}"
                )
            if span.end_char > len(content):
                raise SeedError(f"finding {finding.finding_id}: span ends past the document")
            excerpt = content[span.start_char : span.end_char]
            if hashlib.sha256(excerpt.encode("utf-8")).hexdigest() != span.excerpt_sha256:
                raise SeedError(f"finding {finding.finding_id}: excerpt_sha256 mismatch")
            spans += 1

    if not finding_ids:
        raise SeedError("corpus contains no findings")
    return {"documents": len(documents), "findings": len(finding_ids), "evidence_spans": spans}


# ---------------------------------------------------------------- building rows


@dataclass(frozen=True, slots=True)
class EvidenceObject:
    key: str
    body: bytes
    content_type: str


@dataclass
class SeedPlan:
    tenant_id: uuid.UUID
    rows: dict[type[Base], list[dict[str, Any]]] = field(default_factory=dict)
    objects: list[EvidenceObject] = field(default_factory=list)

    def add(self, model: type[Base], row: dict[str, Any]) -> None:
        self.rows.setdefault(model, []).append(row)


def seed_id(tenant_id: uuid.UUID, kind: str, key: str) -> uuid.UUID:
    return uuid.uuid5(SEED_NAMESPACE, f"{tenant_id}|{kind}|{key}")


def severity_for(risk_score: float) -> Severity:
    for floor, severity in (
        (90, Severity.CRITICAL),
        (70, Severity.HIGH),
        (40, Severity.MEDIUM),
        (10, Severity.LOW),
    ):
        if risk_score >= floor:
            return severity
    return Severity.INFO


def finding_fingerprint(
    finding_type: FindingType,
    entity_id: uuid.UUID | None,
    breach_event_id: uuid.UUID | None,
    raw_document_id: uuid.UUID | None,
) -> str:
    parts = [
        finding_type.value,
        *(str(v) if v else "" for v in (entity_id, breach_event_id, raw_document_id)),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def _entity_type(value: str) -> EntityType:
    return EntityType.EMAIL if "@" in value else EntityType.DOMAIN


def build_plan(data: dict[str, Any], tenant_id: uuid.UUID, bucket: str) -> SeedPlan:
    """Maps a verified corpus onto table rows; pure, so it is tested without a database."""
    plan = SeedPlan(tenant_id=tenant_id)
    documents = {d["document_id"]: d for d in data["documents"]}
    doc_ids = {key: seed_id(tenant_id, "raw_document", key) for key in documents}
    candidate_id = seed_id(tenant_id, "source_candidate", CORPUS_HANDLE)
    source_id = seed_id(tenant_id, "source", CORPUS_HANDLE)
    corpus_ids = sorted(str(doc_id) for doc_id in doc_ids.values())

    common_source = {
        "tenant_id": tenant_id,
        "source_type": SourceType.LOCAL_CORPUS,
        "network_tier": NetworkTier.LOCAL,
        "canonical_url_or_handle": CORPUS_HANDLE,
        "composite_score": 1.0,
        "tor_circuit_isolation_required": False,
    }
    plan.add(
        SourceCandidate,
        {
            **common_source,
            "id": candidate_id,
            "discovered_via": "seed",
            "reasoning": "Synthetic seed corpus shipped with the repository for development.",
            "watch_term_hit_rate": 1.0,
            "freshness_score": 1.0,
            "link_centrality_score": 1.0,
            "status": CandidateStatus.APPROVED,
            "evidence_doc_ids": corpus_ids,
        },
    )
    # Disabled: enabling a source needs an approving user, and the seed creates none.
    plan.add(
        Source,
        {
            **common_source,
            "id": source_id,
            "candidate_id": candidate_id,
            "name": "Synthetic seed corpus",
            "max_circuits_per_source": 0,
            "clearnet_fallback_allowed": False,
            "enabled": False,
        },
    )

    for key, document in documents.items():
        content: str = document["content"]
        body = content.encode("utf-8")
        sha = document["content_sha256"]
        prefix = f"tenants/{tenant_id}/sha256/{sha}"
        # The synthetic content is already normalized and carries nothing to redact,
        # so text.txt is the captured bytes.
        plan.objects.append(EvidenceObject(f"{prefix}/raw", body, "text/plain"))
        plan.objects.append(EvidenceObject(f"{prefix}/text.txt", body, "text/plain; charset=utf-8"))
        plan.add(
            RawDocument,
            {
                "id": doc_ids[key],
                "tenant_id": tenant_id,
                "source_id": source_id,
                "content_sha256": sha,
                "content_type": "text/plain",
                "byte_size": len(body),
                "minio_bucket": bucket,
                "minio_object_key": f"{prefix}/raw",
                "normalized_text_sha256": hashlib.sha256(body).hexdigest(),
                "text_excerpt": content[:4096],
                "metadata_json": {
                    "charset": "utf-8",
                    "collector_version": SEED_VERSION,
                    "fetched_via": "local",
                    "title": key,
                },
                "captured_at": datetime.fromisoformat(document["collected_at"]),
            },
        )

    findings = [BreachFindingRecord.model_validate(raw) for raw in data["findings"]]
    entity_ids: dict[str, uuid.UUID] = {}
    for finding in findings:
        value = finding.affected_email_or_domain
        if value in entity_ids:
            continue
        entity_ids[value] = seed_id(tenant_id, "entity", value)
        plan.add(
            Entity,
            {
                "id": entity_ids[value],
                "tenant_id": tenant_id,
                "entity_type": _entity_type(value),
                "canonical_value": value,
                "normalized_value": value,
                "first_seen_at": finding.discovered_at,
                "last_seen_at": finding.discovered_at,
            },
        )

    dump_keys = [k for k, d in documents.items() if d["source_type"] == _BREACH_DUMP_SOURCE]
    dump_findings = [f for f in findings if f.source_type == _BREACH_DUMP_SOURCE]
    breach_event_ids: dict[str, uuid.UUID] = {}
    for key in dump_keys:
        document = documents[key]
        classes = sorted({c for f in dump_findings for c in f.data_classes})
        breach_event_ids[key] = seed_id(tenant_id, "breach_event", key)
        plan.add(
            BreachEvent,
            {
                "id": breach_event_ids[key],
                "tenant_id": tenant_id,
                "external_key": document["content_sha256"],
                "name": f"synthetic-{key}",
                "title": f"Synthetic breach dump {key}",
                "added_date": datetime.fromisoformat(document["collected_at"]),
                "pwn_count": sum(
                    1 for f in dump_findings if f.evidence_spans[0].document_id == key
                ),
                "description": "Synthetic test data; no real person or organization.",
                "data_classes": classes,
                "source_provider": "local_corpus",
                "raw_document_id": doc_ids[key],
            },
        )

    for finding in findings:
        spans = [
            {**span.model_dump(mode="json"), "document_id": str(doc_ids[span.document_id])}
            for span in finding.evidence_spans
        ]
        anchor_key = finding.evidence_spans[0].document_id
        entity_id = entity_ids[finding.affected_email_or_domain]
        breach_event_id = breach_event_ids.get(anchor_key)
        finding_type = (
            FindingType.BREACH_EXPOSURE if breach_event_id else FindingType.DARKWEB_MENTION
        )
        if breach_event_id is not None:
            plan.add(
                BreachAccount,
                {
                    "id": seed_id(tenant_id, "breach_account", finding.finding_id),
                    "tenant_id": tenant_id,
                    "breach_event_id": breach_event_id,
                    "entity_id": entity_id,
                    "email_or_identifier": finding.affected_email_or_domain,
                    "data_classes": list(finding.data_classes),
                    "evidence_spans": spans,
                    "discovered_at": finding.discovered_at,
                },
            )
        risk_score = round(finding.confidence * 100, 2)
        raw_document_id = doc_ids[anchor_key]
        plan.add(
            Finding,
            {
                "id": seed_id(tenant_id, "finding", finding.finding_id),
                "tenant_id": tenant_id,
                "finding_type": finding_type,
                "title": f"Synthetic {finding_type.value} for {finding.affected_email_or_domain}",
                "summary": f"Seeded from fixture finding {finding.finding_id}.",
                "severity": severity_for(risk_score),
                "risk_score": risk_score,
                "risk_breakdown": {"scorer_version": SEED_VERSION, "confidence": risk_score},
                "confidence": finding.confidence,
                "entity_id": entity_id,
                "breach_event_id": breach_event_id,
                "raw_document_id": raw_document_id,
                "evidence_spans": spans,
                "status": FindingStatus.OPEN,
                "fingerprint": finding_fingerprint(
                    finding_type, entity_id, breach_event_id, raw_document_id
                ),
                "discovered_at": finding.discovered_at,
            },
        )
    return plan


# ---------------------------------------------------------------- writing


async def persist(plan: SeedPlan, engine: AsyncEngine) -> dict[str, int]:
    """Inserts every row in one transaction; returns this tenant's row count per table."""
    async with engine.begin() as conn:
        for model in SEEDED_TABLES:
            rows = plan.rows.get(model, [])
            if rows:
                await conn.execute(insert(model).values(rows).on_conflict_do_nothing())
    async with engine.connect() as conn:
        counts: dict[str, int] = {}
        for model in SEEDED_TABLES:
            table = cast(sa.Table, model.__table__)
            total = await conn.scalar(
                sa.select(sa.func.count())
                .select_from(table)
                .where(table.c.tenant_id == plan.tenant_id)
            )
            counts[table.name] = int(total or 0)
    return counts


def upload_objects(plan: SeedPlan, client: Minio, bucket: str) -> dict[str, int]:
    """Content-addressed PUTs: an object already holding the same digest is left alone."""
    written = skipped = 0
    for obj in plan.objects:
        digest = hashlib.sha256(obj.body).hexdigest()
        try:
            existing = client.stat_object(bucket, obj.key)
        except S3Error as exc:
            if exc.code != "NoSuchKey":
                raise
        else:
            if (existing.metadata or {}).get("x-amz-meta-sf-sha256") != digest:
                raise SeedError(f"object {obj.key} exists with a different digest")
            skipped += 1
            continue
        client.put_object(
            bucket,
            obj.key,
            io.BytesIO(obj.body),
            len(obj.body),
            content_type=obj.content_type,
            metadata={"sf-tenant-id": str(plan.tenant_id), "sf-sha256": digest},
        )
        written += 1
    return {"objects_written": written, "objects_present": skipped}


def _minio_client(settings: SharedSettings) -> Minio | None:
    if not settings.minio_endpoint:
        return None
    password = settings.minio_root_password
    endpoint = settings.minio_endpoint.removeprefix("http://").removeprefix("https://")
    return Minio(
        endpoint.rstrip("/"),
        access_key=settings.minio_root_user,
        secret_key=password.get_secret_value() if password else "",
        secure=settings.minio_secure,
    )


async def load(data: dict[str, Any], settings: SharedSettings) -> dict[str, Any]:
    bucket = settings.minio_bucket_evidence
    plan = build_plan(data, seed_tenant_id(), bucket)
    result: dict[str, Any] = {"tenant_id": str(plan.tenant_id)}
    client = _minio_client(settings)
    if client is not None:
        # Objects go first: a raw_documents row never points at a missing object.
        result.update(await asyncio.to_thread(upload_objects, plan, client, bucket))
    engine = create_engine(settings, pool_size=1, max_overflow=0)
    try:
        result["tables"] = await persist(plan, engine)
    finally:
        await engine.dispose()
    return result


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m sentinelforge_api.seed", description=__doc__)
    parser.add_argument("--fixture", type=Path, default=None, help="path to the corpus JSON")
    parser.add_argument(
        "--verify-only", action="store_true", help="verify the corpus without writing it"
    )
    args = parser.parse_args(argv)
    try:
        path: Path = args.fixture or default_fixture_path()
        with path.open(encoding="utf-8") as fh:
            data = json.load(fh)
        counts = verify_corpus(data)
    except (OSError, json.JSONDecodeError, KeyError, SeedError) as exc:
        print(json.dumps({"event": "seed_failed", "error": f"{type(exc).__name__}: {exc}"}))
        return 1
    settings = get_settings()
    if args.verify_only or not settings.database_url:
        print(json.dumps({"event": "seed_verified", "fixture": path.name, **counts}))
        return 0
    try:
        loaded = asyncio.run(load(data, settings))
    except Exception as exc:
        # A driver error can carry the DSN or a password; the sanitizer masks both.
        error = ErrorSanitizer(settings).describe(exc)
        print(json.dumps({"event": "seed_failed", "error": error}))
        return 1
    print(json.dumps({"event": "seed_loaded", "fixture": path.name, **counts, **loaded}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
