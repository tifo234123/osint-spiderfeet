"""Verifies the synthetic seed corpus: ``python -m sentinelforge_api.seed``.

Read-only and therefore idempotent. The corpus has no table to land in until the
schema migrations arrive; until then this proves every document digest, every
finding and every evidence span the seed will load.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

import sentinelforge_shared
from pydantic import ValidationError
from sentinelforge_shared.schemas import BreachFindingRecord

FIXTURE_ENV: Final = "SENTINELFORGE_SEED_FIXTURE"
FIXTURE_NAME: Final = "synthetic_breach_sample.json"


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


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m sentinelforge_api.seed", description=__doc__)
    parser.add_argument("--fixture", type=Path, default=None, help="path to the corpus JSON")
    args = parser.parse_args(argv)
    try:
        path: Path = args.fixture or default_fixture_path()
        with path.open(encoding="utf-8") as fh:
            data = json.load(fh)
        counts = verify_corpus(data)
    except (OSError, json.JSONDecodeError, KeyError, SeedError) as exc:
        print(json.dumps({"event": "seed_failed", "error": f"{type(exc).__name__}: {exc}"}))
        return 1
    print(json.dumps({"event": "seed_verified", "fixture": path.name, **counts}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
