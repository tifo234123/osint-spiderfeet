from __future__ import annotations

import copy
import hashlib
import json
import uuid
from pathlib import Path
from typing import Any

import pytest
from sentinelforge_shared.schemas import FindingType, Severity

from sentinelforge_api.db.models import (
    BreachAccount,
    BreachEvent,
    Entity,
    Finding,
    RawDocument,
    Source,
    SourceCandidate,
)
from sentinelforge_api.seed import (
    DEV_TENANT_ID,
    SeedError,
    build_plan,
    default_fixture_path,
    finding_fingerprint,
    main,
    seed_tenant_id,
    severity_for,
    verify_corpus,
)

BUCKET = "sentinelforge-evidence"


@pytest.fixture(scope="module")
def corpus() -> dict[str, Any]:
    with default_fixture_path().open(encoding="utf-8") as fh:
        data: dict[str, Any] = json.load(fh)
    return data


def test_seed_cli_verifies_the_shipped_corpus_and_is_repeatable(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main([]) == 0
    first = json.loads(capsys.readouterr().out)
    assert main([]) == 0
    second = json.loads(capsys.readouterr().out)

    assert first == second
    assert first["event"] == "seed_verified"
    assert first["findings"] == 5
    assert first["documents"] >= 1
    assert first["evidence_spans"] >= first["findings"]


def test_fixture_env_override_is_honoured(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    target = tmp_path / "corpus.json"
    monkeypatch.setenv("SENTINELFORGE_SEED_FIXTURE", str(target))
    assert default_fixture_path() == target


def test_seed_cli_fails_on_a_missing_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--fixture", str(tmp_path / "missing.json")]) == 1
    assert json.loads(capsys.readouterr().out)["event"] == "seed_failed"


def test_seed_cli_fails_on_a_tampered_document(
    corpus: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tampered = copy.deepcopy(corpus)
    tampered["documents"][0]["content"] += "x"
    path = tmp_path / "tampered.json"
    path.write_text(json.dumps(tampered), encoding="utf-8")

    assert main(["--fixture", str(path)]) == 1
    assert "content_sha256" in json.loads(capsys.readouterr().out)["error"]


@pytest.mark.parametrize(
    ("mutate", "fragment"),
    [
        (lambda c: c["_meta"].update(synthetic=False), "synthetic"),
        (lambda c: c["findings"][0]["evidence_spans"][0].update(excerpt_sha256="0" * 64), "sha"),
        (lambda c: c["findings"][0]["evidence_spans"][0].update(document_id="nope"), "unknown"),
        (lambda c: c["findings"][0].update(confidence=2.0), "confidence"),
        (lambda c: c["findings"].append(copy.deepcopy(c["findings"][0])), "duplicate"),
        (lambda c: c.update(findings=[]), "no findings"),
    ],
)
def test_verify_corpus_rejects_inconsistent_input(
    corpus: dict[str, Any], mutate: Any, fragment: str
) -> None:
    broken = copy.deepcopy(corpus)
    mutate(broken)
    with pytest.raises(SeedError, match=fragment):
        verify_corpus(broken)


def test_seed_without_a_database_url_only_verifies(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--verify-only"]) == 0
    assert json.loads(capsys.readouterr().out)["event"] == "seed_verified"


def test_seed_tenant_defaults_and_rejects_a_non_uuid(monkeypatch: pytest.MonkeyPatch) -> None:
    assert seed_tenant_id() == DEV_TENANT_ID
    monkeypatch.setenv("SENTINELFORGE_SEED_TENANT_ID", "tenant-a")
    with pytest.raises(SeedError, match="not a UUID"):
        seed_tenant_id()


def test_build_plan_maps_the_corpus_onto_every_seeded_table(corpus: dict[str, Any]) -> None:
    plan = build_plan(corpus, DEV_TENANT_ID, BUCKET)
    counts = {model.__tablename__: len(rows) for model, rows in plan.rows.items()}
    assert counts == {
        "source_candidates": 1,
        "sources": 1,
        "raw_documents": 2,
        "entities": 5,
        "breach_events": 1,
        "breach_accounts": 3,
        "findings": 5,
    }
    assert len(plan.objects) == 4
    assert {row["tenant_id"] for rows in plan.rows.values() for row in rows} == {DEV_TENANT_ID}


def test_build_plan_ids_are_stable_per_tenant(corpus: dict[str, Any]) -> None:
    def ids(tenant: uuid.UUID) -> list[uuid.UUID]:
        plan = build_plan(corpus, tenant, BUCKET)
        return [row["id"] for rows in plan.rows.values() for row in rows]

    first = ids(DEV_TENANT_ID)
    assert first == ids(DEV_TENANT_ID)
    assert len(set(first)) == len(first)
    assert set(first).isdisjoint(ids(uuid.UUID("00000000-0000-4000-8000-000000000002")))


def test_build_plan_documents_follow_the_object_key_layout(corpus: dict[str, Any]) -> None:
    plan = build_plan(corpus, DEV_TENANT_ID, BUCKET)
    for row in plan.rows[RawDocument]:
        sha = row["content_sha256"]
        assert row["minio_object_key"] == f"tenants/{DEV_TENANT_ID}/sha256/{sha}/raw"
        assert row["minio_bucket"] == BUCKET
        assert row["normalized_text_sha256"] == sha
        assert row["text_excerpt"]
    keys = {obj.key for obj in plan.objects}
    for row in plan.rows[RawDocument]:
        assert row["minio_object_key"] in keys
        assert row["minio_object_key"].removesuffix("/raw") + "/text.txt" in keys


def test_build_plan_spans_cite_document_uuids_and_still_verify(corpus: dict[str, Any]) -> None:
    plan = build_plan(corpus, DEV_TENANT_ID, BUCKET)
    documents = {
        row["id"]: corpus_doc
        for row, corpus_doc in zip(plan.rows[RawDocument], corpus["documents"], strict=True)
    }
    for row in [*plan.rows[Finding], *plan.rows[BreachAccount]]:
        assert row["evidence_spans"]
        for span in row["evidence_spans"]:
            assert set(span) == {"document_id", "start_char", "end_char", "excerpt_sha256"}
            content = documents[uuid.UUID(span["document_id"])]["content"]
            excerpt = content[span["start_char"] : span["end_char"]]
            assert hashlib.sha256(excerpt.encode()).hexdigest() == span["excerpt_sha256"]


def test_build_plan_findings_are_anchored_typed_and_fingerprinted(corpus: dict[str, Any]) -> None:
    plan = build_plan(corpus, DEV_TENANT_ID, BUCKET)
    event_id = plan.rows[BreachEvent][0]["id"]
    findings = plan.rows[Finding]
    assert [f["finding_type"] for f in findings] == [
        FindingType.BREACH_EXPOSURE,
        FindingType.BREACH_EXPOSURE,
        FindingType.BREACH_EXPOSURE,
        FindingType.DARKWEB_MENTION,
        FindingType.DARKWEB_MENTION,
    ]
    assert [f["breach_event_id"] for f in findings] == [event_id] * 3 + [None, None]
    assert [f["severity"] for f in findings] == [
        Severity.CRITICAL,
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.HIGH,
        Severity.MEDIUM,
    ]
    assert len({f["fingerprint"] for f in findings}) == 5
    entity_types = {e["normalized_value"]: e["entity_type"] for e in plan.rows[Entity]}
    assert entity_types["example.org"] == "domain"
    assert entity_types["alice.tester@example.com"] == "email"


def test_build_plan_source_is_a_disabled_local_corpus_with_its_candidate(
    corpus: dict[str, Any],
) -> None:
    plan = build_plan(corpus, DEV_TENANT_ID, BUCKET)
    (candidate,) = plan.rows[SourceCandidate]
    (source,) = plan.rows[Source]
    assert source["candidate_id"] == candidate["id"]
    assert source["enabled"] is False
    assert candidate["discovered_via"] == "seed"
    assert sorted(candidate["evidence_doc_ids"]) == sorted(
        str(row["id"]) for row in plan.rows[RawDocument]
    )


@pytest.mark.parametrize(
    ("score", "severity"),
    [
        (100.0, Severity.CRITICAL),
        (90.0, Severity.CRITICAL),
        (89.99, Severity.HIGH),
        (70.0, Severity.HIGH),
        (40.0, Severity.MEDIUM),
        (10.0, Severity.LOW),
        (9.99, Severity.INFO),
        (0.0, Severity.INFO),
    ],
)
def test_severity_follows_the_scorer_bands(score: float, severity: Severity) -> None:
    assert severity_for(score) is severity


def test_fingerprint_uses_empty_strings_for_missing_ids() -> None:
    entity = uuid.UUID("11111111-1111-4111-8111-111111111111")
    expected = hashlib.sha256(f"paste_leak|{entity}||".encode()).hexdigest()
    assert finding_fingerprint(FindingType.PASTE_LEAK, entity, None, None) == expected
