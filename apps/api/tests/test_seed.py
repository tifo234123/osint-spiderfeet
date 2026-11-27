from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from sentinelforge_api.seed import SeedError, default_fixture_path, main, verify_corpus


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
