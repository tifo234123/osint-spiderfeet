from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr, ValidationError

from sentinelforge_shared import (
    BreachFindingRecord,
    DependencyCheck,
    EvidenceSpan,
    HealthLiveResponse,
    HealthReadyResponse,
    LLMProvidersResponse,
    LLMRequest,
    LLMTaskType,
    Role,
    SharedSettings,
    SystemStatusResponse,
)
from sentinelforge_shared.schemas import DETERMINISTIC_SEED

SHA_A = "a" * 64
FAKE_KEYS = {
    "anthropic_api_key": "sk-test-anthropic-DO-NOT-LEAK-111",
    "nvidia_api_key": "nvapi-test-DO-NOT-LEAK-222",
    "gemini_api_key": "gm-test-DO-NOT-LEAK-333",
}


# ---------------------------------------------------------------- evidence spans


def test_evidence_span_accepts_half_open_range() -> None:
    span = EvidenceSpan(document_id="d", start_char=0, end_char=1, excerpt_sha256=SHA_A)
    assert (span.start_char, span.end_char) == (0, 1)


@pytest.mark.parametrize(
    ("start", "end", "message"),
    [
        (-1, 5, "start_char must be >= 0"),
        (5, 5, "end_char must be greater than start_char"),
        (6, 5, "end_char must be greater than start_char"),
    ],
)
def test_evidence_span_rejects_bad_bounds(start: int, end: int, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        EvidenceSpan(document_id="d", start_char=start, end_char=end, excerpt_sha256=SHA_A)


@pytest.mark.parametrize("digest", ["A" * 64, "a" * 63, "g" * 64, ""])
def test_evidence_span_rejects_malformed_digest(digest: str) -> None:
    with pytest.raises(ValidationError, match="excerpt_sha256"):
        EvidenceSpan(document_id="d", start_char=0, end_char=1, excerpt_sha256=digest)


def _finding(**overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "finding_id": "f-1",
        "source_type": "paste_site",
        "affected_email_or_domain": "someone@example.com",
        "data_classes": ["email_address"],
        "confidence": 0.5,
        "evidence_spans": [
            {"document_id": "d", "start_char": 0, "end_char": 3, "excerpt_sha256": SHA_A}
        ],
        "discovered_at": "2026-10-01T00:00:00Z",
    }
    record.update(overrides)
    return record


def test_breach_finding_normalizes_target_case() -> None:
    finding = BreachFindingRecord.model_validate(
        _finding(affected_email_or_domain="  Someone@Example.COM ")
    )
    assert finding.affected_email_or_domain == "someone@example.com"


@pytest.mark.parametrize(
    ("overrides", "fragment"),
    [
        ({"confidence": 1.01}, "confidence"),
        ({"confidence": -0.01}, "confidence"),
        ({"evidence_spans": []}, "evidence_spans"),
        ({"data_classes": []}, "data_classes"),
        ({"data_classes": ["email_address", "email_address"]}, "duplicates"),
        ({"affected_email_or_domain": "localhost"}, "must name a domain"),
        ({"affected_email_or_domain": "a b@example.com"}, "whitespace"),
        ({"discovered_at": "2026-10-01T00:00:00"}, "timezone"),
        ({"unexpected": True}, "Extra inputs are not permitted"),
    ],
)
def test_breach_finding_rejects_invalid(overrides: dict[str, Any], fragment: str) -> None:
    with pytest.raises(ValidationError, match=fragment):
        BreachFindingRecord.model_validate(_finding(**overrides))


# ---------------------------------------------------------------- synthetic fixture


def test_fixture_findings_validate_and_spans_match_text(breach_sample: dict[str, Any]) -> None:
    documents = {d["document_id"]: d["content"] for d in breach_sample["documents"]}
    findings = [BreachFindingRecord.model_validate(f) for f in breach_sample["findings"]]
    assert len(findings) == 5
    for finding in findings:
        for span in finding.evidence_spans:
            excerpt = documents[span.document_id][span.start_char : span.end_char]
            assert hashlib.sha256(excerpt.encode("utf-8")).hexdigest() == span.excerpt_sha256
            target = finding.affected_email_or_domain
            assert target in excerpt or target.split("@")[-1] in excerpt


def test_fixture_document_digests_match_content(breach_sample: dict[str, Any]) -> None:
    for document in breach_sample["documents"]:
        digest = hashlib.sha256(document["content"].encode("utf-8")).hexdigest()
        assert digest == document["content_sha256"]


def test_fixture_contains_only_reserved_identities(breach_sample: dict[str, Any]) -> None:
    text = json.dumps(breach_sample)
    for address in re.findall(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", text):
        assert address in {"example.com", "example.org"}
    for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
        assert ip.startswith(("192.0.2.", "198.51.100.", "203.0.113."))
    for phone in re.findall(r"\+1-555-(\d{4})", text):
        assert phone.startswith("01")
    assert breach_sample["_meta"]["synthetic"] is True


def test_fixture_contains_no_model_ids() -> None:
    root = Path(__file__).resolve().parent.parent
    pattern = re.compile(r"claude-(opus|sonnet|haiku|fable)|gemini-\d|kimi-k\d|gpt-\d")
    for path in [*root.glob("sentinelforge_shared/*.py"), *root.glob("fixtures/*.json")]:
        assert not pattern.search(path.read_text(encoding="utf-8")), path.name


# ---------------------------------------------------------------- health and status


def test_health_models_round_trip() -> None:
    live = HealthLiveResponse(service="api", version="0.1.0")
    assert live.model_dump() == {"status": "ok", "service": "api", "version": "0.1.0"}

    now = datetime(2026, 11, 1, tzinfo=UTC)
    ready = HealthReadyResponse(
        status="degraded",
        checks={
            "postgres": DependencyCheck(status="ok", latency_ms=1.5),
            "minio": DependencyCheck(status="error", detail="ConnectError"),
            "tor": DependencyCheck(status="unconfigured"),
        },
        timestamp=now,
    )
    assert HealthReadyResponse.model_validate_json(ready.model_dump_json()) == ready

    with pytest.raises(ValidationError):
        DependencyCheck.model_validate({"status": "maybe"})
    with pytest.raises(ValidationError):
        DependencyCheck(status="ok", latency_ms=-1)


def test_system_status_embeds_llm_roster(make_settings: Any) -> None:
    settings: SharedSettings = make_settings(**FAKE_KEYS)
    status = SystemStatusResponse(
        service="api",
        version="0.1.0",
        environment="test",
        status="ready",
        checks={},
        llm=settings.llm_providers_response(),
        timestamp=datetime(2026, 11, 1, tzinfo=UTC),
    )
    assert status.llm.fallback_chain == ["anthropic", "nvidia", "gemini"]


# ---------------------------------------------------------------- LLM contract


@pytest.mark.parametrize(
    ("task", "temperature", "seed"),
    [
        (LLMTaskType.EXTRACTION, 0.0, DETERMINISTIC_SEED),
        (LLMTaskType.TRIAGE, 0.0, DETERMINISTIC_SEED),
        (LLMTaskType.REVIEW, 0.0, DETERMINISTIC_SEED),
        (LLMTaskType.HEALTH_PROBE, 0.0, DETERMINISTIC_SEED),
        (LLMTaskType.ARCHITECTURE, 0.2, None),
        (LLMTaskType.NARRATIVE, 0.4, None),
        (LLMTaskType.DISCOVERY, 0.7, None),
    ],
)
def test_task_type_sampling_policy(task: LLMTaskType, temperature: float, seed: int | None) -> None:
    assert task.policy.temperature == temperature
    assert task.resolve_seed(None) == seed
    assert task.resolve_seed(7) == 7


def test_llm_request_validation() -> None:
    base = {"task_type": "extraction", "role": "corpus_analyst"}
    with pytest.raises(ValidationError, match="at least one user or assistant"):
        LLMRequest.model_validate({**base, "messages": [{"role": "system", "content": "x"}]})
    with pytest.raises(ValidationError, match="must describe a JSON object"):
        LLMRequest.model_validate(
            {
                **base,
                "messages": [{"role": "user", "content": "x"}],
                "response_schema": {"type": "array"},
            }
        )
    with pytest.raises(ValidationError, match="not a valid JSON Schema"):
        LLMRequest.model_validate(
            {
                **base,
                "messages": [{"role": "user", "content": "x"}],
                "response_schema": {"type": "object", "properties": {"a": {"type": 7}}},
            }
        )
    with pytest.raises(ValidationError, match="role"):
        LLMRequest.model_validate(
            {**base, "role": "janitor", "messages": [{"role": "user", "content": "x"}]}
        )
    request = LLMRequest.model_validate({**base, "messages": [{"role": "user", "content": "x"}]})
    assert request.role is Role.CORPUS_ANALYST


# ---------------------------------------------------------------- settings and redaction


def test_settings_read_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NVIDIA_API_KEY", FAKE_KEYS["nvidia_api_key"])
    monkeypatch.setenv("ANTHROPIC_API_KEY", "")
    monkeypatch.setenv("LLM_CORPUS_ANALYST_PROVIDER", "NVIDIA")
    monkeypatch.setenv("LLM_CORPUS_ANALYST_MODEL", "test-model-a")
    monkeypatch.setenv("LLM_CORPUS_ANALYST_EFFORT", "High")
    monkeypatch.setenv("LLM_FALLBACK_CHAIN", "nvidia, gemini,nvidia")
    monkeypatch.setenv("LLM_MONTHLY_COST_CAP_USD", "250")
    settings = SharedSettings(_env_file=None)

    assert settings.anthropic_api_key is None
    assert settings.nvidia_api_base_url == "https://integrate.api.nvidia.com/v1"
    binding = settings.role_binding("corpus_analyst")
    assert (binding.provider, binding.model, binding.effort) == ("nvidia", "test-model-a", "high")
    assert settings.fallback_chain == ["nvidia", "gemini"]
    assert settings.llm_monthly_cost_cap_usd == 250.0


def test_settings_model_ids_default_empty() -> None:
    settings = SharedSettings(_env_file=None)
    for name, value in settings.model_dump().items():
        if name.endswith("_model"):
            assert value == "", name


@pytest.mark.parametrize(
    ("env", "value", "fragment"),
    [
        ("LLM_SCOUT_PROVIDER", "openai", "unknown LLM provider"),
        ("LLM_SCOUT_EFFORT", "extreme", "unknown effort"),
        ("LLM_FALLBACK_CHAIN", "anthropic,mystery", "LLM_FALLBACK_CHAIN"),
        ("LOG_LEVEL", "loud", "unknown log level"),
    ],
)
def test_settings_fail_fast_on_typos(
    monkeypatch: pytest.MonkeyPatch, env: str, value: str, fragment: str
) -> None:
    monkeypatch.setenv(env, value)
    with pytest.raises(ValidationError, match=fragment):
        SharedSettings(_env_file=None)


def test_secrets_never_leak(make_settings: Any) -> None:
    settings: SharedSettings = make_settings(
        **FAKE_KEYS,
        postgres_password="pg-DO-NOT-LEAK-444",
        tor_control_password="tor-DO-NOT-LEAK-555",
        llm_corpus_analyst_provider="nvidia",
        llm_corpus_analyst_model="test-model-a",
        llm_reviewer_provider="anthropic",
        llm_reviewer_model="test-model-b",
        llm_fallback_gemini_model="test-model-c",
    )
    assert isinstance(settings.nvidia_api_key, SecretStr)

    rendered = [
        repr(settings),
        str(settings),
        json.dumps(settings.model_dump(mode="json")),
        settings.model_dump_json(),
        json.dumps([s.model_dump() for s in settings.provider_summaries()]),
        settings.llm_providers_response().model_dump_json(),
    ]
    for text in rendered:
        assert "DO-NOT-LEAK" not in text

    summaries = {s.provider: s for s in settings.provider_summaries()}
    assert list(summaries) == ["anthropic", "nvidia", "gemini"]
    assert summaries["nvidia"].configured is True
    assert summaries["nvidia"].roles == ["corpus_analyst"]
    assert summaries["nvidia"].models == ["test-model-a"]
    assert summaries["anthropic"].roles == ["reviewer"]
    assert summaries["gemini"].models == ["test-model-c"]
    assert summaries["gemini"].roles == []


def test_provider_summaries_report_unconfigured() -> None:
    summaries = SharedSettings(_env_file=None).provider_summaries()
    assert [s.configured for s in summaries] == [False, False, False]
    response = LLMProvidersResponse(
        fallback_chain=["anthropic"], monthly_cost_cap_usd=0, providers=summaries
    )
    assert response.providers[0].provider == "anthropic"
