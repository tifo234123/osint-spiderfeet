from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, date, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr, ValidationError

from sentinelforge_shared import (
    AlertRuleType,
    AuditLogEntrySchema,
    BreachEventSummary,
    BreachFindingRecord,
    BreachHit,
    BreachListResponse,
    BreachLookupRequest,
    BreachLookupResponse,
    BreachSourceProvider,
    CandidateStatus,
    CorpusImportRequest,
    CorpusImportResponse,
    CrawlJobStatus,
    DependencyCheck,
    Effort,
    EntityType,
    EvidenceSpan,
    FindingStatus,
    FindingType,
    HealthLiveResponse,
    HealthReadyResponse,
    LLMProvidersResponse,
    LLMRequest,
    LLMResponse,
    LLMRunRecordSchema,
    LLMTaskType,
    NetworkTier,
    NotificationChannel,
    NotificationStatus,
    ProviderLookupStatus,
    PwnedPasswordRequest,
    PwnedPasswordResponse,
    Role,
    Severity,
    SharedSettings,
    SourceType,
    StealerExposure,
    SystemStatusResponse,
    UserRole,
    WatchlistItemSchema,
    WatchType,
)
from sentinelforge_shared.schemas import DETERMINISTIC_SEED, SchemaStatusResponse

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


# ---------------------------------------------------------------- domain enums


@pytest.mark.parametrize(
    ("enum", "values"),
    [
        (EntityType, ["email", "domain", "username", "phone", "ip", "hash", "keyword"]),
        (FindingType, ["breach_exposure", "darkweb_mention", "paste_leak", "stealer_log"]),
        (Severity, ["info", "low", "medium", "high", "critical"]),
        (FindingStatus, ["open", "triaged", "resolved", "false_positive"]),
        (WatchType, ["domain", "email", "keyword", "ip"]),
        (AlertRuleType, ["keyword", "source", "risk_threshold", "new_finding"]),
        (NotificationChannel, ["email", "webhook", "slack", "teams"]),
        (NotificationStatus, ["pending", "sent", "failed", "suppressed"]),
        (CrawlJobStatus, ["queued", "running", "succeeded", "failed", "cancelled"]),
        (UserRole, ["admin", "analyst", "viewer"]),
    ],
)
def test_domain_enum_values(enum: type[StrEnum], values: list[str]) -> None:
    assert [member.value for member in enum] == values
    assert enum(values[0]) == values[0]
    with pytest.raises(ValueError, match="is not a valid"):
        enum("not-a-member")


@pytest.mark.parametrize(
    ("enum", "definition"),
    [
        (SourceType, "SourceType"),
        (NetworkTier, "NetworkTier"),
        (CandidateStatus, "CandidateStatus"),
    ],
)
def test_registry_enums_match_json_schema(enum: type[StrEnum], definition: str) -> None:
    path = Path(__file__).resolve().parent.parent / "schemas" / "source_registry.schema.json"
    schema = json.loads(path.read_text(encoding="utf-8"))
    assert [member.value for member in enum] == schema["$defs"][definition]["enum"]


def test_severity_rank_follows_declaration_not_alphabet() -> None:
    assert [s.rank for s in Severity] == [0, 1, 2, 3, 4]
    assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.INFO.rank
    assert Severity("critical") < Severity("high")  # plain str ordering is alphabetical


def test_crawl_job_terminal_states() -> None:
    terminal = {s.value for s in CrawlJobStatus if s.is_terminal}
    assert terminal == {"succeeded", "failed", "cancelled"}


# ---------------------------------------------------------------- domain records

NOW = datetime(2026, 11, 1, tzinfo=UTC)


def _breach_event(**overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "id": "be-1",
        "source_provider": "hibp",
        "external_key": "acme-widgets-2026",
        "name": "AcmeWidgets",
        "title": "Acme Widgets",
        "domain": "acme-widgets.example.com",
        "breach_date": "2026-09-30",
        "added_date": "2026-10-01T00:00:00Z",
        "pwn_count": 3,
        "data_classes": ["Email addresses", "Passwords"],
        "is_verified": True,
        "is_sensitive": False,
        "raw_document_id": None,
    }
    record.update(overrides)
    return record


def test_breach_event_summary_round_trip() -> None:
    event = BreachEventSummary.model_validate(_breach_event(domain=" Acme-Widgets.Example.COM "))
    assert event.domain == "acme-widgets.example.com"
    assert event.breach_date == date(2026, 9, 30)
    assert BreachEventSummary.model_validate_json(event.model_dump_json()) == event


def test_breach_event_summary_defaults_and_blank_domain() -> None:
    event = BreachEventSummary(
        id="be-2",
        source_provider="hibp",  # type: ignore[arg-type]
        external_key="n-key",
        name="n",
        title="t",
        domain="",
        added_date=NOW,
    )
    assert event.domain is None
    assert event.breach_date is None
    assert event.raw_document_id is None
    assert (event.pwn_count, event.data_classes) == (0, [])
    assert (event.is_verified, event.is_sensitive) == (False, False)


@pytest.mark.parametrize(
    ("overrides", "fragment"),
    [
        ({"pwn_count": -1}, "pwn_count"),
        ({"data_classes": ["Passwords", "Passwords"]}, "duplicates"),
        ({"data_classes": [" "]}, "blank entries"),
        ({"breach_date": "yesterday"}, "breach_date"),
        ({"source_provider": "unknown"}, "source_provider"),
        ({"external_key": ""}, "external_key"),
        ({"name": ""}, "name"),
        ({"unexpected": 1}, "Extra inputs are not permitted"),
    ],
)
def test_breach_event_summary_rejects_invalid(overrides: dict[str, Any], fragment: str) -> None:
    with pytest.raises(ValidationError, match=fragment):
        BreachEventSummary.model_validate(_breach_event(**overrides))


@pytest.mark.parametrize(
    ("watch_type", "raw", "expected_value", "expected_norm"),
    [
        (
            "email",
            "  Alice.Tester@Example.COM ",
            "Alice.Tester@Example.COM",
            "alice.tester@example.com",
        ),
        ("domain", "Example.ORG", "Example.ORG", "example.org"),
        ("ip", " 2001:DB8:0:0::1 ", "2001:DB8:0:0::1", "2001:db8::1"),
        ("ip", "192.0.2.17", "192.0.2.17", "192.0.2.17"),
        ("keyword", "Acme Widgets", "Acme Widgets", "acme widgets"),
    ],
)
def test_watchlist_item_normalizes_value(
    watch_type: str, raw: str, expected_value: str, expected_norm: str
) -> None:
    item = WatchlistItemSchema.model_validate(
        {"id": "w-1", "watch_type": watch_type, "value": raw, "created_at": NOW}
    )
    assert item.value == expected_value
    assert item.normalized_value == expected_norm
    assert item.watch_type is WatchType(watch_type)
    assert item.enabled is True
    assert item.description is None
    assert item.created_by is None


@pytest.mark.parametrize(
    ("watch_type", "value", "fragment"),
    [
        ("email", "alice@localhost", "must name a domain"),
        ("email", "a@b@example.com", "exactly one @"),
        ("email", "a b@example.com", "whitespace"),
        ("domain", "alice@example.com", "must not contain @"),
        ("keyword", "   ", "must not be blank"),
        ("ip", "192.0.2.256", "IPv4 or IPv6"),
        ("phone", "+1-555-0100", "watch_type"),
        ("username", "alice_t", "watch_type"),
    ],
)
def test_watchlist_item_rejects_invalid(watch_type: str, value: str, fragment: str) -> None:
    with pytest.raises(ValidationError, match=fragment):
        WatchlistItemSchema.model_validate(
            {"id": "w-1", "watch_type": watch_type, "value": value, "created_at": NOW}
        )


def test_watchlist_item_requires_aware_timestamp_and_stays_frozen() -> None:
    with pytest.raises(ValidationError, match="timezone"):
        WatchlistItemSchema.model_validate(
            {"id": "w", "watch_type": "keyword", "value": "x", "created_at": "2026-11-01T00:00:00"}
        )
    item = WatchlistItemSchema(id="w", watch_type=WatchType.KEYWORD, value="x", created_at=NOW)
    with pytest.raises(ValidationError, match="frozen"):
        item.value = "y"  # type: ignore[misc]


def test_audit_log_entry() -> None:
    entry = AuditLogEntrySchema.model_validate(
        {
            "id": "a-1",
            "actor_user_id": "u-1",
            "actor_type": "user",
            "action": "watchlist.create",
            "resource_type": "watchlist_item",
            "resource_id": "w-1",
            "details_json": {"value": "example.org"},
            "request_id": "req-1",
            "created_at": NOW,
        }
    )
    assert AuditLogEntrySchema.model_validate_json(entry.model_dump_json()) == entry

    system = AuditLogEntrySchema.model_validate(
        {
            "id": "a-2",
            "actor_type": "system",
            "action": "seed.run",
            "resource_type": "system",
            "resource_id": "seed",
            "created_at": NOW,
        }
    )
    assert (system.actor_user_id, system.request_id, system.details_json) == (None, None, {})
    base = {"id": "a-3", "resource_type": "y", "resource_id": "r-1", "created_at": NOW}
    with pytest.raises(ValidationError, match="actor_type"):
        AuditLogEntrySchema.model_validate({**base, "action": "x.y", "actor_type": "root"})
    with pytest.raises(ValidationError, match="actor_user_id"):
        AuditLogEntrySchema.model_validate({**base, "action": "x.y", "actor_type": "user"})
    with pytest.raises(ValidationError, match="action"):
        AuditLogEntrySchema.model_validate({**base, "action": "seed"})


def _llm_run(**overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "id": "r-1",
        "task_type": "extraction",
        "role": "corpus_analyst",
        "provider": "nvidia",
        "model": "test-model-a",
        "effort": "high",
        "prompt_sha256": SHA_A,
        "response_sha256": SHA_A,
        "prompt_tokens": 10,
        "completion_tokens": 5,
        "estimated_cost_usd": 0.001,
        "latency_ms": 12.5,
        "attempts": 1,
        "fallback_depth": 0,
        "status": "succeeded",
        "error_detail": None,
        "created_at": "2026-11-01T00:00:00Z",
    }
    record.update(overrides)
    return record


def test_llm_run_record_round_trip() -> None:
    run = LLMRunRecordSchema.model_validate(_llm_run())
    assert (run.task_type, run.role, run.provider) == ("extraction", "corpus_analyst", "nvidia")
    assert LLMRunRecordSchema.model_validate_json(run.model_dump_json()) == run
    failed = LLMRunRecordSchema.model_validate(
        _llm_run(status="failed", response_sha256=None, error_detail="timeout")
    )
    assert failed.error_detail == "timeout"
    budget = LLMRunRecordSchema.model_validate(
        _llm_run(
            status="budget_exceeded",
            attempts=0,
            response_sha256=None,
            error_detail="cap reached",
        )
    )
    assert budget.attempts == 0


@pytest.mark.parametrize(
    ("overrides", "fragment"),
    [
        ({"error_detail": "boom"}, "must not carry an error_detail"),
        ({"status": "failed", "response_sha256": None}, "must carry error_detail"),
        (
            {"status": "failed", "response_sha256": None, "error_detail": "  "},
            "must carry error_detail",
        ),
        ({"status": "budget_exceeded", "attempts": 1, "error_detail": "cap"}, "attempts == 0"),
        ({"provider": "openai"}, "provider"),
        ({"prompt_sha256": "A" * 64}, "prompt_sha256"),
        ({"attempts": 0}, "attempts >= 1"),
        ({"estimated_cost_usd": -0.01}, "estimated_cost_usd"),
        ({"created_at": "2026-11-01T00:00:00"}, "timezone"),
        ({"prompt": "secret text"}, "Extra inputs are not permitted"),
    ],
)
def test_llm_run_record_rejects_invalid(overrides: dict[str, Any], fragment: str) -> None:
    with pytest.raises(ValidationError, match=fragment):
        LLMRunRecordSchema.model_validate(_llm_run(**overrides))


def test_llm_run_record_from_response() -> None:
    response = LLMResponse(
        provider="gemini",
        model="test-model-c",
        content="{}",
        prompt_tokens=7,
        completion_tokens=3,
        estimated_cost_usd=0.5,
        latency_ms=40.0,
        attempts=2,
        role=Role.REVIEWER,
        effort=Effort.LOW,
        prompt_sha256=SHA_A,
        fallback_depth=1,
    )
    run = LLMRunRecordSchema.from_response(
        record_id="r-9",
        task_type=LLMTaskType.REVIEW,
        response=response,
        response_sha256=SHA_A,
        created_at=NOW,
    )
    assert run.model_dump() == {
        "id": "r-9",
        "task_type": "review",
        "role": "reviewer",
        "provider": "gemini",
        "model": "test-model-c",
        "effort": "low",
        "prompt_sha256": SHA_A,
        "response_sha256": SHA_A,
        "prompt_tokens": 7,
        "completion_tokens": 3,
        "estimated_cost_usd": 0.5,
        "latency_ms": 40.0,
        "attempts": 2,
        "fallback_depth": 1,
        "status": "succeeded",
        "error_detail": None,
        "created_at": NOW,
    }


# ---------------------------------------------------------------- MinIO buckets


def test_minio_buckets_defaults() -> None:
    settings = SharedSettings(_env_file=None)
    assert settings.minio_buckets == (
        "sentinelforge-evidence",
        "sentinelforge-warc",
        "sentinelforge-screenshots",
        "sentinelforge-reports",
    )


def test_minio_buckets_follow_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MINIO_BUCKET_WARC", "custom-warc")
    monkeypatch.setenv("MINIO_BUCKET_REPORTS", "custom-reports")
    settings = SharedSettings(_env_file=None)
    assert settings.minio_buckets == (
        "sentinelforge-evidence",
        "custom-warc",
        "sentinelforge-screenshots",
        "custom-reports",
    )


def test_schema_status_response_round_trip_and_rejects_extra() -> None:
    status = SchemaStatusResponse(
        alembic_revision="0008",
        tables={"findings": 5, "users": 0},
        buckets=["sentinelforge-evidence"],
    )
    assert SchemaStatusResponse.model_validate_json(status.model_dump_json()) == status
    assert (
        SchemaStatusResponse(alembic_revision=None, tables={}, buckets=[]).alembic_revision is None
    )
    with pytest.raises(ValidationError, match="Extra inputs"):
        SchemaStatusResponse.model_validate(
            {"alembic_revision": None, "tables": {}, "buckets": [], "rows": []}
        )


# ---------------------------------------------------------------- breach ingestion (PR-04)


def test_breach_settings_defaults_env_and_secret_redaction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    defaults = SharedSettings(_env_file=None)
    assert defaults.hibp_api_key is None
    assert defaults.hibp_user_agent == "SentinelForge/0.1 (defensive-security-monitor)"
    assert defaults.hibp_rate_limit_seconds == 1.6
    assert defaults.breach_cache_ttl_seconds == 900
    assert defaults.breach_lookup_timeout_seconds == 12.0
    assert defaults.password_hmac_key is None
    assert defaults.corpus_import_allowed_roots == "/tmp/sentinelforge-imports"  # noqa: S108
    assert defaults.corpus_import_allowed_root_list == ["/tmp/sentinelforge-imports"]  # noqa: S108

    monkeypatch.setenv("HIBP_API_KEY", "  ")
    monkeypatch.setenv("PASSWORD_HMAC_KEY", "")
    blank_secrets = SharedSettings(_env_file=None)
    assert blank_secrets.hibp_api_key is None
    assert blank_secrets.password_hmac_key is None

    monkeypatch.setenv("HIBP_API_KEY", "hibp-DO-NOT-LEAK-777")
    monkeypatch.setenv("PASSWORD_HMAC_KEY", "hmac-DO-NOT-LEAK-888")
    monkeypatch.setenv("HIBP_RATE_LIMIT_SECONDS", "2.0")
    monkeypatch.setenv("BREACH_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("BREACH_LOOKUP_TIMEOUT_SECONDS", "15.5")
    monkeypatch.setenv("CORPUS_IMPORT_ALLOWED_ROOTS", "/data/imports, /tmp/sentinelforge-imports")
    configured = SharedSettings(_env_file=None)
    assert isinstance(configured.hibp_api_key, SecretStr)
    assert isinstance(configured.password_hmac_key, SecretStr)
    assert configured.hibp_rate_limit_seconds == 2.0
    assert configured.breach_cache_ttl_seconds == 300
    assert configured.breach_lookup_timeout_seconds == 15.5
    assert configured.corpus_import_allowed_root_list == [
        "/data/imports",
        "/tmp/sentinelforge-imports",  # noqa: S108
    ]
    for rendered in [
        repr(configured),
        str(configured),
        json.dumps(configured.model_dump(mode="json")),
        configured.model_dump_json(),
    ]:
        assert "DO-NOT-LEAK" not in rendered

    with pytest.raises(ValidationError):
        SharedSettings(_env_file=None, hibp_rate_limit_seconds=-0.1)
    with pytest.raises(ValidationError):
        SharedSettings(_env_file=None, breach_cache_ttl_seconds=-1)
    with pytest.raises(ValidationError):
        SharedSettings(_env_file=None, breach_lookup_timeout_seconds=0)


def test_breach_lookup_models_round_trip() -> None:
    req = BreachLookupRequest(
        query="alice@example.com",
        bypass_cache=True,
        persist=False,
        providers=[BreachSourceProvider.HIBP, BreachSourceProvider.HUDSONROCK],
    )
    assert BreachLookupRequest.model_validate_json(req.model_dump_json()) == req
    assert BreachLookupRequest(query="example.com").persist is True
    assert BreachLookupRequest(query="example.com").bypass_cache is False

    with pytest.raises(ValidationError):
        BreachLookupRequest(query="ab")
    with pytest.raises(ValidationError, match="Extra inputs"):
        BreachLookupRequest.model_validate({"query": "example.com", "extra": 1})

    hit = BreachHit(
        source_provider=BreachSourceProvider.XPOSEDORNOT,
        external_key="Acme2026",
        name="Acme2026",
        title="Acme Corp 2026",
        domain="acme.example.com",
        breach_date="2026-01-15",
        pwn_count=1200,
        data_classes=["Email addresses", "Passwords"],
        is_verified=True,
        industry="Technology",
        password_risk="plaintext",
        references=["https://example.com/advisory"],
    )
    stealer = StealerExposure(
        date_compromised="2026-02-01T12:00:00Z",
        operating_system="Windows 11",
        computer_name_redacted="WS-****42",
        total_corporate_services=3,
        total_user_services=14,
        antiviruses=["Windows Defender"],
    )
    status = ProviderLookupStatus(
        provider=BreachSourceProvider.HIBP,
        status="unconfigured",
        latency_ms=0.2,
    )
    response = BreachLookupResponse(
        query="alice@example.com",
        query_type="email",
        breached=True,
        breach_count=1,
        stealer_count=1,
        risk_score=88.5,
        risk_label="Critical",
        risk_breakdown={
            "breach_volume": 15.0,
            "stealer_exposure": 35.0,
            "sensitive_data_classes": 13.5,
            "plaintext_password_risk": 25.0,
        },
        exposed_data_classes=["Email addresses", "Passwords"],
        breaches=[hit],
        stealers=[stealer],
        providers=[status],
        persisted=True,
        checked_at=NOW,
    )
    assert BreachLookupResponse.model_validate_json(response.model_dump_json()) == response

    with pytest.raises(ValidationError):
        BreachLookupResponse.model_validate({**response.model_dump(), "risk_score": 100.1})
    with pytest.raises(ValidationError):
        BreachLookupResponse.model_validate({**response.model_dump(), "risk_label": "Severe"})
    with pytest.raises(ValidationError):
        ProviderLookupStatus.model_validate({"provider": "hibp", "status": "unknown_state"})


def test_breach_list_response_round_trip() -> None:
    event = BreachEventSummary.model_validate(_breach_event())
    listing = BreachListResponse(total=1, items=[event])
    assert BreachListResponse.model_validate_json(listing.model_dump_json()) == listing
    with pytest.raises(ValidationError):
        BreachListResponse(total=-1, items=[])


def test_pwned_password_models_validation_and_redaction() -> None:
    by_hash = PwnedPasswordRequest(sha1_prefix="21bd1", sha1_suffix="2" * 35)
    assert by_hash.sha1_prefix == "21bd1"

    by_password = PwnedPasswordRequest(password=SecretStr("pwned-DO-NOT-LEAK-999"))
    for rendered in [repr(by_password), str(by_password), by_password.model_dump_json()]:
        assert "DO-NOT-LEAK" not in rendered

    with pytest.raises(ValidationError, match="either sha1_prefix"):
        PwnedPasswordRequest()
    with pytest.raises(ValidationError, match="either sha1_prefix"):
        PwnedPasswordRequest(password=SecretStr(""))
    with pytest.raises(ValidationError, match="provided together"):
        PwnedPasswordRequest(sha1_prefix="21BD1")
    with pytest.raises(ValidationError, match="provided together"):
        PwnedPasswordRequest(sha1_suffix="A" * 35)
    with pytest.raises(ValidationError):
        PwnedPasswordRequest(sha1_prefix="21BD", sha1_suffix="A" * 35)
    with pytest.raises(ValidationError):
        PwnedPasswordRequest(sha1_prefix="ZZZZZ", sha1_suffix="A" * 35)

    resp = PwnedPasswordResponse(pwned=True, count=42, checked_prefix="21BD1")
    assert PwnedPasswordResponse.model_validate_json(resp.model_dump_json()) == resp
    with pytest.raises(ValidationError):
        PwnedPasswordResponse(pwned=False, count=0, checked_prefix="21bd1")
    with pytest.raises(ValidationError):
        PwnedPasswordResponse(pwned=False, count=-1, checked_prefix="21BD1")


def test_corpus_import_models_round_trip() -> None:
    req = CorpusImportRequest(
        file_path="/data/imports/acme.csv",
        source_name="Acme IR Export",
    )
    assert req.format_hint == "auto"
    assert req.use_llm_column_inference is True
    assert req.dry_run is False
    assert CorpusImportRequest.model_validate_json(req.model_dump_json()) == req

    with pytest.raises(ValidationError):
        CorpusImportRequest(file_path="", source_name="Acme")
    with pytest.raises(ValidationError):
        CorpusImportRequest(file_path="/data/a.csv", source_name="Acme", format_hint="xml")  # type: ignore[arg-type]

    resp = CorpusImportResponse(
        source_name="Acme IR Export",
        detected_format="csv",
        rows_processed=100,
        entities_upserted=95,
        breach_accounts_upserted=90,
        findings_created=12,
        llm_assisted=True,
        dry_run=False,
    )
    assert CorpusImportResponse.model_validate_json(resp.model_dump_json()) == resp
    with pytest.raises(ValidationError):
        CorpusImportResponse(
            source_name="Acme",
            detected_format="csv",
            rows_processed=-1,
            entities_upserted=0,
            breach_accounts_upserted=0,
            findings_created=0,
        )


# ---------------------------------------------------------------- source discovery


def test_scout_settings_defaults_env_and_bounds(monkeypatch: pytest.MonkeyPatch) -> None:
    defaults = SharedSettings(_env_file=None)
    assert defaults.scout_max_candidates_per_run == 50
    assert defaults.scout_max_query_results == 50
    assert defaults.scout_link_graph_max_depth == 2
    assert defaults.scout_link_graph_max_pages_per_seed == 20
    assert defaults.scout_freshness_half_life_days == 14

    monkeypatch.setenv("SCOUT_MAX_CANDIDATES_PER_RUN", "200")
    monkeypatch.setenv("SCOUT_LINK_GRAPH_MAX_DEPTH", "1")
    monkeypatch.setenv("SCOUT_FRESHNESS_HALF_LIFE_DAYS", "7")
    configured = SharedSettings(_env_file=None)
    assert configured.scout_max_candidates_per_run == 200
    assert configured.scout_link_graph_max_depth == 1
    assert configured.scout_freshness_half_life_days == 7

    for field, value in [
        ("scout_max_candidates_per_run", 0),
        ("scout_max_candidates_per_run", 201),
        ("scout_max_query_results", 201),
        ("scout_link_graph_max_depth", 0),
        ("scout_link_graph_max_depth", 3),
        ("scout_link_graph_max_pages_per_seed", 101),
        ("scout_freshness_half_life_days", 0),
        ("scout_freshness_half_life_days", 366),
    ]:
        with pytest.raises(ValidationError):
            SharedSettings(_env_file=None, **{field: value})


# ---------------------------------------------------------------- document parsing


def test_parser_settings_defaults_env_and_bounds(monkeypatch: pytest.MonkeyPatch) -> None:
    defaults = SharedSettings(_env_file=None)
    assert defaults.parser_chunk_max_chars == 12_000
    assert defaults.parser_chunk_overlap_chars == 500
    assert defaults.parser_max_chunks_per_doc == 32
    assert defaults.parser_min_confidence == 0.25

    monkeypatch.setenv("PARSER_CHUNK_MAX_CHARS", "2000")
    monkeypatch.setenv("PARSER_CHUNK_OVERLAP_CHARS", "0")
    monkeypatch.setenv("PARSER_MAX_CHUNKS_PER_DOC", "200")
    monkeypatch.setenv("PARSER_MIN_CONFIDENCE", "0.9")
    configured = SharedSettings(_env_file=None)
    assert configured.parser_chunk_max_chars == 2000
    assert configured.parser_chunk_overlap_chars == 0
    assert configured.parser_max_chunks_per_doc == 200
    assert configured.parser_min_confidence == 0.9

    for field, value in [
        ("parser_chunk_max_chars", 499),
        ("parser_chunk_max_chars", 100_001),
        ("parser_chunk_overlap_chars", -1),
        ("parser_chunk_overlap_chars", 5_001),
        ("parser_max_chunks_per_doc", 0),
        ("parser_max_chunks_per_doc", 201),
        ("parser_min_confidence", -0.01),
        ("parser_min_confidence", 1.01),
    ]:
        with pytest.raises(ValidationError):
            SharedSettings(_env_file=None, **{field: value})


def test_parser_settings_reject_overlap_not_below_chunk_size() -> None:
    assert (
        SharedSettings(
            _env_file=None, parser_chunk_max_chars=1000, parser_chunk_overlap_chars=999
        ).parser_chunk_overlap_chars
        == 999
    )
    for overlap in (1000, 5000):
        with pytest.raises(ValidationError, match="PARSER_CHUNK_OVERLAP_CHARS"):
            SharedSettings(
                _env_file=None, parser_chunk_max_chars=1000, parser_chunk_overlap_chars=overlap
            )
