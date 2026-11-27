from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from conftest import FakeProbes, build_settings
from fastapi.testclient import TestClient
from sentinelforge_shared.config import SharedSettings
from sentinelforge_shared.schemas import (
    BreachEventSummary,
    BreachListResponse,
    BreachLookupRequest,
    BreachLookupResponse,
    BreachSourceProvider,
    PwnedPasswordResponse,
)

from sentinelforge_api.breaches.providers import (
    HIBPClient,
    MinIntervalLimiter,
    PwnedPasswordsClient,
    build_providers,
    hit_evidence,
)
from sentinelforge_api.breaches.service import (
    BreachLookupService,
    DatabaseUnavailableError,
    cache_key,
    canonical_json,
    evidence_document,
    evidence_span,
    parse_breach_date,
)
from sentinelforge_api.main import UnsafeConfigurationError, check_production_safety, create_app

HIBP_KEY = "DO-NOT-LEAK-Hb7QpZ3xLm9Kv2Rt"
HMAC_KEY = "DO-NOT-LEAK-Hm2Kc8Vz5Qw1Nb4R"
PASSWORD = "DO-NOT-LEAK-Tr0ub4dor&3"
EMAIL = "alice@example.com"


class MemoryCache:
    def __init__(self) -> None:
        self.data: dict[str, str] = {}
        self.ttls: dict[str, int] = {}

    async def get(self, key: str) -> str | None:
        return self.data.get(key)

    async def set(self, key: str, value: str, ttl_seconds: int) -> None:
        self.data[key] = value
        self.ttls[key] = ttl_seconds

    async def aclose(self) -> None:
        return None


def upstream(request: httpx.Request) -> httpx.Response:
    host = request.url.host
    if host == "haveibeenpwned.com":
        return httpx.Response(
            200,
            json=[
                {
                    "Name": "Adobe",
                    "Title": "Adobe",
                    "Domain": "adobe.com",
                    "BreachDate": "2013-10-04",
                    "AddedDate": "2013-12-04T00:00:00Z",
                    "PwnCount": 152445165,
                    "Description": "Adobe breach.",
                    "DataClasses": ["Email addresses", "Passwords"],
                    "IsVerified": True,
                    "IsSensitive": False,
                }
            ],
        )
    if host == "api.xposedornot.com":
        return httpx.Response(
            200,
            json={
                "ExposedBreaches": {
                    "breaches_details": [
                        {
                            "breach": "Adobe",
                            "details": "Adobe breach of 2013.",
                            "domain": "adobe.com",
                            "industry": "Information Technology",
                            "password_risk": "hardtocrack",
                            "references": "",
                            "verified": "Yes",
                            "xposed_data": "Email addresses;Password hints",
                            "xposed_date": "2013",
                            "xposed_records": 152445165,
                            "added": "2021-03-12T05:31:23+00:00",
                        }
                    ]
                },
                "PastesSummary": {"cnt": 0},
            },
        )
    if host == "leakcheck.io":
        return httpx.Response(
            200,
            json={
                "success": True,
                "found": 1,
                "fields": ["username", "phone"],
                "sources": [{"name": "Canva.com", "date": "2019-05"}],
            },
        )
    if host == "cavalier.hudsonrock.com":
        return httpx.Response(
            200,
            json={
                "message": "infected",
                "stealers": [
                    {
                        "total_corporate_services": 1,
                        "total_user_services": 5,
                        "date_compromised": "2023-02-11T09:17:00.000Z",
                        "computer_name": "ALICE-WORKSTATION-01",
                        "operating_system": "Windows 10",
                        "antiviruses": [],
                        "top_passwords": ["DO-NOT-LEAK-stealer-pw"],
                    }
                ],
            },
        )
    if host == "api.pwnedpasswords.com":
        digest = hashlib.sha1(PASSWORD.encode()).hexdigest().upper()  # noqa: S324
        return httpx.Response(200, text=f"{digest[5:]}:3730471\r\n{'0' * 35}:0\r\n")
    raise AssertionError(f"unexpected host {host}")


def make_service(
    settings: SharedSettings,
    *,
    calls: list[httpx.Request] | None = None,
    cache: MemoryCache | None = None,
    session_factory: Any = None,
) -> BreachLookupService:
    def record(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(request)
        return upstream(request)

    client = httpx.AsyncClient(transport=httpx.MockTransport(record))
    providers = build_providers(settings, client)
    providers[BreachSourceProvider.HIBP] = HIBPClient(
        settings, client, limiter=MinIntervalLimiter(0.0)
    )
    return BreachLookupService(
        settings,
        providers=providers,
        pwned_passwords=PwnedPasswordsClient(settings, client),
        cache=cache,
        session_factory=session_factory,
        http_client=client,
    )


@pytest.fixture
def settings() -> SharedSettings:
    return build_settings(hibp_api_key=HIBP_KEY, password_hmac_key=HMAC_KEY)


@pytest.fixture
def api(settings: SharedSettings) -> Iterator[tuple[TestClient, list[httpx.Request], MemoryCache]]:
    calls: list[httpx.Request] = []
    cache = MemoryCache()
    app = create_app(
        settings,
        probes=FakeProbes(),
        breach_service=make_service(settings, calls=calls, cache=cache),
    )
    with TestClient(app) as client:
        yield client, calls, cache


# ---------------------------------------------------------------- /api/v1/breaches/lookup


def test_breaches_lookup_fans_out_merges_and_scores(
    api: tuple[TestClient, list[httpx.Request], MemoryCache],
) -> None:
    client, calls, _ = api

    response = client.post("/api/v1/breaches/lookup", json={"query": "  Alice@Example.COM "})

    assert response.status_code == 200
    body = BreachLookupResponse.model_validate(response.json())
    assert (body.query, body.query_type) == (EMAIL, "email")
    assert {r.url.host for r in calls} == {
        "haveibeenpwned.com",
        "api.xposedornot.com",
        "leakcheck.io",
        "cavalier.hudsonrock.com",
    }
    assert {(s.provider.value, s.status) for s in body.providers} == {
        ("xposedornot", "ok"),
        ("leakcheck", "ok"),
        ("hudsonrock", "ok"),
        ("hibp", "ok"),
    }
    # Adobe from HIBP and XposedOrNot is one breach seen twice, plus Canva.
    assert body.breach_count == 2
    assert body.stealer_count == 1
    assert body.breached is True
    keys = sorted((h.source_provider.value, h.external_key) for h in body.breaches)
    assert [k for k in keys if k[0] != "hudsonrock"] == [
        ("hibp", "Adobe"),
        ("leakcheck", "Canva.com"),
        ("xposedornot", "Adobe"),
    ]
    assert [k[1][:8] for k in keys if k[0] == "hudsonrock"] == ["stealer:"]
    assert body.exposed_data_classes == [
        "Device information",
        "Email addresses",
        "Password hints",
        "Passwords",
        "Phone numbers",
        "Usernames",
    ]
    # 2 breaches (20) + 1 stealer (35) + data classes 12 + 4 + 4 + 1.5 * 3 (24.5).
    assert body.risk_breakdown == {
        "breach_volume": 20.0,
        "stealer_exposure": 35.0,
        "sensitive_data_classes": 24.5,
        "plaintext_password_risk": 0.0,
    }
    assert (body.risk_score, body.risk_label) == (79.5, "Critical")
    assert body.persisted is False
    assert body.stealers[0].computer_name_redacted == "ALICE-WORKST***"


def test_breaches_lookup_never_leaks_the_hibp_key_or_stealer_passwords(
    api: tuple[TestClient, list[httpx.Request], MemoryCache],
) -> None:
    client, _, cache = api

    response = client.post("/api/v1/breaches/lookup", json={"query": EMAIL})

    text = response.text + json.dumps(cache.data)
    assert HIBP_KEY not in text
    assert "DO-NOT-LEAK-stealer-pw" not in text
    assert "ALICE-WORKSTATION-01" not in text


def test_breaches_lookup_caches_per_provider_under_hashed_keys(
    api: tuple[TestClient, list[httpx.Request], MemoryCache],
) -> None:
    client, calls, cache = api

    client.post("/api/v1/breaches/lookup", json={"query": EMAIL})
    first = len(calls)
    second = client.post("/api/v1/breaches/lookup", json={"query": EMAIL}).json()

    digest = hashlib.sha256(EMAIL.encode()).hexdigest()
    assert set(cache.data) == {
        f"sf:breach:v1:{p}:email:{digest}"
        for p in ("hibp", "xposedornot", "leakcheck", "hudsonrock")
    }
    assert all(EMAIL not in key for key in cache.data)
    assert set(cache.ttls.values()) == {900}
    assert len(calls) == first
    assert all(status["cached"] for status in second["providers"])

    client.post("/api/v1/breaches/lookup", json={"query": EMAIL, "bypass_cache": True})
    assert len(calls) == 2 * first


def test_breaches_lookup_honours_the_requested_providers_and_skips_domains(
    api: tuple[TestClient, list[httpx.Request], MemoryCache],
) -> None:
    client, calls, _ = api

    response = client.post(
        "/api/v1/breaches/lookup",
        json={"query": "Example.com", "providers": ["hibp", "hudsonrock"], "persist": False},
    )

    body = response.json()
    assert (body["query"], body["query_type"]) == ("example.com", "domain")
    assert [(s["provider"], s["status"]) for s in body["providers"]] == [
        ("hibp", "skipped"),
        ("hudsonrock", "ok"),
    ]
    assert [r.url.path for r in calls] == ["/api/json/v2/osint-tools/search-by-domain"]


def test_breaches_lookup_reports_hibp_unconfigured_without_a_request() -> None:
    settings = build_settings()
    calls: list[httpx.Request] = []
    app = create_app(
        settings, probes=FakeProbes(), breach_service=make_service(settings, calls=calls)
    )
    with TestClient(app) as client:
        body = client.post(
            "/api/v1/breaches/lookup", json={"query": EMAIL, "providers": ["hibp"]}
        ).json()
    assert body["providers"][0]["status"] == "unconfigured"
    assert body["breached"] is False
    assert (body["risk_score"], body["risk_label"]) == (0.0, "None")
    assert calls == []


@pytest.mark.parametrize(
    "payload",
    [
        {"query": "ab"},
        {"query": "not a domain"},
        {"query": "alice@@example.com"},
        {"query": "alice@example.com\r\nX-Injected: 1"},
        {"query": EMAIL, "providers": ["nope"]},
        {"query": EMAIL, "unexpected": True},
    ],
)
def test_breaches_lookup_rejects_invalid_queries_with_422(
    api: tuple[TestClient, list[httpx.Request], MemoryCache], payload: dict[str, Any]
) -> None:
    client, calls, _ = api

    response = client.post("/api/v1/breaches/lookup", json=payload)

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"
    assert "X-Injected" not in response.text
    assert calls == []


def test_breaches_lookup_answers_with_persisted_false_when_the_database_fails(
    settings: SharedSettings,
) -> None:
    class BrokenSession:
        async def __aenter__(self) -> BrokenSession:
            raise ConnectionRefusedError(f"postgres at {settings.database_url} refused")

        async def __aexit__(self, *exc: object) -> None:
            return None

    service = make_service(settings, session_factory=lambda: BrokenSession())
    app = create_app(settings, probes=FakeProbes(), breach_service=service)
    with TestClient(app) as client:
        response = client.post("/api/v1/breaches/lookup", json={"query": EMAIL})
    assert response.status_code == 200
    assert response.json()["persisted"] is False


# ---------------------------------------------------------------- /api/v1/breaches


class ListingService(BreachLookupService):
    def __init__(self, settings: SharedSettings, *, fail: bool = False) -> None:
        super().__init__(settings, providers={})
        self.fail = fail
        self.calls: list[dict[str, Any]] = []

    async def list_breaches(self, **kwargs: Any) -> BreachListResponse:
        self.calls.append(kwargs)
        if self.fail:
            raise DatabaseUnavailableError("database unavailable")
        item = BreachEventSummary(
            id=str(uuid.uuid4()),
            source_provider=BreachSourceProvider.HIBP,
            external_key="Adobe",
            name="Adobe",
            title="Adobe",
            domain="adobe.com",
            added_date=datetime(2013, 12, 4, tzinfo=UTC),
            pwn_count=152445165,
            data_classes=["Email addresses"],
        )
        return BreachListResponse(total=1, items=[item])


def test_breaches_list_passes_filters_and_returns_the_page(settings: SharedSettings) -> None:
    service = ListingService(settings)
    with TestClient(create_app(settings, probes=FakeProbes(), breach_service=service)) as client:
        response = client.get(
            "/api/v1/breaches",
            params={"limit": 10, "offset": 5, "provider": "hibp", "query": "adobe"},
        )
    assert response.status_code == 200
    body = BreachListResponse.model_validate(response.json())
    assert (body.total, body.items[0].external_key) == (1, "Adobe")
    assert service.calls == [
        {"limit": 10, "offset": 5, "provider": BreachSourceProvider.HIBP, "query": "adobe"}
    ]


@pytest.mark.parametrize(
    "params", [{"limit": 0}, {"limit": 201}, {"offset": -1}, {"provider": "x"}]
)
def test_breaches_list_rejects_bad_paging_with_422(
    settings: SharedSettings, params: dict[str, Any]
) -> None:
    with TestClient(
        create_app(settings, probes=FakeProbes(), breach_service=ListingService(settings))
    ) as client:
        assert client.get("/api/v1/breaches", params=params).status_code == 422


def test_breaches_list_answers_503_without_a_database(settings: SharedSettings) -> None:
    service = ListingService(settings, fail=True)
    with TestClient(create_app(settings, probes=FakeProbes(), breach_service=service)) as client:
        response = client.get("/api/v1/breaches")
    assert response.status_code == 503
    assert response.json()["error"]["message"] == "database unavailable"


# ---------------------------------------------------------------- /api/v1/breaches/pwned-password


def test_breaches_pwned_password_checks_a_password_by_prefix_only(
    api: tuple[TestClient, list[httpx.Request], MemoryCache],
) -> None:
    client, calls, _ = api
    digest = hashlib.sha1(PASSWORD.encode()).hexdigest().upper()  # noqa: S324

    response = client.post("/api/v1/breaches/pwned-password", json={"password": PASSWORD})

    assert response.status_code == 200
    assert PwnedPasswordResponse.model_validate(response.json()).model_dump() == {
        "pwned": True,
        "count": 3730471,
        "checked_prefix": digest[:5],
    }
    assert [str(r.url) for r in calls] == [f"https://api.pwnedpasswords.com/range/{digest[:5]}"]
    assert PASSWORD not in response.text


def test_breaches_pwned_password_accepts_a_hash_split(
    api: tuple[TestClient, list[httpx.Request], MemoryCache],
) -> None:
    client, _, _ = api
    digest = hashlib.sha1(PASSWORD.encode()).hexdigest()  # noqa: S324

    response = client.post(
        "/api/v1/breaches/pwned-password",
        json={"sha1_prefix": digest[:5], "sha1_suffix": digest[5:]},
    )

    assert response.json()["count"] == 3730471


def test_breaches_pwned_password_range_takes_prefix_only(
    api: tuple[TestClient, list[httpx.Request], MemoryCache],
) -> None:
    client, calls, _ = api
    digest = hashlib.sha1(PASSWORD.encode()).hexdigest().upper()  # noqa: S324

    response = client.get(f"/api/v1/breaches/pwned-password/range/{digest[:5]}")

    assert response.status_code == 200
    body = response.json()
    assert body["checked_prefix"] == digest[:5]
    assert body["suffix_counts"][digest[5:]] == 3730471
    assert [str(r.url) for r in calls] == [f"https://api.pwnedpasswords.com/range/{digest[:5]}"]
    assert client.get("/api/v1/breaches/pwned-password/range/ZZZZZ").status_code == 422


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"sha1_prefix": "ABCDE"},
        {"sha1_prefix": "XYZ12", "sha1_suffix": "0" * 35},
        {"password": ""},
        {"sha1_prefix": "ABCDE", "password": PASSWORD},
    ],
)
def test_breaches_pwned_password_rejects_invalid_input_without_echoing_it(
    api: tuple[TestClient, list[httpx.Request], MemoryCache], payload: dict[str, Any]
) -> None:
    client, calls, _ = api

    response = client.post("/api/v1/breaches/pwned-password", json=payload)

    assert response.status_code == 422
    assert PASSWORD not in response.text
    assert calls == []


def test_breaches_pwned_password_maps_an_upstream_timeout_to_504(settings: SharedSettings) -> None:
    def timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    client = httpx.AsyncClient(transport=httpx.MockTransport(timeout))
    service = BreachLookupService(
        settings, providers={}, pwned_passwords=PwnedPasswordsClient(settings, client)
    )
    with TestClient(create_app(settings, probes=FakeProbes(), breach_service=service)) as api:
        response = api.post("/api/v1/breaches/pwned-password", json={"password": PASSWORD})
    assert response.status_code == 504


# ---------------------------------------------------------------- /api/v1/corpus/import


def test_corpus_import_rejects_a_path_outside_the_allowed_roots_with_400(
    settings: SharedSettings, tmp_path: Any
) -> None:
    allowed = tmp_path / "imports"
    allowed.mkdir()
    outside = tmp_path / "secret.csv"
    outside.write_text("email,password\nbob@example.com,x\n", encoding="utf-8")
    scoped = settings.model_copy(update={"corpus_import_allowed_roots": str(allowed)})
    service = BreachLookupService(scoped, providers={})
    with TestClient(create_app(scoped, probes=FakeProbes(), breach_service=service)) as client:
        response = client.post(
            "/api/v1/corpus/import",
            json={"file_path": str(allowed / ".." / "secret.csv"), "source_name": "test"},
        )
    assert response.status_code == 400
    assert response.json()["error"]["message"] == "file_path is outside the allowed roots"


def test_corpus_import_dry_run_streams_csv_inside_allowed_root(
    settings: SharedSettings, tmp_path: Any
) -> None:
    allowed = tmp_path / "imports"
    allowed.mkdir()
    sample = allowed / "synthetic.csv"
    sample.write_text(
        "email,password,username\nalice@example.com,DO-NOT-LEAK-pw1,alice\nbob@example.org,DO-NOT-LEAK-pw2,bob\n",
        encoding="utf-8",
    )
    scoped = settings.model_copy(update={"corpus_import_allowed_roots": str(allowed)})
    service = BreachLookupService(scoped, providers={})
    with TestClient(create_app(scoped, probes=FakeProbes(), breach_service=service)) as client:
        response = client.post(
            "/api/v1/corpus/import",
            json={
                "file_path": str(sample),
                "source_name": "synthetic-ir-dump",
                "format_hint": "auto",
                "use_llm_column_inference": False,
                "dry_run": True,
            },
        )
    assert response.status_code == 200
    body = response.json()
    assert body == {
        "source_name": "synthetic-ir-dump",
        "detected_format": "csv",
        "rows_processed": 2,
        "entities_upserted": 0,
        "breach_accounts_upserted": 0,
        "findings_created": 0,
        "llm_assisted": False,
        "dry_run": True,
    }
    assert "DO-NOT-LEAK" not in response.text


# ---------------------------------------------------------------- evidence and production safety


async def test_breach_service_evidence_span_points_at_the_hit_inside_the_document(
    settings: SharedSettings,
) -> None:
    service = make_service(settings)
    response = await service.lookup(BreachLookupRequest(query=EMAIL, persist=False))
    result = await service.providers[BreachSourceProvider.LEAKCHECK].lookup("email", EMAIL)
    await service.aclose()

    text = evidence_document(BreachSourceProvider.LEAKCHECK, response, result)
    document_id = uuid.uuid4()
    span = evidence_span(text, document_id, result.breaches[0])

    excerpt = text[span["start_char"] : span["end_char"]]
    assert excerpt == canonical_json(hit_evidence(result.breaches[0]))
    assert span["excerpt_sha256"] == hashlib.sha256(excerpt.encode()).hexdigest()
    assert span["document_id"] == str(document_id)
    assert "checked_at" not in text


@pytest.mark.parametrize(
    ("raw", "parsed"),
    [("2013-10-04", "2013-10-04"), ("2020-05", "2020-05-01"), ("2026", "2026-01-01"), ("x", None)],
)
def test_breach_service_parse_breach_date(raw: str, parsed: str | None) -> None:
    value = parse_breach_date(raw)
    assert (value.isoformat() if value else None) == parsed


def test_breach_service_cache_key_hashes_the_query() -> None:
    key = cache_key(BreachSourceProvider.HIBP, "email", EMAIL)
    assert key == f"sf:breach:v1:hibp:email:{hashlib.sha256(EMAIL.encode()).hexdigest()}"


def test_check_production_safety_refuses_the_placeholder_password_hmac_key() -> None:
    with pytest.raises(UnsafeConfigurationError) as err:
        check_production_safety(
            build_settings(app_env="production", password_hmac_key="change-me-in-production")
        )
    assert "PASSWORD_HMAC_KEY" in str(err.value)
    assert "change-me-in-production" not in str(err.value)
