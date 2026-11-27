from __future__ import annotations

import hashlib
import itertools
import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest
import structlog.testing
from conftest import build_settings
from pydantic import SecretStr
from sentinelforge_shared.schemas import BreachSourceProvider, FindingType

from sentinelforge_api.breaches.providers import (
    HIBPClient,
    HudsonRockClient,
    LeakCheckPublicClient,
    MinIntervalLimiter,
    PwnedPasswordsClient,
    XposedOrNotClient,
    parse_range_response,
    redact_computer_name,
)

HIBP_KEY = "DO-NOT-LEAK-Hb7QpZ3xLm9Kv2Rt"
EMAIL = "alice+tag@example.com"

Handler = Callable[[httpx.Request], httpx.Response]


def client_for(handler: Handler, seen: list[httpx.Request] | None = None) -> httpx.AsyncClient:
    def record(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        return handler(request)

    return httpx.AsyncClient(transport=httpx.MockTransport(record))


def no_network(request: httpx.Request) -> httpx.Response:
    raise AssertionError(f"unexpected request to {request.url.host}")


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def hibp(handler: Handler, seen: list[httpx.Request], **settings: Any) -> HIBPClient:
    clock = FakeClock()
    values: dict[str, Any] = {"hibp_api_key": HIBP_KEY, "hibp_rate_limit_seconds": 0.0}
    values.update(settings)
    return HIBPClient(
        build_settings(**values),
        client_for(handler, seen),
        limiter=MinIntervalLimiter(
            values["hibp_rate_limit_seconds"], clock=clock, sleep=clock.sleep
        ),
    )


HIBP_ADOBE = {
    "Name": "Adobe",
    "Title": "Adobe",
    "Domain": "adobe.com",
    "BreachDate": "2013-10-04",
    "AddedDate": "2013-12-04T00:00:00Z",
    "PwnCount": 152445165,
    "Description": "In October 2013, 153 million Adobe accounts were breached.",
    "DataClasses": ["Email addresses", "Password hints", "Passwords", "Usernames"],
    "IsVerified": True,
    "IsSensitive": False,
}


# ---------------------------------------------------------------- HIBP


async def test_hibp_client_lookup_maps_breaches_and_sends_key_and_user_agent() -> None:
    seen: list[httpx.Request] = []
    client = hibp(lambda _: httpx.Response(200, json=[HIBP_ADOBE]), seen)

    result = await client.lookup("email", EMAIL)

    assert result.status.status == "ok"
    assert result.status.breach_count == 1
    assert len(seen) == 1
    request = seen[0]
    assert request.url.host == "haveibeenpwned.com"
    assert (
        request.url.raw_path
        == b"/api/v3/breachedaccount/alice%2Btag%40example.com?truncateResponse=false"
    )
    assert request.headers["hibp-api-key"] == HIBP_KEY
    assert request.headers["user-agent"] == "SentinelForge/0.1 (defensive-security-monitor)"
    hit = result.breaches[0]
    assert hit.model_dump(include={"external_key", "domain", "pwn_count", "is_verified"}) == {
        "external_key": "Adobe",
        "domain": "adobe.com",
        "pwn_count": 152445165,
        "is_verified": True,
    }
    assert hit.data_classes == ["Email addresses", "Password hints", "Passwords", "Usernames"]
    assert HIBP_KEY not in json.dumps(result.to_cache())


async def test_hibp_client_lookup_maps_404_to_not_found() -> None:
    result = await hibp(lambda _: httpx.Response(404), []).lookup("email", EMAIL)
    assert (result.status.status, result.status.breach_count, result.breaches) == (
        "not_found",
        0,
        [],
    )


async def test_hibp_client_lookup_maps_429_to_rate_limited_with_retry_after() -> None:
    result = await hibp(lambda _: httpx.Response(429, headers={"Retry-After": "7"}), []).lookup(
        "email", EMAIL
    )
    assert result.status.status == "rate_limited"
    assert result.status.detail == "rate limited; retry after 7s"


async def test_hibp_client_lookup_reports_a_rejected_key_without_echoing_it() -> None:
    result = await hibp(lambda _: httpx.Response(401, text=HIBP_KEY), []).lookup("email", EMAIL)
    assert result.status.status == "error"
    assert result.status.detail == "HIBP API key rejected"


async def test_hibp_client_lookup_is_unconfigured_without_a_key_and_sends_nothing() -> None:
    client = HIBPClient(build_settings(), client_for(no_network))

    result = await client.lookup("email", EMAIL)

    assert result.status.status == "unconfigured"
    assert result.status.provider is BreachSourceProvider.HIBP


async def test_hibp_client_lookup_skips_domain_queries() -> None:
    result = await hibp(no_network, []).lookup("domain", "example.com")
    assert result.status.status == "skipped"


async def test_hibp_client_lookup_spaces_consecutive_calls_by_the_rate_limit() -> None:
    clock = FakeClock()
    seen: list[float] = []

    def handler(_: httpx.Request) -> httpx.Response:
        seen.append(clock.now)
        return httpx.Response(404)

    client = HIBPClient(
        build_settings(hibp_api_key=HIBP_KEY, hibp_rate_limit_seconds=1.6),
        client_for(handler),
        limiter=MinIntervalLimiter(1.6, clock=clock, sleep=clock.sleep),
    )

    for _ in range(3):
        await client.lookup("email", EMAIL)

    assert clock.sleeps == [pytest.approx(1.6), pytest.approx(1.6)]
    assert [round(b - a, 3) for a, b in itertools.pairwise(seen)] == [1.6, 1.6]


async def test_hibp_client_lookup_maps_a_timeout_without_the_url_in_detail() -> None:
    def timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout(f"timed out reading {request.url}", request=request)

    result = await hibp(timeout, []).lookup("email", EMAIL)

    assert result.status.status == "timeout"
    assert "example.com" not in (result.status.detail or "")


# ---------------------------------------------------------------- Pwned Passwords

PASSWORD = "DO-NOT-LEAK-correct horse battery"
PASSWORD_SHA1 = hashlib.sha1(PASSWORD.encode()).hexdigest().upper()  # noqa: S324


def range_body(suffix: str, count: int) -> str:
    padding = "\r\n".join(f"{'0' * 34}{i:X}:0" for i in range(1, 4))
    return f"{'A' * 35}:12\r\n{suffix}:{count}\r\n{padding}"


async def test_pwned_passwords_check_sends_only_the_prefix_with_padding() -> None:
    seen: list[httpx.Request] = []
    prefix, suffix = PASSWORD_SHA1[:5], PASSWORD_SHA1[5:]
    client = PwnedPasswordsClient(
        build_settings(),
        client_for(lambda _: httpx.Response(200, text=range_body(suffix, 42)), seen),
    )

    result = await client.check(password=SecretStr(PASSWORD))

    assert result.model_dump() == {"pwned": True, "count": 42, "checked_prefix": prefix}
    assert len(seen) == 1
    assert seen[0].url == f"https://api.pwnedpasswords.com/range/{prefix}"
    assert seen[0].headers["add-padding"] == "true"
    wire = str(seen[0].url) + "".join(f"{k}:{v}" for k, v in seen[0].headers.items())
    assert suffix not in wire
    assert PASSWORD not in wire


async def test_pwned_passwords_check_accepts_a_lowercase_hash_split() -> None:
    prefix, suffix = PASSWORD_SHA1[:5], PASSWORD_SHA1[5:]
    client = PwnedPasswordsClient(
        build_settings(), client_for(lambda _: httpx.Response(200, text=range_body(suffix, 3)))
    )

    result = await client.check(sha1_prefix=prefix.lower(), sha1_suffix=suffix.lower())

    assert (result.pwned, result.count, result.checked_prefix) == (True, 3, prefix)


async def test_pwned_passwords_check_ignores_zero_count_padding_lines() -> None:
    suffix = "0" * 34 + "1"
    client = PwnedPasswordsClient(
        build_settings(), client_for(lambda _: httpx.Response(200, text=range_body("B" * 35, 9)))
    )

    result = await client.check(sha1_prefix="ABCDE", sha1_suffix=suffix)

    assert (result.pwned, result.count) == (False, 0)
    assert parse_range_response(f"{suffix}:0\r\n", suffix) == 0


async def test_pwned_passwords_check_never_logs_the_password() -> None:
    client = PwnedPasswordsClient(
        build_settings(),
        client_for(lambda _: httpx.Response(200, text=range_body(PASSWORD_SHA1[5:], 1))),
    )

    with structlog.testing.capture_logs() as logs:
        await client.check(password=SecretStr(PASSWORD))

    logged = json.dumps(logs, default=str)
    assert [entry["event"] for entry in logs] == ["pwned_password_check"]
    assert PASSWORD not in logged
    assert PASSWORD_SHA1[5:] not in logged


# ---------------------------------------------------------------- XposedOrNot

XON_ANALYTICS = {
    "BreachMetrics": {"industry": [], "passwords_strength": []},
    "BreachesSummary": {"site": "Adobe;LinkedIn"},
    "ExposedBreaches": {
        "breaches_details": [
            {
                "breach": "Adobe",
                "details": "Adobe breach of 2013.",
                "domain": "adobe.com",
                "industry": "Information Technology",
                "logo": "https://xposedornot.com/static/logos/Adobe.png",
                "password_risk": "easytocrack",
                "references": "https://krebsonsecurity.com/2013/10/adobe/",
                "verified": "Yes",
                "xposed_data": "Email addresses;Password hints;Passwords;Usernames;Email addresses",
                "xposed_date": "2013",
                "xposed_records": 152445165,
                "added": "2021-03-12T05:31:23+00:00",
            },
            {
                "breach": "LinkedIn",
                "details": "LinkedIn scrape.",
                "domain": "linkedin.com",
                "industry": "Social Network",
                "logo": "",
                "password_risk": "hardtocrack",
                "references": ["https://example.org/a", "https://example.org/b"],
                "verified": "No",
                "xposed_data": "Email addresses;Names",
                "xposed_date": "2021-06",
                "xposed_records": 700000000,
                "added": "2021-07-01T00:00:00+00:00",
            },
        ]
    },
    "ExposedPastes": None,
    "PasteMetrics": None,
    "PastesSummary": {"cnt": 2, "domain": "", "tmpstmp": ""},
}


def xon_client(handler: Handler, seen: list[httpx.Request] | None = None) -> XposedOrNotClient:
    return XposedOrNotClient(build_settings(), client_for(handler, seen))


async def test_xposedornot_client_lookup_maps_breach_analytics() -> None:
    seen: list[httpx.Request] = []
    result = await xon_client(lambda _: httpx.Response(200, json=XON_ANALYTICS), seen).lookup(
        "email", EMAIL
    )

    assert result.status.status == "ok"
    assert seen[0].url.path == "/v1/breach-analytics"
    assert seen[0].url.params["email"] == EMAIL
    assert result.has_plaintext_risk is True
    adobe, linkedin, pastes = result.breaches
    assert adobe.model_dump(
        include={
            "external_key",
            "breach_date",
            "pwn_count",
            "is_verified",
            "industry",
            "password_risk",
        }
    ) == {
        "external_key": "Adobe",
        "breach_date": "2013",
        "pwn_count": 152445165,
        "is_verified": True,
        "industry": "Information Technology",
        "password_risk": "easytocrack",
    }
    assert adobe.data_classes == ["Email addresses", "Password hints", "Passwords", "Usernames"]
    assert adobe.references == ["https://krebsonsecurity.com/2013/10/adobe/"]
    assert linkedin.references == ["https://example.org/a", "https://example.org/b"]
    assert linkedin.is_verified is False
    assert (pastes.finding_type, pastes.pwn_count) == (FindingType.PASTE_LEAK, 2)


async def test_xposedornot_client_lookup_falls_back_to_check_email_on_404() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/breach-analytics":
            return httpx.Response(404, json={"Error": "Not found"})
        return httpx.Response(200, json={"breaches": [["Adobe", "Canva"]]})

    result = await xon_client(handler, seen).lookup("email", EMAIL)

    assert [r.url.raw_path for r in seen] == [
        b"/v1/breach-analytics?email=alice%2Btag%40example.com",
        b"/v1/check-email/alice%2Btag%40example.com",
    ]
    assert result.status.status == "ok"
    assert [hit.external_key for hit in result.breaches] == ["Adobe", "Canva"]


async def test_xposedornot_client_lookup_is_not_found_when_both_endpoints_say_so() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/breach-analytics":
            return httpx.Response(200, json={"ExposedBreaches": None, "PastesSummary": {"cnt": 0}})
        return httpx.Response(404, json={"Error": "Not found"})

    result = await xon_client(handler).lookup("email", EMAIL)

    assert result.status.status == "not_found"


async def test_xposedornot_client_lookup_maps_429_and_timeout() -> None:
    limited = await xon_client(lambda _: httpx.Response(429)).lookup("email", EMAIL)

    def timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("connect timeout", request=request)

    timed_out = await xon_client(timeout).lookup("email", EMAIL)

    assert limited.status.status == "rate_limited"
    assert timed_out.status.status == "timeout"


# ---------------------------------------------------------------- LeakCheck


async def test_leakcheck_client_lookup_maps_sources_and_fields() -> None:
    seen: list[httpx.Request] = []
    body = {
        "success": True,
        "found": 2,
        "fields": ["username", "password", "dob", "first_name", "last_name"],
        "sources": [{"name": "Canva.com", "date": "2019-05"}, {"name": "Zynga.com", "date": ""}],
    }
    client = LeakCheckPublicClient(
        build_settings(), client_for(lambda _: httpx.Response(200, json=body), seen)
    )

    result = await client.lookup("email", EMAIL)

    assert seen[0].url.params["check"] == EMAIL
    assert result.status.status == "ok"
    assert [(h.external_key, h.breach_date) for h in result.breaches] == [
        ("Canva.com", "2019-05"),
        ("Zynga.com", None),
    ]
    assert result.breaches[0].data_classes == [
        "Email addresses",
        "Usernames",
        "Passwords",
        "Dates of birth",
        "Names",
    ]


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, json={"success": True, "found": 0, "fields": [], "sources": []}),
        httpx.Response(200, json={"success": False, "error": "Not found"}),
        httpx.Response(404),
    ],
)
async def test_leakcheck_client_lookup_maps_not_found(response: httpx.Response) -> None:
    client = LeakCheckPublicClient(build_settings(), client_for(lambda _: response))
    assert (await client.lookup("email", EMAIL)).status.status == "not_found"


async def test_leakcheck_client_lookup_maps_429() -> None:
    client = LeakCheckPublicClient(build_settings(), client_for(lambda _: httpx.Response(429)))
    assert (await client.lookup("email", EMAIL)).status.status == "rate_limited"


# ---------------------------------------------------------------- Hudson Rock

STEALER_PASSWORD = "DO-NOT-LEAK-Sx4Pw8Yq"
STEALER = {
    "total_corporate_services": 3,
    "total_user_services": 41,
    "date_compromised": "2023-02-11T09:17:00.000Z",
    "stealer_family": "RedLine",
    "computer_name": "ALICE-WORKSTATION-01",
    "operating_system": "Windows 10 Pro x64",
    "malware_path": "C:\\Users\\alice\\AppData\\Local\\Temp\\x.exe",
    "antiviruses": ["Windows Defender", " "],
    "ip": "203.0.113.**",
    "top_passwords": [STEALER_PASSWORD, "DO-NOT-LEAK-hunter22"],
    "top_logins": ["alice@example.com"],
}


async def test_hudsonrock_client_lookup_strips_credentials_and_redacts_hosts() -> None:
    seen: list[httpx.Request] = []
    body = {
        "message": "This email address is associated with a computer that was infected",
        "stealers": [STEALER],
    }
    client = HudsonRockClient(
        build_settings(), client_for(lambda _: httpx.Response(200, json=body), seen)
    )

    result = await client.lookup("email", EMAIL)

    assert seen[0].url.path == "/api/json/v2/osint-tools/search-by-email"
    assert seen[0].url.params["email"] == EMAIL
    assert result.status.status == "ok"
    assert [s.model_dump() for s in result.stealers] == [
        {
            "date_compromised": "2023-02-11T09:17:00.000Z",
            "operating_system": "Windows 10 Pro x64",
            "computer_name_redacted": "ALICE-WORKST***",
            "total_corporate_services": 3,
            "total_user_services": 41,
            "antiviruses": ["Windows Defender"],
        }
    ]
    (hit,) = result.breaches
    assert hit.finding_type is FindingType.STEALER_LOG
    assert hit.pwn_count == 44
    dumped = json.dumps(result.to_cache())
    for leaked in (
        STEALER_PASSWORD,
        "hunter22",
        "ALICE-WORKSTATION-01",
        "malware_path",
        "top_logins",
    ):
        assert leaked not in dumped


async def test_hudsonrock_client_lookup_maps_an_empty_stealer_list_to_not_found() -> None:
    body = {
        "message": "This email address is not associated with a computer infected",
        "stealers": [],
    }
    client = HudsonRockClient(
        build_settings(), client_for(lambda _: httpx.Response(200, json=body))
    )
    assert (await client.lookup("email", EMAIL)).status.status == "not_found"


async def test_hudsonrock_client_lookup_queries_domains() -> None:
    seen: list[httpx.Request] = []
    body = {"total": 12, "employees": 2, "users": 10, "third_parties": 0, "data": {}}
    client = HudsonRockClient(
        build_settings(), client_for(lambda _: httpx.Response(200, json=body), seen)
    )

    result = await client.lookup("domain", "example.com")

    assert seen[0].url.path == "/api/json/v2/osint-tools/search-by-domain"
    assert result.status.status == "ok"
    assert result.breaches[0].pwn_count == 12


@pytest.mark.parametrize(
    ("raw", "redacted"),
    [
        ("DESKTOP-ABCDEFGHIJ", "DESKTOP-ABCD***"),
        ("JOHNS-PC", "JOHN***"),
        ("DESKTOP-****", "DESKTOP-****"),
        ("", None),
        (None, None),
    ],
)
def test_providers_redact_computer_name(raw: str | None, redacted: str | None) -> None:
    assert redact_computer_name(raw) == redacted
