from __future__ import annotations

import hashlib
import hmac

import pytest

from sentinelforge_shared import (
    classify_lookup_query,
    compute_exposure_risk,
    keyed_password_hash,
    normalize_domain,
    normalize_email,
)
from sentinelforge_shared.breach_normalize import PASSWORD_HASH_FORMAT_RE

# ---------------------------------------------------------------- normalize_domain


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Example.COM", "example.com"),
        ("  Sub.Domain.Example.ORG  ", "sub.domain.example.org"),
        ("example.com.", "example.com"),
        ("a-1.b-2.example.co.uk.", "a-1.b-2.example.co.uk"),
        ("münchen.de", "xn--mnchen-3ya.de"),
    ],
)
def test_normalize_domain_valid(raw: str, expected: str) -> None:
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize(
    ("raw", "fragment"),
    [
        ("", "empty"),
        ("   ", "empty"),
        (".", "empty"),
        ("localhost", "at least two labels"),
        ("singlelabel.", "at least two labels"),
        ("alice@example.com", "must not contain '@'"),
        ("exa mple.com", "whitespace"),
        ("example..com", "invalid domain label"),
        ("example.com..", "invalid domain label"),
        ("-bad.example.com", "invalid domain label"),
        ("bad-.example.com", "invalid domain label"),
        ("bad_label.example.com", "invalid domain label"),
        ("192.0.2.1", "all numeric"),
        ("example.com\n", "control characters"),
        ("example.com\x00", "control characters"),
        ("example\t.com", "control characters"),
        ("a" * 64 + ".example.com", "invalid domain label"),
        (("a" * 50 + ".") * 5 + "com", "maximum length"),
    ],
)
def test_normalize_domain_rejects_invalid(raw: str, fragment: str) -> None:
    with pytest.raises(ValueError, match=fragment):
        normalize_domain(raw)


# ---------------------------------------------------------------- normalize_email


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Alice@Example.COM", "alice@example.com"),
        ("  Alice.Tester+tag@Sub.Example.ORG  ", "alice.tester+tag@sub.example.org"),
        ("user@example.com.", "user@example.com"),
        ("user@münchen.de", "user@xn--mnchen-3ya.de"),
    ],
)
def test_normalize_email_valid(raw: str, expected: str) -> None:
    assert normalize_email(raw) == expected


@pytest.mark.parametrize(
    ("raw", "fragment"),
    [
        ("", "empty"),
        ("   ", "empty"),
        ("no-at-sign.example.com", "exactly one '@'"),
        ("a@b@example.com", "exactly one '@'"),
        ("@example.com", "local part must not be empty"),
        ("alice@", "empty"),
        ("alice@localhost", "at least two labels"),
        ("alice bob@example.com", "whitespace"),
        ("alice@exa mple.com", "whitespace"),
        ("alice@example.com\r\n", "control characters"),
        ("alice\x00@example.com", "control characters"),
        ("alice\t@example.com", "control characters"),
        ("a" * 65 + "@example.com", "64 characters"),
    ],
)
def test_normalize_email_rejects_invalid(raw: str, fragment: str) -> None:
    with pytest.raises(ValueError, match=fragment):
        normalize_email(raw)


# ---------------------------------------------------------------- classify_lookup_query


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("  Alice@Example.COM ", ("email", "alice@example.com")),
        ("Example.ORG.", ("domain", "example.org")),
        ("sub.domain.example.net", ("domain", "sub.domain.example.net")),
    ],
)
def test_classify_lookup_query_valid(raw: str, expected: tuple[str, str]) -> None:
    assert classify_lookup_query(raw) == expected


@pytest.mark.parametrize(
    ("raw", "fragment"),
    [
        ("", "empty"),
        ("   ", "empty"),
        ("localhost", "at least two labels"),
        ("a@b@c.com", "exactly one '@'"),
        ("foo\nbar.com", "control characters"),
        ("a@localhost", "at least two labels"),
    ],
)
def test_classify_lookup_query_rejects_invalid(raw: str, fragment: str) -> None:
    with pytest.raises(ValueError, match=fragment):
        classify_lookup_query(raw)


# ---------------------------------------------------------------- keyed_password_hash


def test_keyed_password_hash_matches_pg_constraint_and_hmac() -> None:
    pw = "Correct-Horse-Battery-Staple-42!"
    key = "test-hmac-secret-key-v1"
    result = keyed_password_hash(pw, key)

    expected_digest = hmac.new(key.encode("utf-8"), pw.encode("utf-8"), hashlib.sha256).hexdigest()
    assert result == f"hmac-sha256$v1${expected_digest}"
    assert PASSWORD_HASH_FORMAT_RE.match(result) is not None
    assert pw not in result
    assert key not in result


def test_keyed_password_hash_is_key_sensitive_and_versioned() -> None:
    h1 = keyed_password_hash("hunter2", "key-one")
    h2 = keyed_password_hash("hunter2", "key-two")
    h_v2 = keyed_password_hash("hunter2", "key-one", version=2)
    assert h1 != h2
    assert h_v2.startswith("hmac-sha256$v2$")
    assert PASSWORD_HASH_FORMAT_RE.match(h_v2) is not None


@pytest.mark.parametrize(
    ("password", "hmac_key", "version", "fragment"),
    [
        ("", "valid-key", 1, "password"),
        ("secret", "", 1, "hmac_key"),
        ("secret", "   ", 1, "hmac_key"),
        ("secret", "valid-key", 0, "version"),
    ],
)
def test_keyed_password_hash_rejects_invalid(
    password: str, hmac_key: str, version: int, fragment: str
) -> None:
    with pytest.raises(ValueError, match=fragment):
        keyed_password_hash(password, hmac_key, version=version)


# ---------------------------------------------------------------- compute_exposure_risk


def test_compute_exposure_risk_zero_is_none() -> None:
    score, label, breakdown = compute_exposure_risk(0, 0, [], has_plaintext_risk=False)
    assert score == 0.0
    assert label == "None"
    assert breakdown == {
        "breach_volume": 0.0,
        "stealer_exposure": 0.0,
        "sensitive_data_classes": 0.0,
        "plaintext_password_risk": 0.0,
    }


def test_compute_exposure_risk_bands_and_explainability() -> None:
    low_score, low_label, low_bd = compute_exposure_risk(1, 0, ["Email addresses"])
    assert low_label == "Low"
    assert 0.0 < low_score < 25.0
    assert low_bd["breach_volume"] == 15.0
    assert low_bd["sensitive_data_classes"] == 1.5

    med_score, med_label, med_bd = compute_exposure_risk(1, 0, ["Email addresses", "Passwords"])
    assert med_label == "Medium"
    assert 25.0 <= med_score < 50.0
    assert med_bd["sensitive_data_classes"] == 13.5

    high_score, high_label, high_bd = compute_exposure_risk(
        1, 0, ["Email addresses", "Passwords"], has_plaintext_risk=True
    )
    assert high_label == "High"
    assert 50.0 <= high_score < 75.0
    assert high_bd["plaintext_password_risk"] == 25.0

    crit_score, crit_label, crit_bd = compute_exposure_risk(
        2, 1, ["Email addresses", "Passwords", "Credit cards"], has_plaintext_risk=True
    )
    assert crit_label == "Critical"
    assert 75.0 <= crit_score <= 100.0
    assert crit_bd["stealer_exposure"] == 35.0


def test_compute_exposure_risk_deduplicates_classes_and_caps_at_100() -> None:
    score_once, _, bd_once = compute_exposure_risk(1, 0, ["Passwords", "Phone numbers"])
    score_dups, _, bd_dups = compute_exposure_risk(
        1, 0, ["Passwords", " passwords ", "PASSWORDS", "Phone numbers", ""]
    )
    assert score_once == score_dups
    assert bd_once == bd_dups

    capped_score, capped_label, capped_bd = compute_exposure_risk(
        50,
        10,
        ["Passwords", "Credit cards", "Social security numbers", "API keys", "Phone numbers"],
        has_plaintext_risk=True,
    )
    assert capped_score == 100.0
    assert capped_label == "Critical"
    assert capped_bd["breach_volume"] == 35.0
    assert capped_bd["stealer_exposure"] == 40.0
    assert capped_bd["sensitive_data_classes"] == 30.0
    assert capped_bd["plaintext_password_risk"] == 25.0


def test_compute_exposure_risk_password_hints_scored_as_medium() -> None:
    _, _, bd_hint = compute_exposure_risk(1, 0, ["Password hints"])
    _, _, bd_pass = compute_exposure_risk(1, 0, ["Passwords"])
    assert bd_hint["sensitive_data_classes"] == 4.0
    assert bd_pass["sensitive_data_classes"] == 12.0


def test_compute_exposure_risk_rejects_negative_counts() -> None:
    with pytest.raises(ValueError, match="breach_count"):
        compute_exposure_risk(-1, 0, [])
    with pytest.raises(ValueError, match="stealer_count"):
        compute_exposure_risk(0, -1, [])
