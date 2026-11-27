"""Deterministic normalization, keyed password hashing, and exposure risk scoring for PR-04."""

from __future__ import annotations

import hashlib
import hmac
import re
import unicodedata
from typing import Final, Literal

RiskLabel = Literal["None", "Low", "Medium", "High", "Critical"]

_DNS_LABEL_RE: Final = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
PASSWORD_HASH_FORMAT_RE: Final = re.compile(r"^hmac-sha256\$v[1-9][0-9]*\$[0-9a-f]{64}$")

_HIGH_SENSITIVITY_EXACT: Final[frozenset[str]] = frozenset(
    {
        "api keys",
        "auth tokens",
        "authentication tokens",
        "bank account numbers",
        "banking details",
        "biometric data",
        "credit card",
        "credit cards",
        "cvv",
        "financial data",
        "government issued ids",
        "health records",
        "medical records",
        "mfa",
        "national ids",
        "password",
        "password hashes",
        "passwords",
        "payment cards",
        "pins",
        "plaintext passwords",
        "private keys",
        "security questions",
        "security questions and answers",
        "session cookies",
        "session tokens",
        "social security numbers",
        "ssn",
        "totp",
        "two-factor tokens",
    }
)

_HIGH_SENSITIVITY_SUBSTRINGS: Final[tuple[str, ...]] = (
    "api key",
    "auth token",
    "authentication token",
    "bank account",
    "biometric",
    "credit card",
    "health record",
    "medical record",
    "password hash",
    "payment card",
    "plaintext password",
    "private key",
    "security question",
    "session cookie",
    "session token",
    "social security",
)

_MEDIUM_SENSITIVITY_EXACT: Final[frozenset[str]] = frozenset(
    {
        "chat logs",
        "date of birth",
        "dates of birth",
        "dob",
        "driver licenses",
        "drivers licenses",
        "driving licenses",
        "geographic locations",
        "geolocation",
        "home addresses",
        "income",
        "ip address",
        "ip addresses",
        "mailing addresses",
        "passport numbers",
        "password hint",
        "password hints",
        "phone number",
        "phone numbers",
        "physical addresses",
        "private messages",
        "salary",
        "tax ids",
    }
)

_MEDIUM_SENSITIVITY_SUBSTRINGS: Final[tuple[str, ...]] = (
    "chat log",
    "date of birth",
    "dates of birth",
    "driver",
    "home address",
    "ip address",
    "passport",
    "password hint",
    "phone",
    "physical address",
    "private message",
)


def _contains_control_chars(value: str) -> bool:
    return any(
        ord(ch) < 32 or ord(ch) == 127 or unicodedata.category(ch).startswith("C") for ch in value
    )


def normalize_domain(raw: str) -> str:
    """Normalize and validate a DNS domain name.

    Strips outer spaces, lowercases, strips a single trailing dot, applies IDNA
    encoding for non-ASCII labels, and rejects control chars, whitespace, ``@``,
    fewer than two labels, invalid DNS labels, or numeric-only TLDs.
    """
    if _contains_control_chars(raw):
        raise ValueError("domain must not contain control characters")

    cleaned = raw.strip().lower()
    if cleaned.endswith("."):
        cleaned = cleaned[:-1]
    if not cleaned:
        raise ValueError("domain must not be empty")
    if "@" in cleaned:
        raise ValueError("domain must not contain '@'")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("domain must not contain whitespace")

    if not cleaned.isascii():
        try:
            cleaned = cleaned.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("domain is not valid IDNA") from exc

    if len(cleaned) > 253:
        raise ValueError("domain exceeds maximum length of 253 characters")

    labels = cleaned.split(".")
    if len(labels) < 2:
        raise ValueError("domain must contain at least two labels")

    for label in labels:
        if not _DNS_LABEL_RE.match(label):
            raise ValueError(f"invalid domain label: {label!r}")

    if labels[-1].isdigit():
        raise ValueError("domain top-level label must not be all numeric")

    return cleaned


def normalize_email(raw: str) -> str:
    """Normalize and validate an email address.

    Strips outer spaces, lowercases, validates a single ``@`` with a non-empty
    local part and a valid dotted domain, and rejects whitespace and control chars.
    """
    if _contains_control_chars(raw):
        raise ValueError("email must not contain control characters")

    cleaned = raw.strip().lower()
    if not cleaned:
        raise ValueError("email must not be empty")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("email must not contain whitespace")
    if cleaned.count("@") != 1:
        raise ValueError("email must contain exactly one '@'")

    local, raw_domain = cleaned.split("@", 1)
    if not local:
        raise ValueError("email local part must not be empty")
    if len(local) > 64:
        raise ValueError("email local part exceeds 64 characters")

    domain = normalize_domain(raw_domain)
    normalized = f"{local}@{domain}"
    if len(normalized) > 320:
        raise ValueError("email exceeds maximum length of 320 characters")
    return normalized


def classify_lookup_query(raw: str) -> tuple[Literal["email", "domain"], str]:
    """Classify and normalize a breach lookup query as an email or domain."""
    if _contains_control_chars(raw):
        raise ValueError("lookup query must not contain control characters")
    stripped = raw.strip()
    if not stripped:
        raise ValueError("lookup query must not be empty")
    if "@" in stripped:
        return ("email", normalize_email(raw))
    return ("domain", normalize_domain(raw))


def keyed_password_hash(password: str, hmac_key: str, *, version: int = 1) -> str:
    """Compute a keyed HMAC-SHA256 digest matching PostgreSQL's breach_accounts check.

    Format: ``hmac-sha256$v<version>$<64 lowercase hex>``.
    Cleartext passwords must never be persisted or logged.
    """
    if not password:
        raise ValueError("password must not be empty")
    if not hmac_key or not hmac_key.strip():
        raise ValueError("hmac_key must not be empty")
    if version < 1:
        raise ValueError("version must be >= 1")

    digest = hmac.new(
        hmac_key.encode("utf-8"),
        password.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"hmac-sha256$v{version}${digest}"


def _classify_data_class_weight(normalized_class: str) -> float:
    if normalized_class in _MEDIUM_SENSITIVITY_EXACT or any(
        token in normalized_class for token in _MEDIUM_SENSITIVITY_SUBSTRINGS
    ):
        # Checked first so "password hints" scores as medium rather than high.
        return 4.0
    if normalized_class in _HIGH_SENSITIVITY_EXACT or any(
        token in normalized_class for token in _HIGH_SENSITIVITY_SUBSTRINGS
    ):
        return 12.0
    return 1.5


def compute_exposure_risk(
    breach_count: int,
    stealer_count: int,
    data_classes: list[str],
    has_plaintext_risk: bool = False,
) -> tuple[float, RiskLabel, dict[str, float]]:
    """Compute a deterministic, explainable 0..100 exposure risk score and breakdown."""
    if breach_count < 0:
        raise ValueError("breach_count must be >= 0")
    if stealer_count < 0:
        raise ValueError("stealer_count must be >= 0")

    breach_volume = 0.0 if breach_count == 0 else min(35.0, 15.0 + (breach_count - 1) * 5.0)
    stealer_exposure = 0.0 if stealer_count == 0 else min(40.0, 35.0 + (stealer_count - 1) * 5.0)

    unique_classes = {dc.strip().lower() for dc in data_classes if dc.strip()}
    raw_class_score = sum(_classify_data_class_weight(dc) for dc in sorted(unique_classes))
    sensitive_data_classes = min(30.0, raw_class_score)

    plaintext_password_risk = 25.0 if has_plaintext_risk else 0.0

    score = round(
        min(
            100.0,
            breach_volume + stealer_exposure + sensitive_data_classes + plaintext_password_risk,
        ),
        2,
    )

    if score == 0.0:
        label: RiskLabel = "None"
    elif score < 25.0:
        label = "Low"
    elif score < 50.0:
        label = "Medium"
    elif score < 75.0:
        label = "High"
    else:
        label = "Critical"

    breakdown: dict[str, float] = {
        "breach_volume": round(breach_volume, 2),
        "stealer_exposure": round(stealer_exposure, 2),
        "sensitive_data_classes": round(sensitive_data_classes, 2),
        "plaintext_password_risk": round(plaintext_password_risk, 2),
    }
    return score, label, breakdown


__all__ = [
    "PASSWORD_HASH_FORMAT_RE",
    "RiskLabel",
    "classify_lookup_query",
    "compute_exposure_risk",
    "keyed_password_hash",
    "normalize_domain",
    "normalize_email",
]
