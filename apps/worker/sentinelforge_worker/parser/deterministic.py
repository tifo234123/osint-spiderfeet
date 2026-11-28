"""Pattern-based extraction that needs no model, used whenever the LLM path is unavailable.

Regexes run over the whole document and a window keeps the matches that start inside it,
so a token is never cut at a chunk edge and every span is a span of the full text. The
password half of a combo line is never copied anywhere: the span covers the email only,
and any other indicator inside a password is ignored.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from sentinelforge_shared.schemas import EntityType, EvidenceSpan, FindingType

from .chunker import merge_extracted_records
from .schemas import ExtractedFinding, build_finding, clean_text
from .span_verifier import is_document_id, normalize_entity_value, verify_and_ground_span

COMBO_CONFIDENCE: Final = 0.85
MAX_RECORDS_PER_WINDOW: Final = 500
MIN_SECRET_CHARS_TO_SCRUB: Final = 4

_EMAIL_BODY: Final = (
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+"
)
_COMBO = re.compile(
    rf"^[ \t]*(?P<email>{_EMAIL_BODY})[ \t]*[:;|][ \t]*(?P<secret>[^\r\n]*?\S)[ \t]*\r?$",
    re.MULTILINE,
)
_EMAIL = re.compile(rf"(?<![\w.%+-]){_EMAIL_BODY}(?![\w-])")
_DOMAIN = re.compile(
    r"(?<![\w@.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![\w-]|\.\w)"
)
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
_IPV6 = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
_PHONE = re.compile(r"(?<![\w+])\+[1-9](?:[ .()-]{0,2}\d){6,14}(?![\w])")
_HASH = re.compile(
    r"(?<![\w])(?:[0-9A-Fa-f]{128}|[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?!\w)"
)

_STEALER_MARKERS: Final = (
    "redline",
    "raccoon",
    "lumma",
    "vidar",
    "infostealer",
    "stealer log",
    "passwords.txt",
)
_PASTE_MARKERS: Final = ("combo", "dump", "leak", "database", "sql", "breach")
_FILE_EXTENSIONS: Final = frozenset(
    {
        "bak", "bat", "bin", "cfg", "conf", "css", "csv", "dat", "db", "dll", "doc", "docx",
        "exe", "gif", "gz", "htm", "html", "ini", "jpeg", "jpg", "js", "json", "log", "md",
        "php", "png", "py", "rar", "sh", "sql", "svg", "tar", "tmp", "txt", "webp", "xls",
        "xlsx", "xml", "yaml", "yml", "zip",
    }
)  # fmt: skip
_NOISE_DOMAINS: Final = frozenset(
    {
        "w3.org", "www.w3.org", "schema.org", "ogp.me", "purl.org", "xmlns.com",
        "fonts.googleapis.com", "googleapis.com", "gstatic.com", "fonts.gstatic.com",
        "cdnjs.cloudflare.com", "ajax.googleapis.com", "jquery.com", "code.jquery.com",
        "cdn.jsdelivr.net", "unpkg.com", "gravatar.com", "wordpress.org",
    }
)  # fmt: skip

_DATA_CLASSES: Final[dict[EntityType, tuple[str, ...]]] = {
    EntityType.EMAIL: ("Email addresses",),
    EntityType.DOMAIN: ("Domains",),
    EntityType.IP: ("IP addresses",),
    EntityType.PHONE: ("Phone numbers",),
    EntityType.HASH: ("Hashes",),
}
_CONFIDENCE: Final[dict[EntityType, float]] = {
    EntityType.EMAIL: 0.6,
    EntityType.DOMAIN: 0.4,
    EntityType.IP: 0.45,
    EntityType.PHONE: 0.5,
    EntityType.HASH: 0.5,
}
_LABELS: Final[dict[EntityType, str]] = {
    EntityType.EMAIL: "Email address",
    EntityType.DOMAIN: "Domain",
    EntityType.IP: "IP address",
    EntityType.PHONE: "Phone number",
    EntityType.HASH: "Hash",
}
_CONTEXT: Final[dict[FindingType, str]] = {
    FindingType.STEALER_LOG: "an infostealer log",
    FindingType.PASTE_LEAK: "a paste or data dump",
    FindingType.DARKWEB_MENTION: "a dark-web document",
}


@dataclass(frozen=True, slots=True)
class ComboCredential:
    """One ``email<sep>secret`` line: offsets only, so the secret is never held as a value."""

    email: str
    email_start: int
    email_end: int
    secret_start: int
    secret_end: int


@dataclass(frozen=True, slots=True)
class Indicator:
    entity_type: EntityType
    value: str
    start_char: int
    end_char: int


def classify_context(text: str) -> FindingType:
    folded = text.casefold()
    if any(marker in folded for marker in _STEALER_MARKERS):
        return FindingType.STEALER_LOG
    if any(re.search(rf"\b{marker}", folded) for marker in _PASTE_MARKERS):
        return FindingType.PASTE_LEAK
    return FindingType.DARKWEB_MENTION


def find_combo_credentials(text: str) -> list[ComboCredential]:
    combos: list[ComboCredential] = []
    for match in _COMBO.finditer(text):
        email = normalize_entity_value(EntityType.EMAIL, match.group("email"))
        if email is None or not _plausible_tld(email.rsplit(".", 1)[-1]):
            continue
        combos.append(
            ComboCredential(
                email=email,
                email_start=match.start("email"),
                email_end=match.end("email"),
                secret_start=match.start("secret"),
                secret_end=match.end("secret"),
            )
        )
    return combos


def combo_secrets(text: str, combos: Iterable[ComboCredential]) -> set[str]:
    """The secrets of ``combos``, for scrubbing model output; never persisted or logged."""
    return {
        text[c.secret_start : c.secret_end]
        for c in combos
        if c.secret_end - c.secret_start >= MIN_SECRET_CHARS_TO_SCRUB
    }


def scrub_secrets(value: str, secrets: Iterable[str]) -> str:
    for secret in sorted(secrets, key=len, reverse=True):
        if secret:
            value = re.sub(re.escape(secret), "[REDACTED]", value, flags=re.IGNORECASE)
    return value


def find_indicators(text: str, *, excluded: Iterable[tuple[int, int]] = ()) -> list[Indicator]:
    """Standalone emails, domains, IPs, E.164 phones and hashes outside ``excluded`` ranges.

    Earlier patterns win a contested range, so a hash is not also read as a domain."""
    occupied = bytearray(len(text))
    for start, end in excluded:
        _mark(occupied, start, end)
    found: list[Indicator] = []

    def add(entity_type: EntityType, raw: str, start: int, end: int) -> None:
        if any(occupied[start:end]):
            return
        value = normalize_entity_value(entity_type, raw)
        if value is None:
            return
        found.append(Indicator(entity_type, value, start, end))
        _mark(occupied, start, end)

    for match in _EMAIL.finditer(text):
        if _plausible_tld(match.group().rsplit(".", 1)[-1]):
            add(EntityType.EMAIL, match.group(), match.start(), match.end())
    for match in _HASH.finditer(text):
        if any(ch.isdigit() for ch in match.group()):
            add(EntityType.HASH, match.group(), match.start(), match.end())
    for match in _IPV4.finditer(text):
        add(EntityType.IP, match.group(), match.start(), match.end())
    for match in _IPV6.finditer(text):
        if _plausible_ipv6(match.group()):
            add(EntityType.IP, match.group(), match.start(), match.end())
    for match in _PHONE.finditer(text):
        add(EntityType.PHONE, match.group(), match.start(), match.end())
    for match in _DOMAIN.finditer(text):
        domain = match.group().lower()
        if _plausible_tld(domain.rsplit(".", 1)[-1]) and domain not in _NOISE_DOMAINS:
            add(EntityType.DOMAIN, match.group(), match.start(), match.end())
    found.sort(key=lambda item: (item.start_char, item.end_char))
    return found


class DeterministicExtractor:
    """Scans one document once; ``extract`` then serves any window of it.

    The finding type comes from the whole document, so every chunk gives an entity the
    same type and the merge joins them. A combo line is a ``paste_leak``, or a
    ``stealer_log`` inside a document that reads as an infostealer log."""

    def __init__(self, document_id: str, normalized_text: str) -> None:
        if not is_document_id(document_id):
            raise ValueError("document_id must be a canonical lower-case UUID")
        self.document_id = document_id
        self.text = normalized_text
        self.context = classify_context(normalized_text)
        self.combos = find_combo_credentials(normalized_text)
        excluded = [(c.secret_start, c.secret_end) for c in self.combos]
        excluded += [(c.email_start, c.email_end) for c in self.combos]
        self.indicators = find_indicators(normalized_text, excluded=excluded)

    @property
    def secrets(self) -> set[str]:
        return combo_secrets(self.text, self.combos)

    def extract(
        self, window_start: int = 0, window_end: int | None = None
    ) -> list[ExtractedFinding]:
        """Findings whose indicators start in ``[window_start, window_end)``, merged per entity."""
        end = len(self.text) if window_end is None else min(window_end, len(self.text))
        stealer = self.context is FindingType.STEALER_LOG
        combo_type = FindingType.STEALER_LOG if stealer else FindingType.PASTE_LEAK
        records: list[ExtractedFinding] = []
        for combo in self.combos:
            if not window_start <= combo.email_start < end:
                continue
            span = _ground(self.document_id, self.text, combo.email_start, combo.email_end)
            if span is not None:
                records.append(_combo_finding(self.document_id, combo.email, span, combo_type))
            if len(records) >= MAX_RECORDS_PER_WINDOW:
                return merge_extracted_records(records)
        for indicator in self.indicators:
            if not window_start <= indicator.start_char < end:
                continue
            span = _ground(self.document_id, self.text, indicator.start_char, indicator.end_char)
            if span is not None:
                records.append(_indicator_finding(self.document_id, indicator, span, self.context))
            if len(records) >= MAX_RECORDS_PER_WINDOW:
                break
        return merge_extracted_records(records)


def extract_deterministic(
    document_id: str,
    normalized_text: str,
    *,
    window_start: int = 0,
    window_end: int | None = None,
) -> list[ExtractedFinding]:
    return DeterministicExtractor(document_id, normalized_text).extract(window_start, window_end)


def _combo_finding(
    document_id: str, email: str, span: EvidenceSpan, finding_type: FindingType
) -> ExtractedFinding:
    return build_finding(
        document_id=document_id,
        finding_type=finding_type,
        title=clean_text(f"Credential pair exposed for {email}", 512),
        summary=clean_text(
            f"A combo-list line in {_CONTEXT[finding_type]} pairs {email} with a password. "
            "The password is not stored; rotate it and review the account.",
            16_384,
        ),
        entity_type=EntityType.EMAIL,
        entity_value=email,
        data_classes=("Email addresses", "Passwords"),
        confidence=COMBO_CONFIDENCE,
        spans=[span],
        mode="deterministic",
    )


def _indicator_finding(
    document_id: str, indicator: Indicator, span: EvidenceSpan, finding_type: FindingType
) -> ExtractedFinding:
    label = _LABELS[indicator.entity_type]
    return build_finding(
        document_id=document_id,
        finding_type=finding_type,
        title=clean_text(f"{label} {indicator.value} found in {_CONTEXT[finding_type]}", 512),
        summary=clean_text(
            f"{label} {indicator.value} appears in {_CONTEXT[finding_type]}; "
            "extracted by pattern matching without a model.",
            16_384,
        ),
        entity_type=indicator.entity_type,
        entity_value=indicator.value,
        data_classes=_DATA_CLASSES[indicator.entity_type],
        confidence=_CONFIDENCE[indicator.entity_type],
        spans=[span],
        mode="deterministic",
    )


def _ground(document_id: str, text: str, start: int, end: int) -> EvidenceSpan | None:
    return verify_and_ground_span(
        document_id, text, start_char=start, end_char=end, quoted_excerpt=text[start:end]
    )


def _mark(occupied: bytearray, start: int, end: int) -> None:
    start, end = max(0, start), min(len(occupied), end)
    if start < end:
        occupied[start:end] = bytes([1]) * (end - start)


def _plausible_tld(label: str) -> bool:
    return label.isalpha() and 2 <= len(label) <= 24 and label.lower() not in _FILE_EXTENSIONS


def _plausible_ipv6(raw: str) -> bool:
    if sum(1 for group in raw.split(":") if group) < 2:
        return False
    try:
        return ipaddress.ip_address(raw).version == 6
    except ValueError:
        return False


__all__ = [
    "COMBO_CONFIDENCE",
    "ComboCredential",
    "DeterministicExtractor",
    "Indicator",
    "classify_context",
    "combo_secrets",
    "extract_deterministic",
    "find_combo_credentials",
    "find_indicators",
    "scrub_secrets",
]
