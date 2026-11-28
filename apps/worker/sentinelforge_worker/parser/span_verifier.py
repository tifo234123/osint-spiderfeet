"""Entity normalization and evidence grounding: nothing a model says is stored unchecked.

``normalize_entity_value`` mirrors the SQL function ``sf_normalized_value_valid`` so an
entity that passes here passes ``ck_entities_normalized_value``. A span is built only
from text that is really in the document; model offsets are a hint, the quote is checked.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Final

from sentinelforge_shared.schemas import EntityType, EvidenceSpan

MAX_NORMALIZED_CHARS: Final = 1024

_DOCUMENT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_LABEL: Final = r"[a-z0-9]([a-z0-9-]*[a-z0-9])?"
_EMAIL = re.compile(rf"[^@\s]+@{_LABEL}(\.{_LABEL})+")
_DOMAIN = re.compile(rf"{_LABEL}(\.{_LABEL})+")
_USERNAME = re.compile(r"\S+")
_PHONE = re.compile(r"\+[1-9][0-9]{6,14}")
_PHONE_SEPARATORS = re.compile(r"[\s().-]+")
_IP = re.compile(r"[0-9]{1,3}(\.[0-9]{1,3}){3}|[0-9a-f:]*:[0-9a-f:.]*")
_HASH = re.compile(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128}")
_WHITESPACE = re.compile(r"\s+")

_MAX_CHARS: Final[dict[EntityType, int]] = {
    EntityType.EMAIL: 320,
    EntityType.DOMAIN: 253,
    EntityType.USERNAME: 256,
    EntityType.KEYWORD: 256,
}


def is_document_id(value: str) -> bool:
    """The form ``sf_evidence_spans_valid`` accepts: a canonical lower-case UUID."""
    return isinstance(value, str) and _DOCUMENT_ID.fullmatch(value) is not None


def excerpt_sha256(excerpt: str) -> str:
    return hashlib.sha256(excerpt.encode("utf-8")).hexdigest()


def normalize_entity_value(entity_type: EntityType | str, raw: str) -> str | None:
    """The stored ``normalized_value`` for ``raw``, or None when the database would reject it."""
    try:
        kind = EntityType(entity_type)
    except ValueError:
        return None
    if not isinstance(raw, str):
        return None
    value = raw.strip().lower()
    if kind is EntityType.PHONE:
        # Separators are dropped only from an explicit international number; a national
        # number cannot be made E.164 without guessing its country.
        if not value.startswith("+"):
            return None
        value = "+" + _PHONE_SEPARATORS.sub("", value[1:])
    elif kind is EntityType.DOMAIN:
        value = value.removesuffix(".")
    elif kind is EntityType.KEYWORD:
        value = _WHITESPACE.sub(" ", value)
    elif kind is EntityType.IP:
        try:
            value = str(ipaddress.ip_address(value)).lower()
        except ValueError:
            return None
    return value if _is_valid(kind, value) else None


def _is_valid(kind: EntityType, value: str) -> bool:
    if not value or value != value.lower() or value != value.strip():
        return False
    if len(value) > min(MAX_NORMALIZED_CHARS, _MAX_CHARS.get(kind, MAX_NORMALIZED_CHARS)):
        return False
    pattern = {
        EntityType.EMAIL: _EMAIL,
        EntityType.DOMAIN: _DOMAIN,
        EntityType.USERNAME: _USERNAME,
        EntityType.PHONE: _PHONE,
        EntityType.IP: _IP,
        EntityType.HASH: _HASH,
    }.get(kind)
    if pattern is None:
        return kind is EntityType.KEYWORD and not value.isspace()
    return pattern.fullmatch(value) is not None


def verify_and_ground_span(
    document_id: str,
    normalized_text: str,
    *,
    start_char: int | None = None,
    end_char: int | None = None,
    quoted_excerpt: str | None = None,
    chunk_offset: int = 0,
    chunk_length: int | None = None,
) -> EvidenceSpan | None:
    """A span over ``normalized_text`` that is really there, or None; never a guessed one.

    ``start_char``/``end_char`` are relative to the chunk that starts at ``chunk_offset``
    (global when it is 0). When a quote is given the span must equal it: offsets that
    miss are re-grounded on the quote's exact occurrence inside the chunk window, the
    one nearest the offered start when it occurs more than once."""
    if not is_document_id(document_id):
        raise ValueError("document_id must be a canonical lower-case UUID")
    length = len(normalized_text)
    if chunk_offset < 0 or chunk_offset > length:
        return None
    window_end = length if chunk_length is None else min(length, chunk_offset + chunk_length)
    if chunk_length is not None and chunk_length < 0:
        return None
    quote = quoted_excerpt if quoted_excerpt else None
    if quote is not None and not quote.strip():
        return None

    hint: int | None = None
    if start_char is not None and end_char is not None:
        g_start, g_end = chunk_offset + start_char, chunk_offset + end_char
        hint = g_start
        in_bounds = start_char >= 0 and chunk_offset <= g_start < g_end <= window_end
        if in_bounds and (quote is None or normalized_text[g_start:g_end] == quote):
            return _span(document_id, normalized_text, g_start, g_end)
    if quote is None:
        return None

    found = _locate(normalized_text, quote, chunk_offset, window_end, hint)
    if found is None:
        stripped = quote.strip()
        if stripped != quote:
            found = _locate(normalized_text, stripped, chunk_offset, window_end, hint)
            quote = stripped
    if found is None:
        return None
    return _span(document_id, normalized_text, found, found + len(quote))


def _locate(text: str, quote: str, start: int, end: int, hint: int | None) -> int | None:
    first = text.find(quote, start, end)
    if first < 0 or hint is None:
        return first if first >= 0 else None
    best, position = first, first
    while position >= 0:
        if abs(position - hint) < abs(best - hint):
            best = position
        if position >= hint:
            break
        position = text.find(quote, position + 1, end)
    return best


def _span(document_id: str, text: str, start: int, end: int) -> EvidenceSpan | None:
    if not 0 <= start < end <= len(text):
        return None
    return EvidenceSpan(
        document_id=document_id,
        start_char=start,
        end_char=end,
        excerpt_sha256=excerpt_sha256(text[start:end]),
    )


def span_is_verified(span: EvidenceSpan, normalized_text: str) -> bool:
    """True when ``span`` names text of ``normalized_text`` whose digest it carries."""
    if not is_document_id(span.document_id) or span.end_char > len(normalized_text):
        return False
    excerpt = normalized_text[span.start_char : span.end_char]
    return excerpt_sha256(excerpt) == span.excerpt_sha256


__all__ = [
    "MAX_NORMALIZED_CHARS",
    "excerpt_sha256",
    "is_document_id",
    "normalize_entity_value",
    "span_is_verified",
    "verify_and_ground_span",
]
