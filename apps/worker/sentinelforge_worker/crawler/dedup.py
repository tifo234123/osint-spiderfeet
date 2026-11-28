"""Visible-text extraction, secret redaction, link extraction and content-hash dedup."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from typing import Final, NamedTuple

import httpx
from bs4 import BeautifulSoup

REDACTED: Final = "[REDACTED]"
_INVISIBLE_TAGS: Final = ("script", "style", "noscript", "template", "svg", "head")
_WHITESPACE = re.compile(r"\s+")

# Vendor tokens are replaced whole; key=value secrets keep the key so the context survives.
_TOKEN_PATTERNS: Final = (
    re.compile(r"nvapi-[A-Za-z0-9_-]{16,}"),
    re.compile(r"sk-ant-[A-Za-z0-9_-]{16,}"),
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
)
_KEYED_SECRET = re.compile(
    r"(?i)\b(password|passwd|pwd|pass|secret|api[_-]?key|access[_-]?token|token)"
    r"(\s*[:=]\s*)"
    r"(\"[^\"]*\"|'[^']*'|[^\s&\"'<>]+)"
)
_BEARER = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/-]{16,}=*")


class NormalizedDocument(NamedTuple):
    content_sha256: str
    normalized_text: str
    links: list[str]

    @property
    def normalized_text_sha256(self) -> str:
        return hashlib.sha256(self.normalized_text.encode("utf-8")).hexdigest()


def redact_secrets(text: str) -> str:
    for pattern in _TOKEN_PATTERNS:
        text = pattern.sub(REDACTED, text)
    text = _BEARER.sub(lambda m: m.group(1) + REDACTED, text)
    return _KEYED_SECRET.sub(lambda m: m.group(1) + m.group(2) + REDACTED, text)


def normalize_url(url: str) -> str | None:
    """Canonical crawl key: http(s) only, lower-case host, no default port, no fragment."""
    try:
        parsed = httpx.URL(url)
    except (httpx.InvalidURL, ValueError, TypeError):
        return None
    if parsed.scheme not in ("http", "https") or not parsed.host:
        return None
    return str(parsed.copy_with(fragment=None, path=parsed.path or "/"))


def _same_host_links(hrefs: Iterable[str], base_url: str) -> list[str]:
    base = httpx.URL(base_url)
    links: dict[str, None] = {}
    for href in hrefs:
        href = href.strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "data:", "tel:")):
            continue
        try:
            absolute = base.join(href)
        except (httpx.InvalidURL, ValueError):
            continue
        normalized = normalize_url(str(absolute))
        if normalized is not None and httpx.URL(normalized).host == base.host:
            links.setdefault(normalized, None)
    return list(links)


def normalize_and_redact_html(html_bytes: bytes, base_url: str) -> NormalizedDocument:
    """Hash of the raw bytes, redacted visible text, and same-host links in document order.

    Links never leave the page's host: a clearnet link on an onion page, or another onion,
    is out of the source's scope."""
    content_sha256 = hashlib.sha256(html_bytes).hexdigest()
    soup = BeautifulSoup(html_bytes, "html.parser")
    title = soup.title.get_text(" ") if soup.title else ""
    hrefs = [str(a.get("href") or "") for a in soup.find_all("a", href=True)]
    for tag in soup.find_all(_INVISIBLE_TAGS):
        tag.decompose()
    text = _WHITESPACE.sub(" ", f"{title} {soup.get_text(' ')}").strip()
    return NormalizedDocument(
        content_sha256, redact_secrets(text), _same_host_links(hrefs, base_url)
    )


class ContentDeduplicator:
    def __init__(self, seen: Iterable[str] = ()) -> None:
        self._seen: set[str] = set(seen)

    def __contains__(self, content_sha256: object) -> bool:
        return content_sha256 in self._seen

    def __len__(self) -> int:
        return len(self._seen)

    def add(self, content_sha256: str) -> bool:
        """Records the digest; True when it had not been seen before."""
        if content_sha256 in self._seen:
            return False
        self._seen.add(content_sha256)
        return True

    def digests(self) -> list[str]:
        return sorted(self._seen)
