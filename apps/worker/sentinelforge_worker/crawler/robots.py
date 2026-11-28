"""robots.txt for clearnet hosts, cached per origin; ``.onion`` hosts are never asked.

Status handling follows RFC 9309: 4xx means no rules, while 5xx or an unreachable server
means complete disallow. Failures are cached for ``error_ttl_seconds`` only. A ``TorError``
is not an answer from the server and propagates, so the caller can stop the crawl instead of
marking every URL of the host blocked.
"""

from __future__ import annotations

import time
import urllib.robotparser
from collections.abc import Awaitable, Callable
from typing import Final

import httpx
from sentinelforge_shared.tor import TorError, is_onion

DEFAULT_USER_AGENT: Final = "SentinelForge/0.1 (defensive-security-monitor)"

_DISALLOW_ALL: Final = ("User-agent: *", "Disallow: /")

# (status code, body text); raises on a transport failure.
RobotsFetcher = Callable[[str], Awaitable[tuple[int, str]]]


def robots_url(url: str) -> str:
    parsed = httpx.URL(url)
    return str(parsed.copy_with(path="/robots.txt", query=None, fragment=None))


def _origin(url: str) -> str:
    parsed = httpx.URL(url)
    port = f":{parsed.port}" if parsed.port is not None else ""
    return f"{parsed.scheme}://{parsed.host}{port}"


class RobotsPolicy:
    def __init__(
        self,
        fetch: RobotsFetcher,
        *,
        user_agent: str = DEFAULT_USER_AGENT,
        ttl_seconds: float = 86_400.0,
        error_ttl_seconds: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._fetch = fetch
        self.user_agent = user_agent
        self._ttl = ttl_seconds
        self._error_ttl = error_ttl_seconds
        self._clock = clock
        self._cache: dict[str, tuple[float, urllib.robotparser.RobotFileParser]] = {}

    async def allowed(self, url: str) -> bool:
        if is_onion(url):
            return True
        origin = _origin(url)
        now = self._clock()
        cached = self._cache.get(origin)
        if cached is not None and now < cached[0]:
            return cached[1].can_fetch(self.user_agent, url)
        parser, ttl = await self._load(url)
        self._cache[origin] = (now + ttl, parser)
        return parser.can_fetch(self.user_agent, url)

    async def _load(self, url: str) -> tuple[urllib.robotparser.RobotFileParser, float]:
        parser = urllib.robotparser.RobotFileParser()
        try:
            status, text = await self._fetch(robots_url(url))
        except TorError:
            raise
        except Exception:
            parser.parse(_DISALLOW_ALL)
            return parser, self._error_ttl
        if status >= 500:
            parser.parse(_DISALLOW_ALL)
            return parser, self._error_ttl
        if status >= 400:
            parser.parse([])
            return parser, self._ttl
        parser.parse(text.splitlines())
        return parser, self._ttl
