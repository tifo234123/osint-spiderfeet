"""Per-host politeness: at most one request per host every ``delay_seconds``.

The store hands out reservations rather than answering "may I go now?": each caller
atomically claims the next free slot ``max(now, last + delay)`` and sleeps until it. Callers
on different workers therefore serialize without polling, and a burst of N callers is spread
over N slots instead of racing for one.
"""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Awaitable, Callable
from typing import Any, Final, Protocol

from sentinelforge_shared.tor import target_host

KEY_PREFIX: Final = "politeness"
# A key outlives its last reservation by this much so an idle host's state expires.
_IDLE_GRACE_MS: Final = 60_000

# KEYS[1] = host key; ARGV = now_ms, delay_ms, ttl_ms. Returns the reserved slot in ms.
_RESERVE_LUA: Final = """
local now = tonumber(ARGV[1])
local delay = tonumber(ARGV[2])
local last = tonumber(redis.call('GET', KEYS[1]) or '-1')
local slot = now
if last >= 0 and last + delay > now then
    slot = last + delay
end
redis.call('SET', KEYS[1], slot, 'PX', (slot - now) + tonumber(ARGV[3]))
return slot
"""


class PolitenessTimeoutError(Exception):
    def __init__(self, host: str, wait_seconds: float, max_wait_seconds: float) -> None:
        self.host = host
        self.wait_seconds = wait_seconds
        self.max_wait_seconds = max_wait_seconds
        super().__init__(
            f"next slot for {host} is {wait_seconds:.1f}s away, over the "
            f"{max_wait_seconds:.1f}s limit"
        )


class PolitenessStore(Protocol):
    async def reserve(self, key: str, delay_seconds: float, now: float) -> float:
        """Atomically claims the next slot of ``key``; returns its time (same clock as now)."""
        ...

    async def aclose(self) -> None: ...


class InMemoryPolitenessStore:
    """Process-local store; correct within one worker process only."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last: dict[str, float] = {}

    async def reserve(self, key: str, delay_seconds: float, now: float) -> float:
        with self._lock:
            last = self._last.get(key)
            slot = now if last is None else max(now, last + delay_seconds)
            self._last[key] = slot
            return slot

    async def aclose(self) -> None:
        return None


class RedisPolitenessStore:
    """Shared store over ``redis.asyncio``; the reservation is one Lua script, so atomic.

    Times travel as integer milliseconds of the caller's clock, which must be wall time
    shared by every worker (``time.time``), never ``time.monotonic``."""

    def __init__(self, redis_client: Any) -> None:
        self._redis = redis_client

    async def reserve(self, key: str, delay_seconds: float, now: float) -> float:
        now_ms = int(now * 1000)
        delay_ms = max(0, int(delay_seconds * 1000))
        slot_ms = await self._redis.eval(_RESERVE_LUA, 1, key, now_ms, delay_ms, _IDLE_GRACE_MS)
        return int(slot_ms) / 1000.0

    async def aclose(self) -> None:
        await self._redis.aclose()


class PerHostPolitenessLimiter:
    def __init__(
        self,
        store: PolitenessStore,
        delay_seconds: float,
        *,
        namespace: str = "default",
        max_wait_seconds: float | None = None,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        if delay_seconds < 0:
            raise ValueError("politeness delay must be >= 0")
        self.delay_seconds = float(delay_seconds)
        self.namespace = namespace
        self.max_wait_seconds = max_wait_seconds
        self._store = store
        self._clock = clock
        self._sleep = sleep

    def key(self, url_or_host: str) -> str:
        return f"{KEY_PREFIX}:{self.namespace}:{target_host(url_or_host)}"

    async def acquire(self, url_or_host: str) -> float:
        """Waits for the host's next slot and returns the seconds waited.

        With ``max_wait_seconds`` set, a slot further away raises ``PolitenessTimeoutError``;
        the slot stays reserved, which only delays the host's next caller."""
        now = self._clock()
        slot = await self._store.reserve(self.key(url_or_host), self.delay_seconds, now)
        wait = max(0.0, slot - now)
        if self.max_wait_seconds is not None and wait > self.max_wait_seconds:
            raise PolitenessTimeoutError(target_host(url_or_host), wait, self.max_wait_seconds)
        if wait > 0:
            await self._sleep(wait)
        return wait
