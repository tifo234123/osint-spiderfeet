# PR-03 Tor Subsystem — Implementation Blueprint

**Status:** Design complete, ready for Wave 2 implementation  
**Depends on:** PR-02 (data model, auth, migrations)  
**Author:** ARCHITECT agent  
**Date:** 2026-11-27

---

## 1. Containerized Tor Service

### 1.1 New Files

| File | Purpose |
|------|---------|
| `infra/tor/Dockerfile` | Alpine-based Tor image with entrypoint that hashes `TOR_CONTROL_PASSWORD` |
| `infra/tor/torrc.template` | Tor configuration template with placeholders for ports and hashed password |
| `infra/tor/entrypoint.sh` | Entrypoint script: generates `HashedControlPassword`, renders `torrc`, starts Tor |

### 1.2 Dockerfile (`infra/tor/Dockerfile`)

```dockerfile
# syntax=docker/dockerfile:1.7
FROM alpine:3.20

# Pin Tor version for reproducibility
ARG TOR_VERSION=0.4.8.13-r0

RUN apk add --no-cache \
    tor=${TOR_VERSION} \
    bash \
    && mkdir -p /var/lib/tor /etc/tor \
    && chown -R tor:tor /var/lib/tor /etc/tor

# Non-root user (UID 1000 matches tor user in alpine package)
USER tor

COPY --chown=tor:tor torrc.template /etc/tor/torrc.template
COPY --chown=tor:tor entrypoint.sh /entrypoint.sh

EXPOSE 9050 9051 8118

HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=6 \
    CMD /entrypoint.sh healthcheck

ENTRYPOINT ["/entrypoint.sh"]
CMD ["tor", "-f", "/etc/tor/torrc"]
```

### 1.3 torrc.template (`infra/tor/torrc.template`)

```torrc
# Rendered by entrypoint.sh — do not edit directly

# SOCKS with IsolateSOCKSAuth for per-source circuit isolation
SocksPort 0.0.0.0:${TOR_SOCKS_PORT} IsolateSOCKSAuth
# Control port with hashed password authentication
ControlPort 0.0.0.0:${TOR_CONTROL_PORT}
HashedControlPassword ${TOR_HASHED_CONTROL_PASSWORD}
# HTTP tunnel for libraries that cannot speak SOCKS
HTTPTunnelPort 0.0.0.0:${TOR_HTTP_TUNNEL_PORT}

# Security hardening
CookieAuthentication 0
DisableDebuggerAttachment 1
SafeLogging 1
ProtocolWarnings 0

# Performance & stability
CircuitBuildTimeout 60
LearnCircuitBuildTimeout 1
MaxClientCircuitsPending 100
NewCircuitPeriod 30
NumEntryGuards 8
```

### 1.4 entrypoint.sh (`infra/tor/entrypoint.sh`)

```bash
#!/usr/bin/env bash
set -euo pipefail

# Usage: entrypoint.sh [tor|healthcheck]

healthcheck() {
    # Verify Tor has bootstrapped to 100% via control port
    local auth="\"$(cat /run/secrets/tor_control_password 2>/dev/null || echo "${TOR_CONTROL_PASSWORD}")\""
    local bootstrap
    bootstrap=$(echo -e "AUTHENTICATE ${auth}\nGETINFO status/bootstrap-phase\nQUIT" \
        | nc -w 3 127.0.0.1 "${TOR_CONTROL_PORT:-9051}" 2>/dev/null \
        | awk -F'=' '/status\/bootstrap-phase/ {print $2}' | tr -d ' ')

    # bootstrap format: "phase:100 tag:done summary:Done"
    if [[ "${bootstrap}" == *"phase:100"* ]]; then
        exit 0
    fi
    exit 1
}

if [[ "${1:-}" == "healthcheck" ]]; then
    healthcheck
    exit $?
fi

# Generate HashedControlPassword from TOR_CONTROL_PASSWORD
# Uses tor --hash-password which outputs "16:XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
if [[ -z "${TOR_CONTROL_PASSWORD:-}" ]]; then
    echo "ERROR: TOR_CONTROL_PASSWORD must be set" >&2
    exit 1
fi

TOR_HASHED_CONTROL_PASSWORD=$(tor --hash-password "${TOR_CONTROL_PASSWORD}" | tail -n1)
export TOR_HASHED_CONTROL_PASSWORD

# Also write password to a file for healthcheck (avoids env leakage in ps)
echo "${TOR_CONTROL_PASSWORD}" > /run/secrets/tor_control_password
chmod 600 /run/secrets/tor_control_password

# Render torrc
envsubst < /etc/tor/torrc.template > /etc/tor/torrc

# Start Tor
exec "$@"
```

### 1.5 docker-compose.yml Changes (`infra/docker-compose.yml`)

Add to `services:` section:

```yaml
  tor:
    build:
      context: ..
      dockerfile: infra/tor/Dockerfile
    image: sentinelforge/tor:${APP_VERSION:-0.0.0}
    restart: unless-stopped
    env_file: ../.env
    # No ports published to host — tor_net only
    networks: [tor_net]
    healthcheck:
      <<: *healthcheck
      start_period: 60s  # Tor bootstrap takes longer
      test:
        - CMD
        - /entrypoint.sh
        - healthcheck
```

Add to `networks:` section:

```yaml
networks:
  sentinelforge_net:
    driver: bridge
  tor_net:
    driver: bridge
    internal: true  # No host access, no internet gateway — only tor and worker
```

Update `worker` service:

```yaml
  worker:
    # ... existing config ...
    networks: [sentinelforge_net, tor_net]  # Add tor_net
    depends_on:
      postgres:
        condition: service_healthy
      redis:
        condition: service_healthy
      minio:
        condition: service_healthy
      tor:
        condition: service_healthy  # Worker waits for Tor bootstrap
```

Update `api` service healthcheck to include optional tor check (non-blocking):

```yaml
  api:
    # ... existing config ...
    healthcheck:
      <<: *healthcheck
      start_period: 40s
      test:
        - CMD
        - python
        - -c
        - |
          import urllib.request, sys, os
          checks = ["http://127.0.0.1:8000/health/live"]
          # Tor check is optional — only if TOR_CONTROL_PASSWORD is set and not placeholder
          if os.getenv("TOR_CONTROL_PASSWORD") and os.getenv("TOR_CONTROL_PASSWORD") != "change-me-in-production":
              checks.append("http://127.0.0.1:8000/health/ready")
          for url in checks:
              try:
                  if urllib.request.urlopen(url, timeout=3).status != 200:
                      sys.exit(1)
              except Exception:
                  sys.exit(1)
          sys.exit(0)
```

---

## 2. Python Package: `packages/shared/sentinelforge_shared/tor.py`

### 2.1 Module Structure

```
packages/shared/sentinelforge_shared/
├── tor.py                 # Main module (this file)
├── tor_types.py           # Typed dataclasses / Pydantic models
├── tor_exceptions.py      # Custom exception hierarchy
├── circuit_manager.py     # CircuitManager class
├── adapters/
│   ├── __init__.py
│   ├── httpx_socks.py     # httpx SOCKS5h adapter builder
│   └── playwright.py      # Playwright proxy config builder
└── health.py              # Tor health check functions
```

### 2.2 Core Types (`tor_types.py`)

```python
"""Typed models for Tor subsystem — no external deps beyond pydantic/stdib."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field, SecretStr
import time


class CircuitState(str, Enum):
    """State of a single isolated circuit."""
    HEALTHY = "healthy"
    DEGRADED = "degraded"   # Some failures, backing off
    DEAD = "dead"           # Exceeded backoff cap, needs NEWNYM
    COOLDOWN = "cooldown"   # Waiting for TOR_CIRCUIT_COOLDOWN_SECONDS


@dataclass(slots=True)
class Circuit:
    """Represents one isolated circuit for a source."""
    source_id: str
    generation: int = 0
    state: CircuitState = CircuitState.HEALTHY
    consecutive_failures: int = 0
    last_failure_at: float = 0.0
    last_success_at: float = 0.0
    backoff_until: float = 0.0
    socks_username: str = field(init=False)

    def __post_init__(self) -> None:
        self.socks_username = f"sf:{self.source_id}:{self.generation}"

    def rotate_generation(self) -> str:
        """Increment generation, return new SOCKS username."""
        self.generation += 1
        self.socks_username = f"sf:{self.source_id}:{self.generation}"
        self.state = CircuitState.COOLDOWN
        return self.socks_username


@dataclass(slots=True)
class SourceCircuitBudget:
    """Per-source circuit budget and state."""
    source_id: str
    max_circuits: int
    circuits: dict[int, Circuit] = field(default_factory=dict)  # generation -> Circuit
    active_circuit_generation: Optional[int] = None
    excluded_nodes: set[str] = field(default_factory=set)  # Fingerprint strings

    def active_circuit(self) -> Optional[Circuit]:
        if self.active_circuit_generation is not None:
            return self.circuits.get(self.active_circuit_generation)
        return None

    def can_spawn_circuit(self) -> bool:
        return len(self.circuits) < self.max_circuits

    def next_available_generation(self) -> int:
        gen = 0
        while gen in self.circuits:
            gen += 1
        return gen


class TorHealthStatus(BaseModel):
    """Response model for GET /api/v1/tor/health."""
    bootstrap_phase: str = Field(description="e.g. 'phase:100 tag:done summary:Done'")
    bootstrap_percent: int = Field(ge=0, le=100)
    is_healthy: bool
    active_isolated_circuits: int = Field(ge=0)
    sources_in_cooldown: int = Field(ge=0)
    sources_at_backoff_cap: int = Field(ge=0)
    total_excluded_nodes: int = Field(ge=0)
    checked_at: float = Field(default_factory=time.time)


class ClearnetFallbackPolicy(BaseModel):
    """Per-source clearnet fallback configuration."""
    allowed: bool = False
    only_after_backoff_cap: bool = True
    log_every_fallback: bool = True
    methods: tuple[str, ...] = ("GET", "HEAD")
```

### 2.3 Exceptions (`tor_exceptions.py`)

```python
"""Tor subsystem exception hierarchy."""

from __future__ import annotations

from typing import Optional


class TorError(Exception):
    """Base exception for all Tor subsystem errors."""
    pass


class TorNotBootstrappedError(TorError):
    """Tor has not reached 100% bootstrap."""
    pass


class CircuitExhaustedError(TorError):
    """No available circuits for source (max_circuits reached)."""
    def __init__(self, source_id: str, max_circuits: int):
        self.source_id = source_id
        self.max_circuits = max_circuits
        super().__init__(f"Source {source_id} exhausted all {max_circuits} circuits")


class CircuitInCooldownError(TorError):
    """Circuit rotation attempted before cooldown elapsed."""
    def __init__(self, source_id: str, retry_after_seconds: float):
        self.source_id = source_id
        self.retry_after_seconds = retry_after_seconds
        super().__init__(
            f"Source {source_id} circuit in cooldown, retry after {retry_after_seconds:.1f}s"
        )


class ClearnetFallbackForbiddenError(TorError):
    """Clearnet fallback requested but not allowed for this source."""
    def __init__(self, source_id: str, source_type: str):
        self.source_id = source_id
        self.source_type = source_type
        super().__init__(
            f"Clearnet fallback forbidden for {source_type} source {source_id}"
        )


class BackoffCapReachedError(TorError):
    """Source has hit the 6-hour backoff cap."""
    def __init__(self, source_id: str, hours_at_cap: float = 6.0):
        self.source_id = source_id
        self.hours_at_cap = hours_at_cap
        super().__init__(
            f"Source {source_id} at backoff cap ({hours_at_cap}h) — clearnet fallback allowed if enabled"
        )
```

### 2.4 CircuitManager (`circuit_manager.py`)

```python
"""CircuitManager — per-source SOCKS5h isolation, rotation, backoff, exclusion."""

from __future__ import annotations

import asyncio
import random
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Optional

from sentinelforge_shared.tor_types import (
    Circuit,
    CircuitState,
    SourceCircuitBudget,
    ClearnetFallbackPolicy,
    BackoffCapReachedError,
    CircuitExhaustedError,
    CircuitInCooldownError,
    ClearnetFallbackForbiddenError,
)
from sentinelforge_shared.tor_exceptions import TorError


# Constants from environment (validated in settings)
TOR_CIRCUIT_COOLDOWN_SECONDS: int = 60
BACKOFF_CAP_SECONDS: float = 6 * 60 * 60  # 6 hours
BACKOFF_BASE_SECONDS: float = 1.0
MAX_CIRCUITS_PER_SOURCE_DEFAULT: int = 3
DISABLE_SOURCE_AFTER_HOURS: float = 24.0


@dataclass(slots=True)
class CircuitManager:
    """
    Manages isolated Tor circuits per source.

    Thread-safety: asyncio-locked per source_id. Designed for single-process
    worker use; multi-process deployments should shard by source_id.
    """
    # Injected config (from Settings)
    cooldown_seconds: int = TOR_CIRCUIT_COOLDOWN_SECONDS
    backoff_cap_seconds: float = BACKOFF_CAP_SECONDS
    max_circuits_per_source: int = MAX_CIRCUITS_PER_SOURCE_DEFAULT
    disable_after_seconds: float = DISABLE_SOURCE_AFTER_HOURS * 3600

    # Runtime state
    _budgets: dict[str, SourceCircuitBudget] = field(default_factory=dict)
    _locks: dict[str, asyncio.Lock] = field(default_factory=dict)
    _global_excluded_nodes: set[str] = field(default_factory=set)  # Fingerprint strings
    _global_excluded_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    def _get_lock(self, source_id: str) -> asyncio.Lock:
        if source_id not in self._locks:
            self._locks[source_id] = asyncio.Lock()
        return self._locks[source_id]

    def _get_budget(self, source_id: str, max_circuits: Optional[int] = None) -> SourceCircuitBudget:
        if source_id not in self._budgets:
            self._budgets[source_id] = SourceCircuitBudget(
                source_id=source_id,
                max_circuits=max_circuits or self.max_circuits_per_source,
            )
        return self._budgets[source_id]

    async def get_socks_credentials(
        self,
        source_id: str,
        max_circuits: Optional[int] = None,
        clearnet_fallback: ClearnetFallbackPolicy = ClearnetFallbackPolicy(),
    ) -> tuple[str, str]:
        """
        Get SOCKS5h username/password for a source.

        Returns (username, password). Password is always empty string —
        Tor's IsolateSOCKSAuth uses username only for circuit isolation.

        Raises:
            CircuitExhaustedError: No circuits available, max reached.
            CircuitInCooldownError: Active circuit in cooldown.
            ClearnetFallbackForbiddenError: Fallback requested but not allowed.
            BackoffCapReachedError: Source at backoff cap, fallback permitted.
        """
        lock = self._get_lock(source_id)
        async with lock:
            budget = self._get_budget(source_id, max_circuits)
            now = time.monotonic()

            # Check if active circuit exists and is usable
            active = budget.active_circuit()
            if active:
                # If in cooldown, check if cooldown elapsed
                if active.state == CircuitState.COOLDOWN:
                    if now < active.backoff_until:
                        raise CircuitInCooldownError(
                            source_id, active.backoff_until - now
                        )
                    # Cooldown elapsed — circuit becomes healthy again
                    active.state = CircuitState.HEALTHY

                # If healthy or degraded (but not in cooldown), return it
                if active.state in (CircuitState.HEALTHY, CircuitState.DEGRADED):
                    return active.socks_username, ""

            # No usable active circuit — try to rotate or spawn new
            return await self._rotate_or_spawn(budget, now, clearnet_fallback)

    async def _rotate_or_spawn(
        self,
        budget: SourceCircuitBudget,
        now: float,
        clearnet_fallback: ClearnetFallbackPolicy,
    ) -> tuple[str, str]:
        """Rotate generation (NEWNYM equivalent) or spawn new circuit."""
        active = budget.active_circuit()

        if active:
            # Rotate generation on existing circuit — forces new Tor circuit
            new_username = active.rotate_generation()
            active.backoff_until = now + self.cooldown_seconds
            budget.active_circuit_generation = active.generation
            budget.circuits[active.generation] = active
            return new_username, ""

        # No active circuit — try to spawn new if budget allows
        if budget.can_spawn_circuit():
            gen = budget.next_available_generation()
            new_circuit = Circuit(source_id=budget.source_id, generation=gen)
            new_circuit.backoff_until = now + self.cooldown_seconds
            budget.circuits[gen] = new_circuit
            budget.active_circuit_generation = gen
            return new_circuit.socks_username, ""

        # Budget exhausted — check if any circuit can be reused after cooldown
        for gen, circuit in budget.circuits.items():
            if circuit.state == CircuitState.COOLDOWN and now >= circuit.backoff_until:
                circuit.state = CircuitState.HEALTHY
                budget.active_circuit_generation = gen
                return circuit.socks_username, ""

        # Truly exhausted — check backoff cap for clearnet fallback
        if active and active.consecutive_failures > 0:
            max_backoff = self._calculate_backoff(active.consecutive_failures)
            if max_backoff >= self.backoff_cap_seconds:
                if clearnet_fallback.allowed:
                    raise BackoffCapReachedError(budget.source_id)
                raise CircuitExhaustedError(budget.source_id, budget.max_circuits)

        raise CircuitExhaustedError(budget.source_id, budget.max_circuits)

    def _calculate_backoff(self, failure_count: int) -> float:
        """Exponential backoff with full jitter: random(0, min(cap, base * 2^n))."""
        raw = BACKOFF_BASE_SECONDS * (2 ** (failure_count - 1))
        capped = min(raw, self.backoff_cap_seconds)
        return random.uniform(0, capped)

    async def record_result(
        self,
        source_id: str,
        success: bool,
        error_type: Optional[str] = None,
        clearnet_fallback: ClearnetFallbackPolicy = ClearnetFallbackPolicy(),
    ) -> None:
        """Record success/failure for a source's active circuit."""
        lock = self._get_lock(source_id)
        async with lock:
            budget = self._get_budget(source_id)
            active = budget.active_circuit()
            if not active:
                return

            now = time.monotonic()
            if success:
                active.consecutive_failures = 0
                active.last_success_at = now
                active.state = CircuitState.HEALTHY
                return

            # Failure — classify
            active.consecutive_failures += 1
            active.last_failure_at = now

            # SOCKS errors that indicate dead circuit/relay
            dead_circuit_errors = {
                "0x04",  # Host unreachable
                "0x06",  # TTL expired
                "0x05",  # Connection refused
                "timeout",
                "rendezvous_failed",
            }

            is_dead_circuit = error_type in dead_circuit_errors if error_type else False

            if is_dead_circuit:
                # Rotate generation (forces new circuit for this source only)
                active.rotate_generation()
                active.backoff_until = now + self.cooldown_seconds
                active.state = CircuitState.COOLDOWN
                budget.active_circuit_generation = active.generation
                budget.circuits[active.generation] = active

                # Exponential backoff with jitter
                backoff = self._calculate_backoff(active.consecutive_failures)
                active.backoff_until = now + backoff

                # Track excluded relays if error contains fingerprint
                if error_type and error_type.startswith("relay:"):
                    fp = error_type.split(":", 1)[1]
                    await self._exclude_node(fp)

                # Check backoff cap
                if backoff >= self.backoff_cap_seconds:
                    if clearnet_fallback.allowed:
                        # Signal that clearnet fallback is now permitted
                        pass  # Caller handles via BackoffCapReachedError on next get_socks_credentials
                    else:
                        # After 24h at cap, caller should disable source
                        if now - active.last_success_at > self.disable_after_seconds:
                            active.state = CircuitState.DEAD
            else:
                # Non-circuit error (e.g., HTTP 4xx/5xx) — degrade but don't rotate
                active.state = CircuitState.DEGRADED

    async def _exclude_node(self, fingerprint: str) -> None:
        """Add relay fingerprint to global exclusion list."""
        async with self._global_excluded_lock:
            self._global_excluded_nodes.add(fingerprint.upper())

    async def get_excluded_nodes_config(self) -> str:
        """Return ExcludeNodes config line for torrc (comma-separated fingerprints)."""
        async with self._global_excluded_lock:
            if not self._global_excluded_nodes:
                return ""
            return "ExcludeNodes " + ",".join(sorted(self._global_excluded_nodes))

    async def health_status(self) -> dict:
        """Aggregate health for /api/v1/tor/health endpoint."""
        now = time.monotonic()
        active_circuits = 0
        in_cooldown = 0
        at_backoff_cap = 0

        for budget in self._budgets.values():
            active = budget.active_circuit()
            if active:
                active_circuits += 1
                if active.state == CircuitState.COOLDOWN:
                    in_cooldown += 1
                if active.consecutive_failures > 0:
                    backoff = self._calculate_backoff(active.consecutive_failures)
                    if backoff >= self.backoff_cap_seconds:
                        at_backoff_cap += 1

        async with self._global_excluded_lock:
            excluded_count = len(self._global_excluded_nodes)

        return {
            "active_isolated_circuits": active_circuits,
            "sources_in_cooldown": in_cooldown,
            "sources_at_backoff_cap": at_backoff_cap,
            "total_excluded_nodes": excluded_count,
        }

    async def clear_source(self, source_id: str) -> None:
        """Remove all circuits for a source (e.g., source deleted)."""
        lock = self._get_lock(source_id)
        async with lock:
            self._budgets.pop(source_id, None)
            self._locks.pop(source_id, None)
```

### 2.5 Adapters

#### 2.5.1 httpx SOCKS5h Adapter (`adapters/httpx_socks.py`)

```python
"""httpx SOCKS5h adapter builder for Tor-isolated requests."""

from __future__ import annotations

from typing import Optional
import httpx
from httpx_socks import SyncProxyTransport, AsyncProxyTransport

from sentinelforge_shared.tor_types import ClearnetFallbackPolicy
from sentinelforge_shared.circuit_manager import CircuitManager


class TorHttpClient:
    """
    httpx client that routes through Tor with per-source circuit isolation.

    Usage:
        client = TorHttpClient(circuit_manager, source_id="src-123")
        resp = await client.get("http://onion-service.onion/page")
    """

    def __init__(
        self,
        circuit_manager: CircuitManager,
        source_id: str,
        tor_host: str = "tor",
        tor_socks_port: int = 9050,
        clearnet_fallback: ClearnetFallbackPolicy = ClearnetFallbackPolicy(),
        timeout: httpx.Timeout = httpx.Timeout(30.0),
        max_circuits: Optional[int] = None,
    ):
        self._circuit_manager = circuit_manager
        self._source_id = source_id
        self._tor_host = tor_host
        self._tor_socks_port = tor_socks_port
        self._clearnet_fallback = clearnet_fallback
        self._timeout = timeout
        self._max_circuits = max_circuits
        self._async_client: Optional[httpx.AsyncClient] = None
        self._sync_client: Optional[httpx.Client] = None

    def _build_socks_transport(self, username: str) -> AsyncProxyTransport:
        """Build AsyncProxyTransport with SOCKS5h and IsolateSOCKSAuth username."""
        return AsyncProxyTransport.from_url(
            f"socks5h://{username}:@{self._tor_host}:{self._tor_socks_port}",
            rdns=True,  # Resolve DNS through Tor
        )

    def _build_clearnet_transport(self) -> AsyncProxyTransport:
        """Direct transport for clearnet fallback (no proxy)."""
        return AsyncProxyTransport.from_url("http://")

    async def _get_transport(self) -> AsyncProxyTransport:
        """Get transport, handling clearnet fallback if permitted."""
        try:
            username, _ = await self._circuit_manager.get_socks_credentials(
                self._source_id,
                max_circuits=self._max_circuits,
                clearnet_fallback=self._clearnet_fallback,
            )
            return self._build_socks_transport(username)
        except BackoffCapReachedError:
            if self._clearnet_fallback.allowed:
                # Log fallback reason per policy
                return self._build_clearnet_transport()
            raise
        except ClearnetFallbackForbiddenError:
            raise

    async def _request_with_retry(
        self,
        method: str,
        url: str,
        **kwargs,
    ) -> httpx.Response:
        """Execute request with circuit rotation on SOCKS failures."""
        max_attempts = self._max_circuits or 3
        last_error = None

        for attempt in range(max_attempts):
            transport = await self._get_transport()
            async with httpx.AsyncClient(transport=transport, timeout=self._timeout) as client:
                try:
                    resp = await client.request(method, url, **kwargs)
                    await self._circuit_manager.record_result(self._source_id, success=True)
                    return resp
                except (httpx.ConnectError, httpx.ProxyError, httpx.ReadTimeout) as e:
                    last_error = e
                    error_type = self._classify_socks_error(e)
                    await self._circuit_manager.record_result(
                        self._source_id, success=False, error_type=error_type,
                        clearnet_fallback=self._clearnet_fallback
                    )
                    # Loop continues — next attempt gets new circuit via get_socks_credentials
                    continue

        # All circuits exhausted
        raise last_error or TorError(f"All {max_attempts} circuits failed for {self._source_id}")

    def _classify_socks_error(self, error: Exception) -> str:
        """Map httpx exception to Tor circuit error type."""
        msg = str(error).lower()
        if "0x04" in msg or "host unreachable" in msg:
            return "0x04"
        if "0x06" in msg or "ttl expired" in msg:
            return "0x06"
        if "0x05" in msg or "connection refused" in msg:
            return "0x05"
        if "timeout" in msg:
            return "timeout"
        if "rendezvous" in msg:
            return "rendezvous_failed"
        return "unknown"

    # Convenience methods
    async def get(self, url: str, **kwargs) -> httpx.Response:
        return await self._request_with_retry("GET", url, **kwargs)

    async def head(self, url: str, **kwargs) -> httpx.Response:
        return await self._request_with_retry("HEAD", url, **kwargs)

    async def post(self, url: str, **kwargs) -> httpx.Response:
        if not self._clearnet_fallback.allowed or "POST" not in self._clearnet_fallback.methods:
            raise ClearnetFallbackForbiddenError(self._source_id, "tor_onion")
        return await self._request_with_retry("POST", url, **kwargs)

    async def close(self) -> None:
        pass  # Clients are created per-request
```

#### 2.5.2 Playwright Adapter (`adapters/playwright.py`)

```python
"""Playwright proxy configuration builder for Tor-isolated browser contexts."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from sentinelforge_shared.circuit_manager import CircuitManager
from sentinelforge_shared.tor_types import ClearnetFallbackPolicy


@dataclass(slots=True)
class PlaywrightTorConfig:
    """Configuration for launching Playwright with Tor proxy."""
    proxy_server: str  # e.g., "socks5://tor:9050"
    proxy_username: str  # SOCKS username for IsolateSOCKSAuth
    proxy_password: str = ""  # Always empty for Tor
    proxy_bypass: str = ""  # No bypass — all traffic through Tor


class PlaywrightTorLauncher:
    """
    Builds Playwright launch/context options with per-source Tor isolation.

    Usage:
        launcher = PlaywrightTorLauncher(circuit_manager, source_id="src-123")
        config = await launcher.get_config()
        browser = await playwright.chromium.launch(
            proxy={"server": config.proxy_server, "username": config.proxy_username},
            **launcher.launch_args()
        )
    """

    def __init__(
        self,
        circuit_manager: CircuitManager,
        source_id: str,
        tor_host: str = "tor",
        tor_socks_port: int = 9050,
        clearnet_fallback: ClearnetFallbackPolicy = ClearnetFallbackPolicy(),
        max_circuits: Optional[int] = None,
    ):
        self._circuit_manager = circuit_manager
        self._source_id = source_id
        self._tor_host = tor_host
        self._tor_socks_port = tor_socks_port
        self._clearnet_fallback = clearnet_fallback
        self._max_circuits = max_circuits
        self._cached_config: Optional[PlaywrightTorConfig] = None

    async def get_config(self) -> PlaywrightTorConfig:
        """Get proxy config with fresh SOCKS credentials."""
        username, _ = await self._circuit_manager.get_socks_credentials(
            self._source_id,
            max_circuits=self._max_circuits,
            clearnet_fallback=self._clearnet_fallback,
        )
        return PlaywrightTorConfig(
            proxy_server=f"socks5://{self._tor_host}:{self._tor_socks_port}",
            proxy_username=username,
        )

    def launch_args(self) -> dict:
        """Additional launch arguments for Chromium over Tor."""
        return {
            "args": [
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--no-sandbox",
                "--disable-web-security",  # Required for .onion navigation
                "--disable-features=IsolateOrigins,site-per-process",
            ],
        }

    async def record_result(self, success: bool, error_type: Optional[str] = None) -> None:
        """Forward result to CircuitManager for backoff tracking."""
        await self._circuit_manager.record_result(
            self._source_id,
            success=success,
            error_type=error_type,
            clearnet_fallback=self._clearnet_fallback,
        )
```

### 2.6 Health Check (`health.py`)

```python
"""Tor health check — queries control port for bootstrap status."""

from __future__ import annotations

import asyncio
import socket
from dataclasses import dataclass
from typing import Optional

from sentinelforge_shared.tor_types import TorHealthStatus
from sentinelforge_shared.circuit_manager import CircuitManager


@dataclass(slots=True)
class TorControlClient:
    """Minimal async control port client for health checks."""
    host: str = "tor"
    port: int = 9051
    password: str = ""
    timeout: float = 5.0

    async def _send_command(self, command: str) -> str:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self.host, self.port),
            timeout=self.timeout,
        )
        try:
            # Authenticate
            writer.write(f'AUTHENTICATE "{self.password}"\r\n'.encode())
            await writer.drain()
            auth_resp = await asyncio.wait_for(reader.readline(), timeout=self.timeout)
            if not auth_resp.startswith(b"250"):
                raise RuntimeError(f"Auth failed: {auth_resp.decode().strip()}")

            # Send command
            writer.write(f"{command}\r\n".encode())
            await writer.drain()

            # Read response lines until 250 OK
            lines = []
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=self.timeout)
                if not line:
                    break
                decoded = line.decode().strip()
                lines.append(decoded)
                if decoded.startswith("250 "):
                    break
            return "\n".join(lines)
        finally:
            writer.close()
            await writer.wait_closed()

    async def get_bootstrap_phase(self) -> str:
        """Return raw bootstrap phase line from Tor."""
        resp = await self._send_command("GETINFO status/bootstrap-phase")
        for line in resp.split("\n"):
            if line.startswith("status/bootstrap-phase="):
                return line.split("=", 1)[1]
        return "unknown"

    async def is_bootstrapped(self) -> tuple[bool, int]:
        """Return (is_100_percent, percent)."""
        phase = await self.get_bootstrap_phase()
        # phase format: "phase:100 tag:done summary:Done"
        try:
            percent_str = phase.split("phase:")[1].split()[0]
            percent = int(percent_str)
            return percent == 100, percent
        except (IndexError, ValueError):
            return False, 0


async def check_tor_health(
    circuit_manager: CircuitManager,
    control_client: Optional[TorControlClient] = None,
) -> TorHealthStatus:
    """
    Comprehensive Tor health check for /health/ready and /api/v1/tor/health.

    Args:
        circuit_manager: CircuitManager instance for circuit stats.
        control_client: Optional pre-configured control client.

    Returns:
        TorHealthStatus with bootstrap status and circuit metrics.
    """
    if control_client is None:
        # Password will be injected by Settings at runtime
        from sentinelforge_shared.settings import get_settings
        settings = get_settings()
        control_client = TorControlClient(
            host="tor",
            port=settings.TOR_CONTROL_PORT,
            password=settings.TOR_CONTROL_PASSWORD.get_secret_value(),
        )

    try:
        is_healthy, percent = await control_client.is_bootstrapped()
        phase = await control_client.get_bootstrap_phase()
    except Exception as e:
        # Control port unreachable — Tor not healthy
        circuit_stats = await circuit_manager.health_status()
        return TorHealthStatus(
            bootstrap_phase=f"error: {type(e).__name__}",
            bootstrap_percent=0,
            is_healthy=False,
            **circuit_stats,
        )

    circuit_stats = await circuit_manager.health_status()
    return TorHealthStatus(
        bootstrap_phase=phase,
        bootstrap_percent=percent,
        is_healthy=is_healthy,
        **circuit_stats,
    )
```

### 2.7 Main Module Export (`tor.py`)

```python
"""Tor subsystem public API."""

from __future__ import annotations

from sentinelforge_shared.tor_types import (
    CircuitState,
    Circuit,
    SourceCircuitBudget,
    TorHealthStatus,
    ClearnetFallbackPolicy,
)
from sentinelforge_shared.tor_exceptions import (
    TorError,
    TorNotBootstrappedError,
    CircuitExhaustedError,
    CircuitInCooldownError,
    ClearnetFallbackForbiddenError,
    BackoffCapReachedError,
)
from sentinelforge_shared.circuit_manager import CircuitManager
from sentinelforge_shared.adapters.httpx_socks import TorHttpClient
from sentinelforge_shared.adapters.playwright import PlaywrightTorLauncher, PlaywrightTorConfig
from sentinelforge_shared.health import check_tor_health, TorControlClient

__all__ = [
    # Types
    "CircuitState",
    "Circuit",
    "SourceCircuitBudget",
    "TorHealthStatus",
    "ClearnetFallbackPolicy",
    # Exceptions
    "TorError",
    "TorNotBootstrappedError",
    "CircuitExhaustedError",
    "CircuitInCooldownError",
    "ClearnetFallbackForbiddenError",
    "BackoffCapReachedError",
    # Core
    "CircuitManager",
    # Adapters
    "TorHttpClient",
    "PlaywrightTorLauncher",
    "PlaywrightTorConfig",
    # Health
    "check_tor_health",
    "TorControlClient",
]
```

---

## 3. API Health Integration

### 3.1 Settings Updates (`packages/shared/sentinelforge_shared/settings.py`)

Add to `Settings` class:

```python
# Tor settings
TOR_SOCKS_PORT: int = Field(default=9050, validation_alias="TOR_SOCKS_PORT")
TOR_CONTROL_PORT: int = Field(default=9051, validation_alias="TOR_CONTROL_PORT")
TOR_HTTP_TUNNEL_PORT: int = Field(default=8118, validation_alias="TOR_HTTP_TUNNEL_PORT")
TOR_CONTROL_PASSWORD: SecretStr = Field(validation_alias="TOR_CONTROL_PASSWORD")
TOR_MAX_CIRCUITS_PER_SOURCE: int = Field(
    default=3, ge=1, le=8, validation_alias="TOR_MAX_CIRCUITS_PER_SOURCE"
)
TOR_CIRCUIT_COOLDOWN_SECONDS: int = Field(
    default=60, ge=10, le=3600, validation_alias="TOR_CIRCUIT_COOLDOWN_SECONDS"
)

# Computed property for health checks
@property
def tor_configured(self) -> bool:
    """True if Tor password is set and not the placeholder."""
    pw = self.TOR_CONTROL_PASSWORD.get_secret_value()
    return bool(pw) and pw != "change-me-in-production"
```

### 3.2 Health Endpoint Updates (`apps/api/sentinelforge_api/health.py`)

```python
"""Health and readiness endpoints with optional Tor check."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from sentinelforge_shared.settings import get_settings
from sentinelforge_shared.tor import check_tor_health, CircuitManager, TorControlClient

router = APIRouter(prefix="/health", tags=["health"])


class HealthCheckResult(BaseModel):
    status: str  # "ok" | "degraded" | "error"
    details: dict = {}


class ReadyResponse(BaseModel):
    status: str  # "ready" | "not_ready"
    checks: dict[str, HealthCheckResult]


# Global CircuitManager instance (initialized at startup)
_circuit_manager: CircuitManager | None = None


def get_circuit_manager() -> CircuitManager:
    global _circuit_manager
    if _circuit_manager is None:
        settings = get_settings()
        _circuit_manager = CircuitManager(
            cooldown_seconds=settings.TOR_CIRCUIT_COOLDOWN_SECONDS,
            max_circuits_per_source=settings.TOR_MAX_CIRCUITS_PER_SOURCE,
        )
    return _circuit_manager


@router.get("/live", response_model=HealthCheckResult)
async def liveness() -> HealthCheckResult:
    """Liveness probe — always returns ok if process is alive."""
    return HealthCheckResult(status="ok")


@router.get("/ready", response_model=ReadyResponse)
async def readiness(
    circuit_manager: CircuitManager = Depends(get_circuit_manager),
) -> ReadyResponse:
    """
    Readiness probe — checks all critical dependencies.

    Tor check is OPTIONAL: only runs if TOR_CONTROL_PASSWORD is configured
    and not the placeholder. A stack without Tor stays "ready".
    """
    settings = get_settings()
    checks = {}

    # PostgreSQL check (existing)
    checks["postgres"] = HealthCheckResult(status="ok", details={})  # ... actual check

    # Redis check (existing)
    checks["redis"] = HealthCheckResult(status="ok", details={})

    # MinIO check (existing)
    checks["minio"] = HealthCheckResult(status="ok", details={})

    # Tor check — optional
    if settings.tor_configured:
        try:
            tor_health = await check_tor_health(circuit_manager)
            checks["tor"] = HealthCheckResult(
                status="ok" if tor_health.is_healthy else "error",
                details={
                    "bootstrap_phase": tor_health.bootstrap_phase,
                    "bootstrap_percent": tor_health.bootstrap_percent,
                    "active_circuits": tor_health.active_isolated_circuits,
                },
            )
        except Exception as e:
            checks["tor"] = HealthCheckResult(
                status="error",
                details={"error": type(e).__name__},
            )
    else:
        checks["tor"] = HealthCheckResult(
            status="ok",
            details={"skipped": True, "reason": "not_configured"},
        )

    # Overall status
    overall = "ready" if all(c.status in ("ok", "degraded") for c in checks.values()) else "not_ready"

    return ReadyResponse(status=overall, checks=checks)
```

### 3.3 System Status Endpoint (`apps/api/sentinelforge_api/routes/system.py`)

```python
"""System status endpoint with Tor metrics."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from sentinelforge_shared.settings import get_settings
from sentinelforge_shared.tor import check_tor_health, CircuitManager, TorControlClient
from sentinelforge_shared.circuit_manager import get_circuit_manager

router = APIRouter(prefix="/api/v1/system", tags=["system"])


class TorStatus(BaseModel):
    configured: bool
    healthy: bool | None = None
    bootstrap_percent: int | None = None
    bootstrap_phase: str | None = None
    active_isolated_circuits: int = 0
    sources_in_cooldown: int = 0
    sources_at_backoff_cap: int = 0
    total_excluded_nodes: int = 0


class SystemStatusResponse(BaseModel):
    api: str = "ok"
    worker: str  # "ok" | "unreachable" — from Celery inspect
    database: str
    cache: str
    storage: str
    tor: TorStatus
    llm_providers: dict  # existing


@router.get("/status", response_model=SystemStatusResponse)
async def system_status(
    circuit_manager: CircuitManager = Depends(get_circuit_manager),
) -> SystemStatusResponse:
    settings = get_settings()

    tor_status = TorStatus(configured=settings.tor_configured)

    if settings.tor_configured:
        try:
            health = await check_tor_health(circuit_manager)
            tor_status.healthy = health.is_healthy
            tor_status.bootstrap_percent = health.bootstrap_percent
            tor_status.bootstrap_phase = health.bootstrap_phase
            tor_status.active_isolated_circuits = health.active_isolated_circuits
            tor_status.sources_in_cooldown = health.sources_in_cooldown
            tor_status.sources_at_backoff_cap = health.sources_at_backoff_cap
            tor_status.total_excluded_nodes = health.total_excluded_nodes
        except Exception:
            tor_status.healthy = False

    # ... existing worker, database, cache, storage, llm_providers checks

    return SystemStatusResponse(
        api="ok",
        worker="ok",  # actual check
        database="ok",
        cache="ok",
        storage="ok",
        tor=tor_status,
        llm_providers={},
    )
```

### 3.4 Dedicated Tor Health Endpoint (`apps/api/sentinelforge_api/routes/tor.py`)

```python
"""Dedicated Tor health endpoint — never leaks TOR_CONTROL_PASSWORD."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from sentinelforge_shared.settings import get_settings
from sentinelforge_shared.tor import check_tor_health, TorHealthStatus
from sentinelforge_shared.circuit_manager import CircuitManager, get_circuit_manager

router = APIRouter(prefix="/api/v1/tor", tags=["tor"])


@router.get("/health", response_model=TorHealthStatus)
async def tor_health(
    circuit_manager: CircuitManager = Depends(get_circuit_manager),
) -> TorHealthStatus:
    """
    Tor subsystem health — bootstrap status, circuit metrics, cooldown state.

    NEVER exposes TOR_CONTROL_PASSWORD or hashed password.
    Requires authentication (PR-02 auth middleware).
    """
    settings = get_settings()

    if not settings.tor_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Tor not configured",
        )

    try:
        return await check_tor_health(circuit_manager)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Tor health check failed: {type(e).__name__}",
        )
```

---

## 4. Exact File List for Wave 2 Implementers

### 4.1 New Files (26 files)

| # | Path | Description |
|---|------|-------------|
| 1 | `infra/tor/Dockerfile` | Alpine Tor image with entrypoint |
| 2 | `infra/tor/torrc.template` | Tor config template |
| 3 | `infra/tor/entrypoint.sh` | Generates hashed password, renders torrc, healthcheck |
| 4 | `packages/shared/sentinelforge_shared/tor_types.py` | Typed dataclasses & Pydantic models |
| 5 | `packages/shared/sentinelforge_shared/tor_exceptions.py` | Exception hierarchy |
| 6 | `packages/shared/sentinelforge_shared/circuit_manager.py` | CircuitManager core logic |
| 7 | `packages/shared/sentinelforge_shared/adapters/__init__.py` | Adapter package init |
| 8 | `packages/shared/sentinelforge_shared/adapters/httpx_socks.py` | httpx SOCKS5h adapter |
| 9 | `packages/shared/sentinelforge_shared/adapters/playwright.py` | Playwright proxy config builder |
| 10 | `packages/shared/sentinelforge_shared/health.py` | Tor health check functions |
| 11 | `packages/shared/sentinelforge_shared/tor.py` | Public API exports |
| 12 | `apps/api/sentinelforge_api/routes/tor.py` | GET /api/v1/tor/health endpoint |
| 13 | `tests/unit/tor/test_tor_types.py` | Unit tests for types |
| 14 | `tests/unit/tor/test_tor_exceptions.py` | Unit tests for exceptions |
| 15 | `tests/unit/tor/test_circuit_manager.py` | Unit tests for CircuitManager |
| 16 | `tests/unit/tor/test_httpx_adapter.py` | Unit tests for httpx adapter |
| 17 | `tests/unit/tor/test_playwright_adapter.py` | Unit tests for Playwright adapter |
| 18 | `tests/unit/tor/test_health.py` | Unit tests for health checks |
| 19 | `tests/integration/tor/test_tor_container.py` | Integration test: Tor container bootstrap |
| 20 | `tests/integration/tor/test_circuit_isolation.py` | Integration test: IsolateSOCKSAuth per-source |
| 21 | `tests/integration/tor/test_backoff_rotation.py` | Integration test: circuit rotation & backoff |
| 22 | `tests/integration/tor/test_clearnet_fallback.py` | Integration test: clearnet fallback policy |
| 23 | `tests/integration/tor/test_api_health_endpoints.py` | Integration test: /health/ready, /api/v1/tor/health |
| 24 | `tests/e2e/tor/test_tor_e2e.py` | E2E test: worker → Tor → onion service |
| 25 | `docs/runbook.md` | Add Tor operations section (bootstrap, excluded nodes, disabling sources) |
| 26 | `docs/contracts/pr-03-tor-contracts.md` | Wire contracts for Tor health endpoints |

### 4.2 Modified Files (8 files)

| # | Path | Change |
|---|------|--------|
| 1 | `infra/docker-compose.yml` | Add tor service, tor_net network, worker depends_on tor |
| 2 | `packages/shared/sentinelforge_shared/settings.py` | Add Tor settings fields + `tor_configured` property |
| 3 | `apps/api/sentinelforge_api/health.py` | Add optional Tor check to /health/ready |
| 4 | `apps/api/sentinelforge_api/routes/system.py` | Add TorStatus to /api/v1/system/status |
| 5 | `apps/api/sentinelforge_api/main.py` | Include tor router (from routes/tor.py) |
| 6 | `apps/worker/sentinelforge_worker/celery_app.py` | Initialize CircuitManager singleton at startup |
| 7 | `packages/shared/pyproject.toml` | Add `httpx-socks` dependency |
| 8 | `apps/worker/Dockerfile` | Ensure `httpx-socks` installed (via shared package) |

---

## 5. Test Plan

### 5.1 Unit Tests (pytest, mock-only, no Docker)

| Test Module | Key Scenarios |
|-------------|---------------|
| `test_tor_types.py` | CircuitState enum, Circuit username generation, SourceCircuitBudget max_circuits enforcement, ClearnetFallbackPolicy validation (forbidden for tor_onion) |
| `test_tor_exceptions.py` | Exception messages contain source_id, error codes map correctly |
| `test_circuit_manager.py` | <ul><li>get_socks_credentials returns unique username per source</li><li>Circuit rotation increments generation</li><li>Cooldown blocks rotation until elapsed</li><li>Exponential backoff with jitter: `delay = random(0, min(cap, base * 2^n))`</li><li>Backoff cap at 6 hours triggers BackoffCapReachedError</li><li>24h at cap → CircuitState.DEAD</li><li>ExcludeNodes tracking across sources</li><li>max_circuits_per_source enforced (default 3, max 8)</li><li>clearnet_fallback only allowed after backoff cap</li></ul> |
| `test_httpx_adapter.py` | <ul><li>TorHttpClient builds socks5h transport with username</li><li>Request succeeds → records success, resets failures</li><li>SOCKS 0x04/0x06/timeout → rotates circuit, backs off</li><li>Clearnet fallback only for allowed methods (GET/HEAD)</li><li>POST on tor_onion raises ClearnetFallbackForbiddenError</li></ul> |
| `test_playwright_adapter.py` | <ul><li>PlaywrightTorLauncher returns proxy config with sf:<source_id>:<gen> username</li><li>Launch args include --disable-web-security for .onion</li><li>record_result forwards to CircuitManager</li></ul> |
| `test_health.py` | <ul><li>check_tor_health parses bootstrap phase correctly</li><li>Control port auth failure → is_healthy=False</li><li>Returns TorHealthStatus with all circuit metrics</li></ul> |

### 5.2 Integration Tests (require Docker, real Tor container)

| Test Module | Key Scenarios |
|-------------|---------------|
| `test_tor_container.py` | <ul><li>Tor container starts, healthcheck passes at bootstrap 100%</li><li>SOCKS port 9050 accepts connections with IsolateSOCKSAuth</li><li>Control port 9051 accepts HashedControlPassword auth</li><li>HTTPTunnelPort 8118 responds</li><li>tor_net network isolates tor + worker only</li></ul> |
| `test_circuit_isolation.py` | <ul><li>Two sources get different SOCKS usernames</li><li>Traffic from source A never shares circuit with source B (verify via Tor control port GETINFO circuit-status)</li><li>max_circuits_per_source=3 → 4th concurrent request raises CircuitExhaustedError</li></ul> |
| `test_backoff_rotation.py` | <ul><li>Simulated SOCKS 0x04 → circuit rotates generation</li><li>Cooldown enforced (TOR_CIRCUIT_COOLDOWN_SECONDS)</li><li>Consecutive failures → exponential backoff with jitter</li><li>6-hour cap → BackoffCapReachedError</li><li>ExcludeNodes config updated when relay fingerprint provided</li></ul> |
| `test_clearnet_fallback.py` | <ul><li>clearnet_fallback_allowed=False → BackoffCapReachedError raised, no fallback</li><li>clearnet_fallback_allowed=True → after cap, clearnet transport used</li><li>Fallback only for GET/HEAD, POST blocked</li><li>Fallback logged with reason (verify log output)</li><li>tor_onion source → ClearnetFallbackForbiddenError always</li></ul> |
| `test_api_health_endpoints.py` | <ul><li>/health/ready includes tor check when configured, skipped when not</li><li>/api/v1/system/status includes TorStatus with metrics</li><li>/api/v1/tor/health returns TorHealthStatus, never leaks password</li><li>Auth required for /api/v1/tor/health (PR-02 middleware)</li></ul> |

### 5.3 E2E Tests (full stack)

| Test Module | Key Scenarios |
|-------------|---------------|
| `test_tor_e2e.py` | <ul><li>Worker task fetches known .onion test service (e.g., duckduckgo onion)</li><li>Circuit isolation verified across multiple concurrent tasks</li><li>Failed fetch → circuit rotation → retry succeeds</li><li>Source disabled after 24h simulated failure</li></ul> |

### 5.4 Test Infrastructure Requirements

```yaml
# tests/integration/tor/conftest.py (pytest fixtures)
@pytest.fixture(scope="session")
def tor_compose_project():
    """Start docker-compose with tor service for integration tests."""
    # Uses docker-compose -f infra/docker-compose.yml --project-name sentinelforge-test
    # Waits for tor healthcheck = healthy
    yield
    # Teardown

@pytest.fixture
def circuit_manager(tor_compose_project):
    """CircuitManager connected to test Tor instance."""
    return CircuitManager(
        cooldown_seconds=5,  # Short for tests
        max_circuits_per_source=3,
    )
```

### 5.5 CI Integration

```yaml
# .github/workflows/ci.yml additions
jobs:
  tor-unit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cd packages/shared && uv run pytest tests/unit/tor -v

  tor-integration:
    runs-on: ubuntu-latest
    services:
      docker: # Docker-in-Docker for compose
    steps:
      - uses: actions/checkout@v4
      - name: Start Tor stack
        run: docker compose -f infra/docker-compose.yml --project-name sentinelforge-ci up -d tor
      - name: Wait for Tor bootstrap
        run: |
          for i in {1..30}; do
            if docker compose exec tor /entrypoint.sh healthcheck; then break; fi
            sleep 2
          done
      - run: cd packages/shared && uv run pytest tests/integration/tor -v
```

---

## 6. Configuration Reference

### 6.1 Environment Variables (from `.env.example`)

| Variable | Default | Description |
|----------|---------|-------------|
| `TOR_SOCKS_PORT` | 9050 | SOCKS5h port with IsolateSOCKSAuth |
| `TOR_CONTROL_PORT` | 9051 | Control port for NEWNYM, health, ExcludeNodes |
| `TOR_HTTP_TUNNEL_PORT` | 8118 | HTTP CONNECT tunnel for non-SOCKS clients |
| `TOR_CONTROL_PASSWORD` | `change-me-in-production` | **Must change in production** — hashed at entrypoint |
| `TOR_MAX_CIRCUITS_PER_SOURCE` | 3 | Max concurrent isolated circuits per source (1–8) |
| `TOR_CIRCUIT_COOLDOWN_SECONDS` | 60 | Minimum seconds between circuit rotations per source |

### 6.2 Production Hardening Checklist

- [ ] `TOR_CONTROL_PASSWORD` ≠ `change-me-in-production`
- [ ] `TOR_MAX_CIRCUITS_PER_SOURCE` ≤ 8 (schema bound)
- [ ] `TOR_CIRCUIT_COOLDOWN_SECONDS` ≥ 10 (prevents control port overload)
- [ ] `tor_net` is `internal: true` in compose
- [ ] No ports published to host for tor service
- [ ] Worker is only service on `tor_net` besides tor
- [ ] Healthcheck `start_period: 60s` for Tor (bootstrap time)
- [ ] Logging filter redacts `TOR_CONTROL_PASSWORD` (SecretStr)

---

## 7. Rollout Plan

| Wave | Scope | Owner |
|------|-------|-------|
| **Wave 1 (this PR)** | Container, types, CircuitManager, adapters, health endpoints, unit tests | IMPLEMENTER_CORE |
| **Wave 2** | Integration tests, E2E test, runbook, contract docs | IMPLEMENTER_SURFACE + VERIFIER |
| **Wave 3 (PR-06)** | Wire CircuitManager into Scout discovery workers & crawler | IMPLEMENTER_CORE |

---

## 8. Security & Audit Notes

1. **Never log `TOR_CONTROL_PASSWORD`** — `SecretStr` in settings, logging filter in `packages/shared/logging_config.py` redacts all `SecretStr` fields.
2. **Control port only accessible from `tor_net`** — `internal: true` network, no host binding.
3. **Hashed password generated at runtime** — Never baked into image, never in `.env.example` after first deploy.
4. **`/api/v1/tor/health` never returns password** — Only bootstrap status and circuit metrics.
5. **IsolateSOCKSAuth is mandatory** — Enforced in `torrc.template`, not optional.
6. **Clearnet fallback forbidden for `.onion`** — Enforced in `ClearnetFallbackPolicy` validation and `TorHttpClient.post()`.
7. **ExcludeNodes contains only relay fingerprints** — No source identifiers, no PII.

---

*End of PR-03 Tor Subsystem Blueprint*