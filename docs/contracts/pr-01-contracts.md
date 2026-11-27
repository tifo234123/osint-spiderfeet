# PR-01 contracts

Wire contracts shipped by PR-01. The canonical Pydantic models live in `packages/shared/sentinelforge_shared/schemas.py` and their TypeScript mirrors live in `packages/shared-ts/src/index.ts`. Implementers of `apps/api`, `apps/worker`, `apps/web`, and `infra/docker-compose.yml` adhere to this document; architecture rationale lives in [ADR-001](../adr/ADR-001-monorepo-and-architecture.md).

## 1. Conventions (apply to every endpoint)

- **Content type:** `application/json; charset=utf-8`. Keys are `snake_case`.
- **Timestamps:** RFC 3339 / ISO 8601 UTC (`Z` suffix as emitted by Pydantic JSON mode, e.g. `"2026-11-27T13:10:02.966236Z"`). TypeScript parses with `new Date(...)`.
- **Durations:** `latency_ms` is a JSON number (float, milliseconds, rounded to 0.1) or `null` when a dependency is `unconfigured`.
- **Additive evolution:** clients must ignore unknown keys, including unknown keys inside `checks`. New checks (e.g. `tor` in PR-03) and new fields are non-breaking.
- **Request id:** every response carries `X-Request-ID` (echoed if the client sent a valid one ≤ 128 chars of `[A-Za-z0-9._-]`, otherwise a UUIDv4).
- **No secrets, ever:** no response contains an API key, password, DSN, URL with userinfo, or any fragment of one. Credentials are reported only as booleans. Dependency error details are sanitized (section 1.1).
- **Caching:** all `/health/*` and `/api/*` endpoints send `Cache-Control: no-store`.
- **Authentication:** none in PR-01; every host port binds strictly to `127.0.0.1`. From PR-02+ endpoints under `/api/v1` require authentication; `/health/*` stays open.

### 1.1 `DependencyCheck` (shared shape)

Used by `/health/ready` and `/api/v1/system/status`.

```json
{
  "status": "ok",
  "latency_ms": 1.4,
  "detail": null
}
```

| Field | Type | Rule |
|---|---|---|
| `status` | `"ok" \| "error" \| "unconfigured"` | `"error"` on exception or timeout; `"unconfigured"` when the dependency DSN/endpoint env var is empty |
| `latency_ms` | `number \| null` | wall time of the probe in ms (`>= 0`); `null` when `unconfigured` |
| `detail` | `string \| null` | `null` when `ok`. Otherwise sanitized `"<ExceptionClass>: <message>"` or `"timeout after 2.0s"`, truncated to 200 chars, with URL userinfo, `password=`/`key=`/`token=` values, and configured secret values replaced by `***`. |

Core probes run **concurrently** with a **2.0 s** timeout each:

| Check key | Probe | `ok` means |
|---|---|---|
| `postgres` | open connection from `DATABASE_URL`, `SELECT 1` | query returned 1 |
| `redis` | `PING` on `REDIS_URL` | reply `PONG` |
| `minio` | `bucket_exists(MINIO_BUCKET_EVIDENCE)` on `MINIO_ENDPOINT` | endpoint reachable, credentials accepted, and bucket exists |
| `worker` (`/api/v1/system/status` only) | Celery `control.ping(timeout=2.0, limit=1)` over `CELERY_BROKER_URL` | at least 1 worker replied |

The api creates `MINIO_BUCKET_EVIDENCE` idempotently during lifespan startup. If creation fails, startup continues and readiness reports `minio` as `"error"`.

Pydantic (`sentinelforge_shared.schemas`):

```python
class DependencyCheck(_WireModel):
    status: Literal["ok", "error", "unconfigured"]
    latency_ms: float | None = Field(default=None, ge=0)
    detail: str | None = None
```

TypeScript (`@sentinelforge/shared-ts`):

```ts
export type DependencyCheckStatus = "ok" | "error" | "unconfigured";
export interface DependencyCheck {
  status: DependencyCheckStatus;
  latency_ms: number | null;
  detail: string | null;
}
```

### 1.2 Error envelope (`/api/v1/*` only)

Any non-2xx from `/api/v1/*` returns:

```json
{
  "error": {
    "code": "not_found",
    "message": "Not Found",
    "request_id": "6f1c1d0e-5b0b-4f5e-9a51-2a1f6d2b8c11"
  }
}
```

`/health/*` does not use the envelope; its bodies are fixed (sections 2–3).

## 2. `GET /health/live`

Liveness probe. **No dependency is touched.** Used by the Docker Compose healthcheck of `api`.

**200 OK:**

```json
{
  "status": "ok",
  "service": "api",
  "version": "0.1.0"
}
```

```python
class HealthLiveResponse(_WireModel):
    status: Literal["ok"] = "ok"
    service: str = Field(min_length=1)
    version: str = Field(min_length=1)
```

```ts
export interface HealthLiveResponse {
  status: "ok";
  service: string;
  version: string;
}
```

## 3. `GET /health/ready`

Readiness probe running `postgres`, `redis`, and `minio` concurrently. Worker and LLM providers are **not** part of readiness.

| Condition | HTTP | `status` |
|---|---|---|
| every check `"ok"` | **200** | `"ready"` |
| any check `"error"` or `"unconfigured"` | **503** | `"degraded"` |

**200 OK:**

```json
{
  "status": "ready",
  "checks": {
    "postgres": { "status": "ok", "latency_ms": 1.4, "detail": null },
    "redis":    { "status": "ok", "latency_ms": 0.6, "detail": null },
    "minio":    { "status": "ok", "latency_ms": 2.4, "detail": null }
  },
  "timestamp": "2026-11-27T13:10:02.966236Z"
}
```

**503 Service Unavailable:**

```json
{
  "status": "degraded",
  "checks": {
    "postgres": { "status": "ok", "latency_ms": 1.6, "detail": null },
    "redis":    { "status": "ok", "latency_ms": 1.0, "detail": null },
    "minio":    { "status": "error", "latency_ms": 2000.0, "detail": "timeout after 2.0s" }
  },
  "timestamp": "2026-11-27T13:10:14.054361Z"
}
```

```python
class HealthReadyResponse(_WireModel):
    status: Literal["ready", "degraded"]
    checks: dict[str, DependencyCheck]
    timestamp: datetime
```

```ts
export interface HealthReadyResponse {
  status: "ready" | "degraded";
  checks: Record<string, DependencyCheck>;
  timestamp: string;
}
```

## 4. `GET /api/v1/system/status`

Unified stack telemetry for operators and the web dashboard. Always returns **200** when the API can assemble the payload; degraded dependencies are reported in the body (`status: "degraded"`).

**200 OK:**

```json
{
  "service": "api",
  "version": "0.1.0",
  "environment": "development",
  "status": "ok",
  "checks": {
    "postgres": { "status": "ok", "latency_ms": 19.0, "detail": null },
    "redis":    { "status": "ok", "latency_ms": 17.9, "detail": null },
    "minio":    { "status": "ok", "latency_ms": 17.8, "detail": null },
    "worker":   { "status": "ok", "latency_ms": 52.0, "detail": null }
  },
  "llm": {
    "fallback_chain": ["nvidia", "anthropic", "gemini"],
    "monthly_cost_cap_usd": 250.0,
    "providers": [
      { "provider": "nvidia", "configured": true, "roles": ["corpus_analyst"], "models": ["test-model-a"] },
      { "provider": "anthropic", "configured": false, "roles": ["architect", "implementer_core", "implementer_surface", "verifier", "reviewer", "redteamer"], "models": ["test-model-b"] },
      { "provider": "gemini", "configured": false, "roles": ["scout"], "models": ["test-model-c"] }
    ]
  },
  "timestamp": "2026-11-27T13:10:03.067295Z"
}
```

| Field | Rule |
|---|---|
| `status` | `"ok"` iff every entry in `checks` (`postgres`, `redis`, `minio`, `worker`) has `status == "ok"`; else `"degraded"`. Unconfigured LLM providers do not mark infrastructure degraded. |
| `service` | `"api"` |
| `version` | `APP_VERSION` env (default `"0.0.0"`) |
| `environment` | `APP_ENV`, stripped; `"development"` when empty |
| `checks` | `postgres`, `redis`, `minio`, `worker` (`DependencyCheck` map) |
| `llm` | exact `LLMProvidersResponse` payload (section 5) |

```python
class SystemStatusResponse(_WireModel):
    service: str = Field(min_length=1)
    version: str = Field(min_length=1)
    environment: str = Field(min_length=1)
    status: str = Field(min_length=1)
    checks: dict[str, DependencyCheck]
    llm: LLMProvidersResponse
    timestamp: datetime
```

```ts
export interface SystemStatusResponse {
  service: string;
  version: string;
  environment: string;
  status: string;
  checks: Record<string, DependencyCheck>;
  llm: LLMProvidersResponse;
  timestamp: string;
}
```

## 5. `GET /api/v1/llm/providers`

Configured LLM provider summary read strictly from `SharedSettings` with **zero outbound provider requests**. Always returns **200**.

### 5.1 Enums

```python
class LLMProvider(StrEnum):
    ANTHROPIC = "anthropic"
    NVIDIA = "nvidia"
    GEMINI = "gemini"

class Role(StrEnum):
    ARCHITECT = "architect"
    SCOUT = "scout"
    IMPLEMENTER_CORE = "implementer_core"
    IMPLEMENTER_SURFACE = "implementer_surface"
    CORPUS_ANALYST = "corpus_analyst"
    VERIFIER = "verifier"
    REVIEWER = "reviewer"
    REDTEAMER = "redteamer"

class Effort(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
```

```ts
export type LLMProvider = "anthropic" | "nvidia" | "gemini";
export type Role =
  | "architect"
  | "scout"
  | "implementer_core"
  | "implementer_surface"
  | "corpus_analyst"
  | "verifier"
  | "reviewer"
  | "redteamer";
export type Effort = "low" | "medium" | "high";
```

### 5.2 `configured` rule

A provider (`anthropic`, `nvidia`, `gemini`) reports `configured: true` iff its corresponding `*_API_KEY` env var is non-empty after stripping whitespace (`SharedSettings.is_provider_configured`). Missing keys are valid and report `configured: false` so the stack can boot cleanly without LLM keys.

### 5.3 Response

```json
{
  "fallback_chain": ["nvidia", "anthropic", "gemini"],
  "monthly_cost_cap_usd": 250.0,
  "providers": [
    {
      "provider": "nvidia",
      "configured": true,
      "roles": ["corpus_analyst"],
      "models": ["test-model-a"]
    },
    {
      "provider": "anthropic",
      "configured": false,
      "roles": ["architect", "implementer_core", "implementer_surface", "verifier", "reviewer", "redteamer"],
      "models": ["test-model-b"]
    },
    {
      "provider": "gemini",
      "configured": false,
      "roles": ["scout"],
      "models": ["test-model-c"]
    }
  ]
}
```

`providers` is ordered by `fallback_chain`, followed by any remaining known providers. Never present anywhere in the response: `ANTHROPIC_API_KEY`, `NVIDIA_API_KEY`, `GEMINI_API_KEY`, `NVIDIA_API_BASE_URL`, or any substring of a configured secret.

```python
class ProviderSummary(_WireModel):
    provider: str = Field(min_length=1)
    configured: bool
    roles: list[str]
    models: list[str]

class LLMProvidersResponse(_WireModel):
    fallback_chain: list[str]
    monthly_cost_cap_usd: float = Field(ge=0)
    providers: list[ProviderSummary]
```

```ts
export interface ProviderSummary {
  provider: string;
  configured: boolean;
  roles: string[];
  models: string[];
}
export interface LLMProvidersResponse {
  fallback_chain: string[];
  monthly_cost_cap_usd: number;
  providers: ProviderSummary[];
}
```

### 5.4 Settings validation (startup, api and worker)

| Input | Invalid when | Result |
|---|---|---|
| `LLM_<ROLE>_PROVIDER` | non-empty and not in `LLMProvider` | settings load fails with `ValidationError` |
| `LLM_<ROLE>_EFFORT` | not in `Effort` (`low`, `medium`, `high`) | settings load fails with `ValidationError` |
| `LLM_FALLBACK_CHAIN` | contains an unknown provider id | settings load fails with `ValidationError` |
| `LOG_LEVEL` | not a standard Python log level | settings load fails with `ValidationError` |
| `APP_ENV=production` | `POSTGRES_PASSWORD`, `MINIO_ROOT_PASSWORD`, `TOR_CONTROL_PASSWORD`, or `DATABASE_URL` uses `change-me-in-production` (or `CORS_ORIGINS` contains `*` on api) | api and worker refuse startup (`UnsafeConfigurationError`) |
| `*_API_KEY` or `LLM_<ROLE>_MODEL` | empty | **valid** at boot; provider reports `configured: false` and unbound roles are skipped until configured |

## 6. Docker Compose stack (`infra/docker-compose.yml`)

Invoked via `make` / `make.ps1` as `docker compose -f infra/docker-compose.yml --env-file .env --project-name sentinelforge`. `make up` runs `up -d --build --wait`, requiring a healthcheck on every service.

### 6.1 Services

| Service | Image / build | Host port → container | Healthcheck (`test`) | `depends_on` (condition) |
|---|---|---|---|---|
| `postgres` | `postgres:16.4-alpine` | `127.0.0.1:${POSTGRES_PORT:-5432}` → 5432 | `pg_isready -U $${POSTGRES_USER} -d $${POSTGRES_DB}` | — |
| `redis` | `redis:7.4-alpine` | `127.0.0.1:6379` → 6379 | `redis-cli ping` | — |
| `minio` | `bitnamilegacy/minio:2025.4.22` | `127.0.0.1:9000` → 9000, `127.0.0.1:9001` → 9001 | `curl -sf http://127.0.0.1:9000/minio/health/live` | — |
| `api` | build `apps/api/Dockerfile`, context repo root | `127.0.0.1:${API_PORT:-8000}` → 8000 | `python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health/live', timeout=3).status == 200 else 1)"` | postgres, redis, minio (`service_healthy`) |
| `worker` | build `apps/worker/Dockerfile`, context repo root | none | `celery -A sentinelforge_worker.celery_app inspect ping -d celery@$$HOSTNAME --timeout 5` | postgres, redis, minio (`service_healthy`) |
| `web` | build `apps/web/Dockerfile`, context repo root | `127.0.0.1:${WEB_PORT:-3000}` → 3000 | `node -e "fetch('http://127.0.0.1:3000/').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"` | api (`service_healthy`) |

### 6.2 Env wiring

- `api` and `worker` load `env_file: ../.env`.
- `web` uses an explicit `environment:` allow-list (`APP_ENV`, `APP_VERSION`, `NEXT_PUBLIC_API_BASE_URL`, `API_INTERNAL_URL=http://api:8000`) — never `env_file`, so LLM keys and database credentials never enter the web container.

### 6.3 Volumes and networks

- Named volumes: `postgres_data` → `/var/lib/postgresql/data`, `redis_data` → `/data`, `minio_data` → `/bitnami/minio/data`.
- Network: `sentinelforge_net` (bridge). PR-03 adds `tor_net` joined only by `tor` and `worker`.
- `restart: unless-stopped` on every service.

## 7. Acceptance checks for PR-01

```text
make up                                         # exits 0; all 6 services healthy
curl -s localhost:8000/health/live              # {"status":"ok","service":"api","version":"0.1.0"}
curl -si localhost:8000/health/ready            # HTTP/1.1 200, "status":"ready", three checks ok
docker compose ... stop minio
curl -si localhost:8000/health/ready            # HTTP/1.1 503, "status":"degraded", checks.minio.status "error"
docker compose ... start minio
curl -s localhost:8000/api/v1/system/status     # status "ok", checks.worker.status "ok"
curl -s localhost:8000/api/v1/llm/providers     # three providers, no secret substrings
make test && make lint && make typecheck && make secrets
```
