# OSINT-SpiderFeet operator runbook

How to set up, boot, check, test, troubleshoot and roll back an OSINT-SpiderFeet stack. Architecture is in [ADR-001](adr/ADR-001-monorepo-and-architecture.md); the exact shape of every endpoint quoted here is in [the PR-01 contracts](contracts/pr-01-contracts.md).

Every task has the same name on both platforms: `make <target>` on Linux/macOS, `./make.ps1 <target>` in Windows PowerShell. This runbook writes `make <target>`; on Windows read it as `./make.ps1 <target>`.

> Scope reminder: this platform monitors the exposure of the organization that operates it. Do not configure it to collect data about third parties, never authenticate with a credential it finds, and never buy or download dumps from a seller. If a task you are asked to do needs any of these, stop and escalate.

## 1. Prerequisites

| Tool | Version | Check |
|---|---|---|
| Docker Engine / Docker Desktop | 24+ with Compose v2 | `docker --version`, `docker compose version` |
| Node.js | ≥ 20.11 (`package.json` `engines`) | `node --version` |
| pnpm | 9.15.9 (pinned in `package.json`; `corepack enable` activates it) | `pnpm --version` |
| uv | current | `uv --version` |
| gitleaks | 8.x | `gitleaks version` |
| make | GNU make (Linux/macOS only) | `make --version` |

`make doctor` prints every version above except gitleaks in one go.

**Windows specifics.** Use PowerShell 5.1 or 7. If scripts are blocked, allow them for this session only: `Set-ExecutionPolicy -Scope Process Bypass`. Docker Desktop must use the WSL 2 backend. Clone with `git config core.autocrlf input` (or `false`) so shell entrypoints copied into Linux images keep LF line endings — a CRLF entrypoint fails with `exec format error` or `/bin/sh^M: not found`.

## 2. First-time setup

```bash
git clone https://github.com/tifo234123/osint-spiderfeet && cd osint-spiderfeet
cp .env.example .env          # Windows: Copy-Item .env.example .env
corepack enable
pnpm install
```

Then edit `.env`:

1. Replace every `change-me-in-production` (`POSTGRES_PASSWORD`, `MINIO_ROOT_PASSWORD`, `TOR_CONTROL_PASSWORD`) and keep `DATABASE_URL` in sync with `POSTGRES_PASSWORD`. Generate values with `openssl rand -base64 24` (Windows: `[Convert]::ToBase64String((1..24 | % { Get-Random -Max 256 }))`). With `APP_ENV=production` the api and worker refuse to start on a placeholder.
2. LLM keys are optional for booting. Fill whichever you have: `ANTHROPIC_API_KEY`, `NVIDIA_API_KEY` (and `NVIDIA_API_BASE_URL` if you run a self-hosted NIM), `GEMINI_API_KEY`.
3. Model ids are set **only** here, in `LLM_<ROLE>_MODEL` and `LLM_FALLBACK_<PROVIDER>_MODEL`. Never put a model id in code.

`.env` is gitignored. Never paste it into an issue, PR, chat or log; share `.env.example` diffs instead.

## 3. Booting the stack

```bash
make up       # docker compose up -d --build --wait  — returns when every service is healthy
make ps       # state and health of each service
make logs     # follow all logs (Ctrl+C to stop following; the stack keeps running)
make migrate  # alembic upgrade head (from the first PR that adds a table)
make seed     # load the synthetic seed corpus (never real breach data)
make down     # stop, keep data volumes
```

`make up` fails if any service is not healthy before Compose's wait timeout; run `make ps` to see which, then section 6.

| Service | URL (host) |
|---|---|
| Web UI | http://localhost:3000 |
| API | http://localhost:8000 — OpenAPI at http://localhost:8000/docs |
| MinIO console | http://localhost:9001 (login `MINIO_ROOT_USER` / `MINIO_ROOT_PASSWORD`) |
| Postgres | `localhost:5432` |
| Redis | `localhost:6379` |

Every port is bound to `127.0.0.1`. Do not change that to `0.0.0.0`; expose the stack only behind a TLS reverse proxy with authentication.

## 4. Checking health

```bash
curl -s  localhost:8000/health/live
curl -si localhost:8000/health/ready
curl -s  localhost:8000/api/v1/system/status | jq
curl -s  localhost:8000/api/v1/llm/providers | jq
```

Windows PowerShell (`curl` is an alias for `Invoke-WebRequest` in 5.1; use `curl.exe` or):

```powershell
Invoke-RestMethod http://localhost:8000/health/live
(Invoke-WebRequest http://localhost:8000/health/ready -SkipHttpErrorCheck).StatusCode   # PowerShell 7
Invoke-RestMethod http://localhost:8000/api/v1/system/status | ConvertTo-Json -Depth 6
```

How to read them:

| Endpoint | Healthy | Unhealthy means |
|---|---|---|
| `/health/live` | 200 `{"status":"ok",...}` | no answer: the api process is down or wedged — `make logs`, look at `api` |
| `/health/ready` | 200, `"status":"ready"` | 503 `"degraded"`: look at which `checks.<name>.status` is `"error"` or `"unconfigured"` and its `detail` string, then section 6.2–6.4 |
| `/api/v1/system/status` | `"status":"ok"` | `checks.worker.status` `"error"` → worker down (section 6.6); any other `checks.*` error → same as readiness |
| `/api/v1/llm/providers` | the providers you expect have `"configured": true` | `false` → key missing or empty in `.env`; roles bound to an unconfigured provider are highlighted in the web dashboard and will fail until a key is set |

None of these endpoints ever return a key. If you see anything resembling a secret in a response, treat it as an incident: rotate the key, then file a bug.

## 5. Tests, lint, typecheck, secret scan

```bash
make test         # test-api, test-worker, test-shared, test-web
make test-api     # one suite (also test-worker, test-shared, test-web)
make lint         # ruff over api, worker, shared; eslint over web
make typecheck    # mypy over sentinelforge_api; tsc over web
make fmt          # ruff format + prettier (writes files)
make secrets      # gitleaks over the working tree, redacted output
```

Python suites run on the host through `uv` and must not require the stack. Suites that need a live datastore read `TEST_DATABASE_URL` / `TEST_REDIS_URL` and skip when unset; point them at the compose services from the host:

```bash
export TEST_DATABASE_URL=postgresql+asyncpg://sentinelforge:<password>@localhost:5432/sentinelforge
export TEST_REDIS_URL=redis://localhost:6379/15
```

(PowerShell: `$env:TEST_DATABASE_URL = "..."`.) Run `pytest -rs` inside a package to see which tests skipped — a green run with skipped integration tests has not proved them.

Before every PR: `make test`, `make lint`, `make typecheck`, `make secrets` all green, and paste their real output into the PR template's Evidence section.

**If `make secrets` finds something:** do not commit. Remove the value, move it to `.env`, and if it was ever pushed anywhere, rotate it — deleting a commit does not un-leak a key.

## 6. Troubleshooting

Start every investigation with `make ps` and `make logs`. To follow one service: `docker compose -f infra/docker-compose.yml --env-file .env --project-name sentinelforge logs -f api` (Windows: same command). Below, `dc` abbreviates `docker compose -f infra/docker-compose.yml --env-file .env --project-name sentinelforge`.

### 6.1 Docker

| Symptom | Cause | Fix |
|---|---|---|
| `Cannot connect to the Docker daemon` / `pipe/docker_engine` not found | Docker not running | start Docker Desktop / `sudo systemctl start docker` |
| `port is already allocated` on 5432/6379/8000/3000/9000/9001 | a local Postgres/Redis or another stack | stop it, or change `POSTGRES_PORT`/`API_PORT`/`WEB_PORT` in `.env` (redis and minio ports are fixed in compose) |
| `make up` returns `dependency failed to start: container ... is unhealthy` | a healthcheck never passed | `dc ps` to find it, `dc logs <service>` |
| build fails at `pnpm install` / `uv sync` | network or lockfile drift | `make build` again; if the lockfile changed, run `pnpm install` / `uv lock` locally and commit it |
| `exec format error`, `/bin/sh^M` | CRLF line endings on Windows | section 1, re-clone or `git add --renormalize .` |
| disk full | old images and build cache | `docker system df`, then `docker builder prune` (does not touch volumes) |

### 6.2 Postgres

- `checks.postgres.detail` contains `password authentication failed`: `POSTGRES_PASSWORD` and the password inside `DATABASE_URL` differ, **or** the volume was initialized with an older password (Postgres only reads `POSTGRES_PASSWORD` on first init). Either set `.env` back to the old password, or — **destroys all data** — `dc down -v` and `make up`.
- `connection refused` / timeout: `dc ps postgres`; `dc logs postgres`. Check from inside: `dc exec postgres pg_isready -U sentinelforge`.
- `database "sentinelforge" does not exist`: `POSTGRES_DB` changed after first init; same remedy as the password case.
- Open a shell: `dc exec postgres psql -U sentinelforge -d sentinelforge`.
- Migration fails on `make migrate`: the api log has the Alembic traceback. Do not edit an applied migration; write a new one.
- `lock timeout` on `make migrate`: every revision sets `lock_timeout = '5s'` and fails fast when a long query holds a lock. Find it with `SELECT pid, query FROM pg_stat_activity WHERE state <> 'idle'`, let it finish, and rerun.

### 6.2.1 Verifying the schema (Alembic upgrade and downgrade)

The schema is the linear chain `0001`–`0008` in `apps/api/alembic/versions/`; the [PR-02 contract](contracts/pr-02-data-model.md) section 8 lists what each revision creates.

```bash
make migrate                                   # alembic upgrade head
dc exec -T api alembic current                 # expect: 0008 (head)
dc exec -T api alembic heads                   # exactly one line; two heads means two PRs claimed the same number
dc exec -T api alembic check                   # "No new upgrade operations detected"
curl -s localhost:8000/api/v1/system/schema | jq   # alembic_revision, per-table row counts, buckets
```

The Overview page of the web UI shows the same data in its **Data model & evidence storage** panel: the applied revision, which of the 14 tables exist with their row counts, and the buckets the api reports. "not migrated" there means `alembic_version` is empty — run `make migrate`. "partially migrated" names the missing tables. "unavailable" with HTTP 404 means the api image predates the schema endpoint; rebuild api and web from the same commit.

To prove a downgrade works, use a **throwaway** database, never a deployment with data:

```bash
dc exec -T api alembic downgrade -1            # one step back; repeat per revision
dc exec -T api alembic upgrade head
dc exec -T api alembic -x allow_data_loss=true downgrade base   # full round trip, empty DB only
dc exec -T api alembic upgrade head
```

Every downgrade of `0002`–`0007` refuses to run while its tables hold a row unless Alembic is invoked with `-x allow_data_loss=true`. That flag deletes evidence and audit history: take the `pg_dump` backup of section 7 first and use it only when the rollback decision has been made. After a full downgrade `pg_trgm` stays installed; that is expected.

### 6.3 Redis

- `dc exec redis redis-cli ping` → `PONG` expected.
- Celery tasks enqueued but never run: check the worker (6.6), then the queue length: `dc exec redis redis-cli -n 1 llen celery`.
- Never run `FLUSHALL`. Databases are fixed: `0` api cache, `1` Celery broker, `2` Celery results. Flushing `1` drops queued jobs.

### 6.4 MinIO

The stack uses four buckets. The api creates every missing one at startup; names are overridable in `.env`.

| Bucket (default) | Env var | Object lock | Holds |
|---|---|---|---|
| `sentinelforge-evidence` | `MINIO_BUCKET_EVIDENCE` | on | captured bytes (`raw`) and normalized, redacted `text.txt` per document |
| `sentinelforge-warc` | `MINIO_BUCKET_WARC` | on | one gzipped WARC/1.1 capture per document |
| `sentinelforge-screenshots` | `MINIO_BUCKET_SCREENSHOTS` | on | full-page PNG render per document |
| `sentinelforge-reports` | `MINIO_BUCKET_REPORTS` | off | rendered PDF reports and their manifests |

Every key starts with `tenants/<tenant_id>/`. No bucket has an anonymous policy; the web reads objects only through short-lived presigned URLs issued by the api. `checks.minio` is `ok` only when all four buckets exist and the three locked ones report an object-lock configuration; the Overview page lists the buckets the api sees.

- `checks.minio.detail` names a bucket as missing: the api creates all four at startup; restart the api (`dc restart api`) and read its log for the creation error.
- `checks.minio.detail` says an evidence bucket has no object-lock configuration: MinIO cannot enable object lock on an existing bucket. On an upgrade from PR-01 this is the `sentinelforge-evidence` bucket, which PR-01 created without lock and never wrote to. Run `make down`, start only MinIO (`dc up -d minio`), delete the empty bucket in the console on :9001, then `make up`; the api recreates it with lock. Never delete a bucket that holds objects.
- `InvalidAccessKeyId` / `SignatureDoesNotMatch`: `MINIO_ROOT_USER`/`MINIO_ROOT_PASSWORD` changed after the volume was initialized. Restore the old values, or wipe (`dc down -v`, **destroys evidence**).
- `MINIO_ENDPOINT` must be `minio:9000` inside compose (no scheme), `localhost:9000` from the host; `MINIO_SECURE=false` locally.
- Inspect: `dc exec minio curl -sf http://127.0.0.1:9000/minio/health/live`, or use the console on :9001.
- Evidence objects are immutable. Never delete or overwrite one by hand; reports and findings cite them by hash.

### 6.5 LLM providers

- `configured: false` in `/api/v1/llm/providers`: the key is empty or missing in `.env`, or the container was started before you set it. `dc up -d api worker` re-creates them with the new env (`restart` does **not** re-read `.env`).
- The api or worker exits at startup naming an `LLM_*` variable: a role has an unknown provider (`anthropic`, `nvidia`, `gemini` only) or effort (`low`, `medium`, `high`), or an empty model. Fix the value in `.env`.
- NVIDIA NIM: `NVIDIA_API_BASE_URL` must end in `/v1` and be reachable **from the worker container**, not just the host — `dc exec worker python -c "import urllib.request; print(urllib.request.urlopen('<base-url>/models', timeout=5).status)"` (expect 200 or 401; a 401 means the network path works). For a NIM running on the host, use `http://host.docker.internal:<port>/v1` (Docker Desktop; on Linux add `extra_hosts: ["host.docker.internal:host-gateway"]`).
- 401/403 from a provider: the key is wrong or revoked; the router marks that provider unavailable until the process restarts. Fix the key and `dc up -d api worker`.
- 429 or 5xx: the router retries `LLM_MAX_RETRIES` times then falls back along `LLM_FALLBACK_CHAIN`. Persistent fallback shows as `fallback_depth > 0` on derived rows.
- `LLMBudgetExceeded`: month-to-date spend reached `LLM_MONTHLY_COST_CAP_USD`. Raising it is a deliberate decision by whoever owns the budget, not a fix.
- Never test a key by pasting it into a command that is logged or into a chat. Check it with the endpoint above, which reports only `configured`.

### 6.6 Worker

- `checks.worker.status: "error"` in system status: `dc ps worker`, `dc logs worker`. Common causes: broker URL wrong (`CELERY_BROKER_URL` must point at `redis:6379/1`), import error at boot (the traceback is the first thing in the log).
- Ping directly: `dc exec worker celery -A sentinelforge_worker.celery_app inspect ping`.

### 6.7 Web

- Blank page or network errors in the browser console: `NEXT_PUBLIC_API_BASE_URL` must be the api as the **browser** sees it (`http://localhost:8000`); server components use `API_INTERNAL_URL` (`http://api:8000`). `NEXT_PUBLIC_*` is baked in at build time — after changing it, `make build && make up`.
- CORS errors: add the web origin to `CORS_ORIGINS` (comma-separated, never `*` in production), then `dc up -d api`.

### 6.8 Tor

The `tor` service runs Alpine Tor as the non-root `tor` user on `tor_net` with no ports published to the host. Only `api` and `worker` join `tor_net`; `web` stays strictly on `sentinelforge_net`. At startup `entrypoint.sh` hashes `TOR_CONTROL_PASSWORD` into `/tmp/torrc` (never logged) with `IsolateSOCKSAuth` enabled for per-source circuit isolation.

- Check bootstrap and health:
  ```bash
  dc ps tor
  dc logs -f tor
  dc exec tor /entrypoint.sh healthcheck
  curl -s localhost:8000/api/v1/tor/health | jq
  ```
- First boot takes 15–45s to reach `PROGRESS=100` (Compose allows `start_period: 90s`, `retries: 12`). Subsequent boots reuse cached consensus in the `tor_data` volume (`/var/lib/tor`) and bootstrap faster.
- Bootstrap stuck below 100%: verify the host allows outbound Tor connections from Docker (`tor_net` has `internal: false` so Tor can reach entry guards), check system clock skew, and inspect `dc logs tor`. If cached consensus is corrupt, stop `tor`, remove `sentinelforge_tor_data`, and run `dc up -d tor`.
- Control port auth failure (`515` / `Auth failed`): `TOR_CONTROL_PASSWORD` changed in `.env` without recreating the containers — run `dc up -d tor api worker` (`restart` does not reload `.env`).
- Disable Tor temporarily: set `TOR_ENABLED=false` in `.env` and run `dc up -d api worker`. `/health/ready` skips the Tor check when disabled or unconfigured.
- Circuit budgets and backoff: each source is capped at `TOR_MAX_CIRCUITS_PER_SOURCE` (1–8, default 3) with a `TOR_CIRCUIT_COOLDOWN_SECONDS` cooldown (default 60s) between rotations. Repeated relay failures add relay fingerprints to `ExcludeNodes` and back off up to 6 hours; `.onion` sources never fall back to clearnet and are disabled after 24 hours at the cap.

### 6.9 Breach Lookup & Local Corpus Import

The API aggregates live breach and infostealer intelligence across XposedOrNot, LeakCheck public API, Hudson Rock Cavalier OSINT, and (when `HIBP_API_KEY` is configured) Have I Been Pwned API v3, plus k-anonymity password checks against Pwned Passwords.

- Environment variables in `.env`:
  - `HIBP_API_KEY` (optional; when blank/unset, the HIBP provider reports `status: "unconfigured"` without sending any HTTP request).
  - `HIBP_USER_AGENT` (default `SentinelForge/0.1 (defensive-security-monitor)`) and `HIBP_RATE_LIMIT_SECONDS` (default `1.6`).
  - `BREACH_CACHE_TTL_SECONDS` (default `900`; Redis cache keyed by `SHA-256(normalized_query)`, never raw email/domain; `0` disables caching).
  - `BREACH_LOOKUP_TIMEOUT_SECONDS` (default `12`).
  - `PASSWORD_HMAC_KEY` (required in production — API refuses to start on `change-me-in-production` when `APP_ENV=production`).
  - `CORPUS_IMPORT_ALLOWED_ROOTS` (comma-separated allowlisted directories for `POST /api/v1/corpus/import`, default `/tmp/sentinelforge-imports`).
- Smoke-test live endpoints (use synthetic `test@example.com` and SHA-1 prefix `5BAA6` only):
  ```bash
  curl -s -X POST http://127.0.0.1:8000/api/v1/breaches/pwned-password \
    -H 'Content-Type: application/json' \
    -d '{"sha1_prefix":"5BAA6","sha1_suffix":"1E4C9B93F3F0682250B6CF8331B7EE68FD8"}' | jq

  curl -s -X POST http://127.0.0.1:8000/api/v1/breaches/lookup \
    -H 'Content-Type: application/json' \
    -d '{"query":"test@example.com","persist":true}' | jq

  curl -s http://127.0.0.1:8000/api/v1/breaches | jq
  ```
- Local corpus import (`POST /api/v1/corpus/import`):
  - Place operator-authorized CSV, JSONL, SQL `INSERT`, or `email:password` combo files strictly inside `CORPUS_IMPORT_ALLOWED_ROOTS`; paths escaping those roots (including via `..` or symlinks) are rejected with HTTP 400.
  - Run with `"dry_run": true` first to verify format detection and row counts without writing to PostgreSQL.
  - Cleartext passwords are never stored or logged; every password is immediately converted to `hmac-sha256$v1$<hex>` using `PASSWORD_HMAC_KEY`. When `use_llm_column_inference: true`, only header names (never row values) are sent to `LLMRouter`.
- Troubleshooting:
  - Provider returns `rate_limited` (HTTP 429): respect the `Retry-After` detail, or allow Redis caching (`BREACH_CACHE_TTL_SECONDS > 0`) to absorb repeated lookups.
  - Lookup returns `persisted: false`: check Postgres and MinIO readiness via `/health/ready`; lookups degrade gracefully and still return provider answers.
  - Web UI at `http://localhost:3000/modules/search` proxies through `/api/breaches`, `/api/breaches/lookup`, and `/api/breaches/pwned-password` using `API_INTERNAL_URL`.

### 6.10 Crawl Engine, WARC Archival & Politeness

The crawl engine collects approved clearnet and `.onion` sources over per-source isolated Tor circuits, enforces per-host politeness and crawl budgets, archives raw HTTP captures as gzipped WARC/1.1 objects in MinIO, and exposes source/job orchestration through the API and Web UI.

- Architecture & invariants:
  - **Isolated Tor egress (`TorHttpClient`):** every crawl fetch rides the source's isolated Tor circuit (`apps/worker/sentinelforge_worker/tasks.py`, Celery task `sentinelforge.crawl_source`). Redirects are never followed across hosts; same-host `Location` targets join the BFS frontier and cross-host redirects are dropped so `.onion` crawls never leak to clearnet or other hosts.
  - **Per-host politeness (`PerHostPolitenessLimiter`):** uses an atomic Lua script in Redis (`RedisPolitenessStore`, key `politeness:<tenant_id>:<source_id>:<host>`) to serialize concurrent workers at `politeness_delay_seconds` (1–86400s). Falls back to process-local `InMemoryPolitenessStore` only when `REDIS_URL` is unset.
  - **RFC 9309 `robots.txt` (`RobotsPolicy`):** fetched and cached per clearnet origin (24h TTL; 5m disallow TTL on 5xx or transport errors; 4xx allows). Skipped entirely for `.onion` hosts.
  - **WARC/1.1 archival (`warc_writer.py`):** encodes each captured HTTP response as a gzipped ISO 28500 WARC/1.1 `response` record via `warcio` and uploads it content-addressed to `MINIO_BUCKET_WARC` (`sentinelforge-warc`, object-locked) at `tenants/<tenant_id>/sha256/<content_sha256>/capture.warc.gz`. Bodies exceeding `max_page_bytes` (default 5 MB) are truncated with `WARC-Truncated: length`.
  - **Redaction, deduplication & checkpointing (`dedup.py`, `runner.py`):** visible text is extracted with invisible tags removed and vendor tokens (`nvapi-`, `sk-ant-`, `sk-`, `AIza`, `AKIA`, `gh*_`, `xox*`, JWTs), `Bearer` tokens, and `key=value` secrets scrubbed to `[REDACTED]`. Content is deduplicated by raw-body SHA-256 (`ContentDeduplicator`), and `CrawlCheckpoint` pops URLs from the frontier only after archival so crashed jobs resume cleanly without skipping pages.
- API & Web endpoints:
  - `GET /api/v1/sources` and `POST /api/v1/sources` — register and list sources (enforces `tor_onion` policy: `clearnet_fallback_allowed=false`, `tor_circuit_isolation_required=true`, `max_circuits_per_source` in `1..8`; `telegram_mtproto` and `local` require `max_circuits_per_source=0`).
  - `GET /api/v1/crawl-jobs`, `POST /api/v1/crawl-jobs`, and `POST /api/v1/crawl-jobs/{id}/cancel` — enqueue, inspect, and cancel crawl jobs (enforces one active `queued`/`running` job per source via partial unique index `uq_crawl_jobs_one_active_per_source`, writing append-only `audit_log` rows for `source.create`, `crawl_job.enqueue`, and `crawl_job.cancel`).
  - Web UI at `http://localhost:3000/modules/sources` proxies through same-origin `/api/sources`, `/api/crawl-jobs`, and `/api/crawl-jobs/[id]/cancel` with `Cache-Control: no-store`.
- Smoke-test live endpoints (when the stack is running via `make up`):
  ```bash
  curl -s -X POST http://127.0.0.1:8000/api/v1/sources \
    -H 'Content-Type: application/json' \
    -d '{"name":"Synthetic Paste Source","source_type":"paste_site","network_tier":"clearnet","canonical_url_or_handle":"https://example.com","politeness_delay_seconds":10,"max_circuits_per_source":1,"enabled":true}' | jq

  curl -s http://127.0.0.1:8000/api/v1/sources | jq

  curl -s -X POST http://127.0.0.1:8000/api/v1/crawl-jobs \
    -H 'Content-Type: application/json' \
    -d '{"source_id":"<source-uuid>","max_pages":25,"max_bytes":5242880,"max_depth":2}' | jq

  curl -s -X POST http://127.0.0.1:8000/api/v1/crawl-jobs/<job-uuid>/cancel | jq
  ```
- Troubleshooting:
  - `HTTP 422 validation_error` on `POST /api/v1/sources`: verify network-tier policy (`tor_onion` forbids clearnet fallback and requires `tor_circuit_isolation_required=true` and `max_circuits_per_source` in `1..8`; `local`/`telegram_mtproto` require `max_circuits_per_source=0`; `composite_score` must be in `0.5..1.0`).
  - `HTTP 409 conflict` on `POST /api/v1/crawl-jobs`: either the source is disabled or an active (`queued`/`running`) job already exists for that source — cancel the active job via `POST /api/v1/crawl-jobs/{id}/cancel` or wait for completion.
  - `HTTP 503 database unavailable`: check `checks.postgres` on `/health/ready` and ensure `DATABASE_URL` is configured.
  - Worker fails with `MINIO_ENDPOINT is not set` or WARC upload error: verify MinIO readiness (section 6.4) and that the object-locked `MINIO_BUCKET_WARC` bucket exists.
  - Job stops with `stop_reason: "politeness_timeout"` or `"tor_unavailable"`: check Redis connectivity (section 6.3), `politeness_delay_seconds` vs `max_wait_seconds`, and Tor bootstrap/circuit health (section 6.8); resume from the returned `next_checkpoint`.

### 6.11 AI Scout Discovery & Human Approval (PR-06)

AI Scout finds where the organization's own assets (domains, employee email addresses, declared keywords) are leaked or discussed and proposes them as monitoring sources. It is defensive: it only reads publicly reachable pages, never buys data, never authenticates with credentials it does not own, never posts, never interacts with sellers, and never attempts account takeover. Every candidate reaches the database through a human approval gate before it can be crawled.

- Contract: `docs/contracts/pr-06-scout-contract.md` (architecture, API wire schemas, database invariants verbatim, threat model). Schema is PR-02 revision `0004` (`source_candidates`, `sources`); no migration ships with PR-06.
- Environment knobs (`.env`; model IDs live only here, never in code):
  - `SCOUT_MAX_CANDIDATES_PER_RUN` — cap of candidates scored per discovery run (default 50).
  - `SCOUT_MAX_QUERY_RESULTS` — max Ahmia results per query (default 50).
  - `SCOUT_LINK_GRAPH_MAX_DEPTH` — link-graph BFS depth from approved sources (default 2).
  - `SCOUT_LINK_GRAPH_MAX_PAGES_PER_SEED` — pages fetched per approved source in link-graph mode (default 20).
  - `SCOUT_FRESHNESS_HALF_LIFE_DAYS` — freshness exponential-decay half-life (default 14).

#### Operator workflow

1. **Trigger discovery** — `POST /api/v1/scout/discover` (optional body `{"max_candidates": 50, "include_seeds": false}`) enqueues the Celery task `sentinelforge.scout_discover` with `{tenant_id, max_candidates, include_seeds}`. Returns 202 `{"task_id": "<id>" | null, "status": "queued" | "unavailable", "tenant_id": "<uuid>", "detail": null | "<reason>"}`. When the tenant has no enabled `watchlist` rows and `include_seeds` is false, the worker completes cleanly with `status: "no_watch_terms"`. With no LLM provider configured, the router uses the deterministic watch-term query set without calling any provider.
2. **Inspect the queue** — `GET /api/v1/scout/candidates?status=pending_review&min_score=0.5&limit=50&offset=0`. Returns `{total, items}` where each item shows URL/handle, the three signals, `composite_score`, `reasoning`, `discovered_via`, `discovery_query`, and `evidence_doc_ids`.
3. **Review** — check the 3-signal score (`watch_term_hit_rate · 0.5 + freshness · 0.25 + centrality · 0.25`) against the model's `reasoning`; open the evidence documents through the api's presigned URLs. Freshness is computed from extracted post/page timestamps (`<time datetime>`, published meta tags, or `Last-Modified`) and defaults to `0.0` when absent so zero-watch-term candidates cannot reach `>= 0.5` from clock-now rounding. A candidate below `0.5` is stored as `discovered` and can never be approved.
4. **Decide** — `POST /api/v1/scout/candidates/{candidate_id}/approve` (body `CandidateApproveRequest`: `name`, `politeness_delay_seconds`, `max_circuits_per_source`, `clearnet_fallback_allowed`, `enabled`) atomically promotes `discovered`, `pending_review`, or `rejected` candidates (`composite_score >= 0.5`) to `sources` with `candidate_id`, `approved_by`, `approved_at`, and an `audit_log` `source_candidate.approve` row in one transaction (201 `{candidate, source}`). `POST /api/v1/scout/candidates/{candidate_id}/reject` sets `status = rejected` (`source_candidate.reject`); `POST /api/v1/scout/candidates/{candidate_id}/quarantine` sets `status = quarantined` (`source_candidate.quarantine`, held out of crawling and the link graph, and blocked from approval with `409`).
5. **Inspect runs** — `GET /api/v1/scout/runs?limit=25&offset=0` shows run history (`{total, items}`) backed by `llm_runs` rows (`role = 'scout'`); status consistency is enforced by `ck_llm_runs_status_consistent`.
6. **Verify in the UI** — open `http://127.0.0.1:3000/modules/sources`; the AI Scout Queue and Discovery Runs tabs proxy through same-origin `/api/scout/*` routes with `Cache-Control: no-store`.

#### Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Worker returns `status: "no_watch_terms"` on `sentinelforge.scout_discover` | Tenant has no enabled `watchlist` rows and `include_seeds` is false | Add enabled rows to `watchlist` (domains, emails, keywords) for the tenant, or pass `include_seeds: true`, then retry. |
| `POST /api/v1/scout/discover` returns `status: "unavailable"` | Celery broker is unconfigured or unreachable | Check `CELERY_BROKER_URL` and Redis health (section 6.3). |
| Discovery runs but produces no candidates | LLM provider unconfigured or Tor unavailable | The unconfigured-provider path uses the deterministic watch-term query set. When `TOR_ENABLED=true`, both Ahmia (`scout-ahmia`) and link-graph BFS (strictly on already-approved `.onion` hosts, streaming 512 KiB cap via `httpx.stream` / `TorHttpClient.get_capped`) route over Tor; confirm Tor bootstrap (`dc exec tor /entrypoint.sh healthcheck`, section 6.8). |
| `HTTP 422` on `POST /api/v1/scout/candidates/{candidate_id}/approve` | `composite_score < 0.5` or network-tier policy violation | `ck_source_candidates_approval_requires_threshold` blocks approval below `0.5`; `tor_onion` forbids `clearnet_fallback_allowed=true` and requires `max_circuits_per_source >= 1`. |
| `HTTP 409` on `POST /api/v1/scout/candidates/{candidate_id}/approve|reject|quarantine` | Candidate is already approved, quarantined (on approve), or a source already exists for its canonical URL | Already-approved candidates cannot be re-approved, rejected, or quarantined; quarantined candidates cannot be approved (`quarantined candidate cannot be approved`). Manage promoted sources in the Sources tab. |
| Tor unavailable during Scout discovery | `tor` service down or not bootstrapped | When `TOR_ENABLED=true`, Ahmia searches also route over Tor (`scout-ahmia`) so watch terms are not exposed to clearnet, meaning a Tor outage pauses both Ahmia and link-graph gathering until Tor recovers (link-graph BFS only fetches already-approved `.onion` hosts and never leaks to clearnet). Check `dc ps tor`, `dc logs tor`, and `/api/v1/tor/health` (section 6.8). |

### 6.12 AI Parser & Entity Extraction (PR-07)

The AI Parser reads normalized text for `raw_documents` (from MinIO with SHA-256 verification and a 16 MB cap, falling back to `raw_documents.text_excerpt` when MinIO is unconfigured or when the object fails digest/UTF-8/size checks), chunks oversized documents (`chunker.py`), extracts entities and findings through `LLMRouter` (`extractor.py`: `Role.CORPUS_ANALYST`, `LLMTaskType.EXTRACTION`, Draft 2020-12 `PARSER_RESPONSE_SCHEMA`, per-chunk SHA-256 boundary prompt-injection hardening, combo-password span exclusion, and case-insensitive drop/scrubbing for combo passwords of 4+ chars) with a deterministic fallback (`deterministic.py`), grounds every evidence span against `normalized_text` (`span_verifier.py`: zero-trust offset verification + computed canonical SHA-256), normalizes entity values mirroring `sf_normalized_value_valid`, merges records (`merge_extracted_records`), and upserts entities + idempotently inserts findings (`ON CONFLICT (tenant_id, fingerprint) DO NOTHING`) with `llm_runs` audit (`store.py`). Contract: `docs/contracts/pr-07-parser-contract.md`. No migration ships with PR-07; all invariants are enforced by existing `raw_documents` / `entities` / `findings` / `llm_runs` checks.

- Environment knobs (`.env`; model IDs live only in the router config, never in code):
  - `PARSER_CHUNK_MAX_CHARS` — max characters per chunk (default `12000`, range `500..100000`).
  - `PARSER_CHUNK_OVERLAP_CHARS` — overlap between adjacent chunks (default `500`, must be `< PARSER_CHUNK_MAX_CHARS`).
  - `PARSER_MAX_CHUNKS_PER_DOC` — hard cap of chunks per document; beyond it the tail is truncated and `chunks_truncated=true` is recorded in the task summary (default `32`, range `1..200`).
  - `PARSER_MIN_CONFIDENCE` — LLM findings below this confidence are dropped before persistence (default `0.25`, range `0.0..1.0`).

#### Operator workflow

1. **Inspect documents** — `GET /api/v1/parser/documents?limit=50&offset=0` (optional `source_id`) returns `{total, items}`; each `RawDocumentSummary` shows `id`, `source_id`, `crawl_job_id`, `content_sha256`, `content_type`, `byte_size`, `has_normalized_text`, `text_excerpt_preview`, `finding_count`, `captured_at`, `created_at`. A document is parseable only when `has_normalized_text` is `true` (`normalized_text_sha256 IS NOT NULL`).
2. **Trigger parse** — `POST /api/v1/parser/parse` body `{"document_id": "<uuid>", "force_deterministic": false}` enqueues the Celery task `sentinelforge.parse_document` with `{tenant_id, document_id, force_deterministic}`, writes `audit_log` action `parser.parse_triggered`, and returns `202 {"task_id": "<id>|null", "document_id": "<uuid>", "status": "queued"|"unavailable", "tenant_id": "<uuid>", "detail": null|"<reason>"}`. Re-parsing an already-parsed document is idempotent (`ON CONFLICT (tenant_id, fingerprint) DO NOTHING`).
3. **Inspect findings & evidence spans** — `GET /api/v1/parser/findings?limit=50&offset=0` (optional `finding_type`, `severity`, `status`, `document_id`, `min_confidence`) returns `{total, items}`; each `ExtractedFindingResponse` shows `finding_type`, `title`, `summary`, `severity`, `risk_score`, `risk_breakdown`, `confidence`, `entity_id`, `entity_type`, `entity_value`, `raw_document_id`, `status`, `discovered_at`, and `evidence_spans[]` (`{document_id, start_char, end_char, excerpt_sha256}`). Open one document with `GET /api/v1/parser/documents/{document_id}` to inspect its bounded `text_excerpt` and anchored `findings[]` (full MinIO `normalized_text` is never returned).
4. **Inspect LLM extraction audit** — `GET /api/v1/parser/runs?limit=25&offset=0` shows `llm_runs` rows (`task_type = 'extraction'`): `role`, `provider`, opaque `model`, `effort`, token counts, cost, latency, `attempts`, `fallback_depth`, `status`, `error_detail`, `created_at`. Status consistency is enforced by `ck_llm_runs_status_consistent`.
5. **Verify in the UI** — open `http://127.0.0.1:3000/modules/darkweb`; the Evidence Viewer workspace proxies through same-origin `/api/parser/*` routes (`/api/parser/documents`, `/api/parser/documents/[id]`, `/api/parser/findings`, `/api/parser/parse`, `/api/parser/runs`) with `Cache-Control: no-store`.

#### Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `POST /api/v1/parser/parse` returns `status: "unavailable"` | Celery broker unconfigured or unreachable | Check `CELERY_BROKER_URL` and Redis health (section 6.3). |
| No LLM provider configured or `force_deterministic: true` | `LLM_CORPUS_ANALYST_PROVIDER` / credentials unset, or deterministic mode requested | `DocumentParser` falls back to `DeterministicExtractor` (`deterministic.py`: combo lists with password isolation + case-insensitive secret drop/scrub, emails, domains, IPs, E.164 phones, hashes, stealer/paste classification) without failing the task. |
| `HTTP 422` on `POST /api/v1/parser/parse` | Document is not text-bearing (`normalized_text_sha256 IS NULL`) | Only `raw_documents` rows with normalized text (`ck_raw_documents_text_pair`) can be parsed; check `has_normalized_text` via `GET /api/v1/parser/documents/{id}`. |
| Spans or records dropped during parse | Hallucinated/out-of-bounds span, span overlapping a combo password, unmentioned entity, or combo password echoed by model | `verify_and_ground_span` drops spans that cannot be grounded in `normalized_text` and computes canonical `excerpt_sha256` from the verified slice; `DocumentParser.ground_record` rejects spans overlapping combo password ranges, drops any LLM entity containing a detected combo password (≥4 chars, case-insensitively), and scrubs `title`/`summary` with `re.IGNORECASE`. |
| Oversized document truncated | `len(normalized_text)` exceeds `PARSER_CHUNK_MAX_CHARS * PARSER_MAX_CHUNKS_PER_DOC` | Chunking caps at `PARSER_MAX_CHUNKS_PER_DOC` chunks with `PARSER_CHUNK_OVERLAP_CHARS` overlap; `chunks_truncated=true` is recorded in the task summary. Raise `PARSER_MAX_CHUNKS_PER_DOC` to parse more. |
| Missing entities | Entity value failed normalization | `normalize_entity_value` mirrors `sf_normalized_value_valid`; values that are not lowercased, trimmed, in-range, or kind-valid (e.g. phone not `^\+[1-9][0-9]{6,14}$`, hash not 32/40/64/128 hex) are dropped before the upsert. |

## 7. Rollback

Decide first whether the bad change touched the database schema. The PR's **Migrations** section says so.

**Code-only change (no migration):**

```bash
git revert <merge-commit-sha>        # on a branch; open a PR with the revert
make build && make up
curl -si localhost:8000/health/ready # expect 200
```

**Change with a migration:**

```bash
make down                                                          # stop writers first
dc run --rm api alembic downgrade <revision-before-the-PR>         # from the PR's Migrations section
git revert <merge-commit-sha>
make build && make up
dc exec -T api alembic current                                     # must print <revision-before-the-PR>
```

Take a backup before any downgrade that drops a column or table:

```bash
dc exec -T postgres pg_dump -U sentinelforge -Fc sentinelforge > backup-$(date +%Y%m%d-%H%M%S).dump
# restore:  dc exec -T postgres pg_restore -U sentinelforge -d sentinelforge --clean < backup-....dump
```

**Configuration change (e.g. a model id or provider in `.env`):** restore the previous `.env` value, then `dc up -d api worker`. No rebuild needed — that is the point of keeping model ids out of code.

**Full local reset (destroys every volume: database, queue, evidence):** `make clean && make up`. Never run this on a stack holding real evidence; evidence objects are the audit trail for every finding.

After any rollback: run the section 4 checks and `make test`, and record what was rolled back and why in the PR or incident note.
