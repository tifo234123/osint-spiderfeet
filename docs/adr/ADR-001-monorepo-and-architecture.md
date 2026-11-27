# ADR-001 — Monorepo layout and system architecture

- **Status:** Accepted
- **Date:** 2026-11-27
- **Scope:** PR-01 (monorepo skeleton); sets the boundaries every later PR builds inside.
- **Companion documents:** [`docs/contracts/pr-01-contracts.md`](../contracts/pr-01-contracts.md) (wire contracts), [`docs/runbook.md`](../runbook.md) (operations).

## 1. Context

SENTINELFORGE is a self-hosted breach and dark-web intelligence platform for an **authorized organization** monitoring its **own** exposure: its domains, its employees' corporate identities, its brands and its IP space. It ingests known breach data, discovers and reads dark-web sources over Tor, correlates findings into an exposure graph, and produces evidence-cited reports.

Scope is strictly defensive. The platform never purchases or trades stolen data, never authenticates with a leaked credential (no credential stuffing, no account-takeover validation), never posts, replies or registers on a monitored source, and never takes any action against a third party. These are architectural constraints, not policy text: sections 6 and 7 place them in code paths that a reviewer can check.

PR-01 delivers only the skeleton: the workspace, the three apps, the two shared packages, the compose stack, health and status endpoints, and the LLM provider roster read from configuration. It ships no ingestion, scraping or scoring.

## 2. Decision — one monorepo, two toolchains

A single repository holds every deployable and every shared contract. Python is managed by `uv` (one project per directory, each with a `dev` extra), TypeScript by `pnpm` workspaces (`pnpm-workspace.yaml` lists `apps/web` and `packages/shared-ts`). The root `Makefile` and its Windows twin `make.ps1` are the only entry points an operator or CI needs; their target names are identical and must stay so.

```text
sentinelforge/
├── apps/
│   ├── api/            FastAPI service            → Python package sentinelforge_api
│   ├── worker/         Celery worker (+ beat)     → Python package sentinelforge_worker
│   └── web/            Next.js + TypeScript UI    → npm package @sentinelforge/web
├── packages/
│   ├── shared/         Pydantic schemas, settings, LLMRouter → Python package sentinelforge_shared
│   └── shared-ts/      TypeScript mirrors of the wire schemas → npm package @sentinelforge/shared-ts
├── infra/
│   └── docker-compose.yml   postgres, redis, minio, api, worker, web (tor from PR-03)
├── docs/
│   ├── adr/            Architecture decision records (this file)
│   ├── contracts/      Per-PR wire contracts
│   └── runbook.md      Operator runbook
├── .github/            CI workflows, PR template
├── .env.example        The full configuration surface; .env is never committed
├── Makefile, make.ps1  Task runner, POSIX and Windows parity
└── package.json, pnpm-workspace.yaml
```

Why a monorepo: the API, the worker and the UI share wire schemas that must change atomically. One PR changes the Pydantic model, its TypeScript mirror and both consumers, and CI proves them together. Why not a single Python project: the api and the worker have different dependency weights (the worker will carry Tor, parsing and extraction libraries the api must not import) and different container images.

### 2.1 Dependency direction

```text
apps/web ──► packages/shared-ts
apps/api ──► packages/shared ◄── apps/worker
```

- `packages/shared` imports nothing from `apps/*`. It owns the Pydantic wire models, the `Settings` object that parses `.env`, and the `LLMRouter`.
- `apps/api` and `apps/worker` never import each other. They communicate only through Postgres rows, Celery messages on Redis, and objects in MinIO.
- `apps/web` talks to the api only over HTTP; it never reaches Postgres, Redis or MinIO.
- `packages/shared-ts` is the TypeScript mirror of the subset of `packages/shared` that crosses the HTTP boundary. **The Pydantic model is the source of truth.** A contract test in `packages/shared` emits JSON Schema for every wire model and the golden JSON examples in `docs/contracts/` are validated against both the Pydantic model and the TypeScript type (through a `satisfies` fixture in `packages/shared-ts`), so drift fails CI.

## 3. Service boundaries

| Service | Owns | Talks to | Never does |
|---|---|---|---|
| `api` (FastAPI, port 8000) | HTTP surface, request validation, authn/authz (from PR-02), read models, enqueueing jobs | Postgres (read/write), Redis (Celery producer, cache), MinIO (presigned reads), LLM providers (interactive only, through `LLMRouter`) | Scrapes, opens Tor circuits, runs long jobs inline |
| `worker` (Celery) | Ingestion, Tor collection (PR-03), extraction, correlation, scoring, report rendering | Postgres, Redis (broker + results), MinIO (evidence writes), LLM providers (through `LLMRouter`), Tor SOCKS (PR-03) | Serves HTTP, holds user sessions |
| `web` (Next.js, port 3000) | Operator UI | `api` only | Holds secrets other than its own session cookie key; calls an LLM |
| `postgres` (5432) | Relational state, the exposure graph tables, audit log | — | — |
| `redis` (6379) | Celery broker (db 1), result backend (db 2), api cache and rate limits (db 0) | — | Stores anything that must survive a restart |
| `minio` (9000 API / 9001 console) | Immutable evidence objects (raw captures, normalized text, report PDFs) in bucket `MINIO_BUCKET_EVIDENCE` | — | — |
| `tor` (PR-03) | SOCKS egress for the worker only | Internet | Accepts connections from api or web |

Redis database numbers come from `.env.example` and are fixed: `0` api cache, `1` Celery broker, `2` Celery results. Mixing them makes a `FLUSHDB` during debugging destroy the queue.

Migrations are Alembic, owned by `apps/api`, run explicitly by `make migrate`. The worker never runs migrations; it fails readiness if the schema revision is behind the head it was built with (from PR-02, when the first table lands).

## 4. LLMRouter — one door to every model

All model calls, from api and worker alike, go through `sentinelforge_shared.llm.LLMRouter`. No module imports a provider SDK directly; a lint rule (ruff `banned-api` on `anthropic`, `google.genai`, `openai` outside `sentinelforge_shared/llm/adapters/`) enforces it.

### 4.1 Providers

| Provider id | Adapter | Transport | Credentials (env) |
|---|---|---|---|
| `anthropic` | `AnthropicAdapter` | Anthropic Messages API, official SDK | `ANTHROPIC_API_KEY` |
| `nvidia` | `NvidiaNimAdapter` | OpenAI-compatible Chat Completions against NVIDIA NIM, `openai` SDK with `base_url` | `NVIDIA_API_KEY`, `NVIDIA_API_BASE_URL` (defaults to the hosted endpoint; point it at a self-hosted NIM to keep data on-prem) |
| `gemini` | `GeminiAdapter` | Google Gen AI SDK | `GEMINI_API_KEY` |

The provider set is a closed enum in `packages/shared`. Adding a provider is an ADR amendment plus an adapter, a settings field and a contract update.

### 4.2 Roles, not models

Code asks for a **role**, never a model: `router.complete(role=Role.CORPUS_ANALYST, ...)`. The role roster is read from `LLM_<ROLE>_PROVIDER`, `LLM_<ROLE>_MODEL`, `LLM_<ROLE>_EFFORT` for the roles `ARCHITECT`, `SCOUT`, `IMPLEMENTER_CORE`, `IMPLEMENTER_SURFACE`, `CORPUS_ANALYST`, `VERIFIER`, `REVIEWER`, `REDTEAMER`.

**No model id appears in source, tests, fixtures or Dockerfiles.** Model ids are opaque strings that exist only in `.env` / `.env.example` and in deployment configuration. Tests use obviously fake ids (`test-model-a`). A CI grep rejects provider model-id patterns outside `.env.example` and `docs/`. A model upgrade is an env change and a restart, never a code change.

`effort` is one of `low | medium | high`. Each adapter maps it to the provider's own knob (Anthropic extended-thinking/effort budget, Gemini thinking budget, NIM `reasoning_effort` where the served model supports it, otherwise ignored and logged once at startup).

### 4.3 Fallback chain and limits

- `LLM_FALLBACK_CHAIN` (default `anthropic,nvidia,gemini`) is an ordered list of provider ids.
- A call first tries the role's own binding. On a **retryable** failure (connect error, timeout after `LLM_REQUEST_TIMEOUT_SECONDS`, HTTP 408/429/5xx) it retries with jittered exponential backoff up to `LLM_MAX_RETRIES`, then moves to the next provider in the chain that is not the one that just failed.
- On a fallback provider the router uses that provider's fallback model, read from `LLM_FALLBACK_<PROVIDER>_MODEL` (`LLM_FALLBACK_ANTHROPIC_MODEL`, `LLM_FALLBACK_NVIDIA_MODEL`, `LLM_FALLBACK_GEMINI_MODEL`). A provider without a key or without a fallback model is skipped. These three variables are **not yet in `.env.example`**; adding them is a PR-01 follow-up for the owner of that file (see the contracts document, section 7).
- HTTP 401/403 marks the provider unavailable for the life of the process and falls through. HTTP 400 and content-policy refusals do **not** fall through: the same request will fail the same way elsewhere, and silently retrying a refused request on another vendor is not acceptable.
- `LLM_MONTHLY_COST_CAP_USD` is a hard cap. From the PR that adds the first real call, every completion records provider, model, input/output tokens and estimated cost in Postgres; when month-to-date spend reaches the cap the router raises `LLMBudgetExceeded` and the calling job fails visibly. PR-01 only reads and reports the cap.
- Every response records `{provider, model, role, effort, prompt_sha256, fallback_depth}` beside the output it produced, so any AI-derived artifact can be traced to the exact model that wrote it.

A missing key is **not** a startup error: the stack must boot with no LLM credentials so that infrastructure can be verified first. It is reported as `configured: false` by `/api/v1/llm/providers`. An unknown provider id or effort value in a role binding **is** a startup error (fail fast on typos).

## 5. Tor as a first-class subsystem (plan for PR-03)

Tor is not a proxy setting on an HTTP client; it is a service with its own container, network, health and budget.

- **Container.** A dedicated `tor` service built from a pinned Debian package, exposing SOCKS on `TOR_SOCKS_PORT` (9050), the control port on `TOR_CONTROL_PORT` (9051, `HashedControlPassword` derived from `TOR_CONTROL_PASSWORD` at entrypoint, never baked in the image) and an HTTP tunnel on `TOR_HTTP_TUNNEL_PORT` (8118) for libraries that cannot speak SOCKS. No port is published to the host.
- **Network isolation.** Compose gets a second network, `tor_net`. Only `tor` and `worker` join it. The api and web cannot reach Tor; the worker's clearnet HTTP client and its Tor client are distinct objects so a clearnet fetch can never leak through Tor and an onion fetch can never fall back to clearnet.
- **Circuit isolation.** Each monitored source gets its own SOCKS username (`IsolateSOCKSAuth`), so sources never share a circuit. At most `TOR_MAX_CIRCUITS_PER_SOURCE` concurrent circuits per source; `NEWNYM` per source is rate-limited by `TOR_CIRCUIT_COOLDOWN_SECONDS`.
- **Collection is read-only.** The collector performs `GET` only, executes no JavaScript, submits no forms, follows no login or registration flow, downloads no executables or archives (content-type and magic-byte allowlist: HTML, text, JSON, images for screenshots), and caps response size. It reads only sources an operator has added to an allowlist, each with a recorded justification.
- **Health.** PR-03 adds a `tor` key to `/health/ready` checks (bootstrap 100% via the control port) and to `/api/v1/system/status`. Adding a key is non-breaking: clients must ignore unknown check keys (contract rule, section 2 of the contracts document). A stack without Tor stays `ready`; only collection tasks fail, loudly.

## 6. AI integrity and evidence-span traceability

LLMs extract, classify and summarize; they never become the source of a fact. The rules below are binding on every PR that adds an AI step.

1. **Evidence is immutable and content-addressed.** Every raw capture is written to MinIO under `evidence/<sha256>/raw` with its normalized text at `evidence/<sha256>/text.txt` (UTF-8, NFC, `\n` line endings). The Postgres `evidence` row stores the hash, source, capture time, Tor/clearnet flag and collector version. Evidence objects are never overwritten; object lock (governance mode) is enabled on the bucket when retention lands.
2. **Every AI-asserted claim carries at least one evidence span**: `{evidence_sha256, start, end, quote}`, where `start`/`end` are Unicode code-point offsets into `text.txt` and `quote == text[start:end]`.
3. **Spans are verified mechanically, not by a model.** After extraction, code reloads the evidence text and checks every span byte-for-byte. A claim with no verified span is stored as `unverified`, never shown as a finding, never scored, never placed in a report. A quote that the model paraphrased instead of copying fails verification by design.
4. **Model output is untrusted input.** It is parsed into Pydantic models with `extra="forbid"`; parse failure is a retryable job error, not something to repair with regexes.
5. **Collected content is untrusted data, never instructions.** Scraped text goes to the model inside delimited data blocks with an instruction that the block is data; the model has no tools that act on the outside world, so an injected instruction can at worst corrupt one extraction, which span verification then rejects.
6. **Provenance on every derived row**: the `{provider, model, role, effort, prompt_sha256, fallback_depth}` tuple from section 4.3, plus the evidence hashes it read.
7. **Scores are explainable.** A risk score is a deterministic function of verified findings with a stored breakdown; the LLM may write the narrative, it does not set the number.
8. **Secrets in evidence are minimized at ingest.** Leaked passwords are stored only as a keyed hash (HMAC-SHA-256 with a per-deployment key) plus a masked hint (`p******d`, length class); plaintext never reaches Postgres, logs, the UI or an LLM prompt. The same applies to session tokens and API keys found in dumps.

## 7. Security and secret hygiene

- **Configuration only through environment.** `.env` is gitignored (`.gitignore` excludes `.env` and `.env.*` except `.env.example`), never copied into an image (`.dockerignore` mirrors it), and read only by `Settings` in `packages/shared`. Every credential field is a Pydantic `SecretStr`.
- **No secret leaves the process in a response or a log.** Health, status and provider endpoints report booleans for credentials; error strings in check results are reduced to the exception class and a sanitized message (DSNs, URLs with userinfo and keys are stripped). A logging filter redacts values of every `SecretStr` field as a second line of defence.
- **Production refuses defaults.** With `APP_ENV=production`, startup fails if any of `POSTGRES_PASSWORD`, `MINIO_ROOT_PASSWORD`, `TOR_CONTROL_PASSWORD` equals the `.env.example` placeholder `change-me-in-production`, or if `CORS_ORIGINS` contains `*`.
- **Host exposure.** Compose publishes every port on `127.0.0.1` only. Exposing the stack beyond the host is a deployment decision made behind a TLS reverse proxy, not a compose default.
- **Secret scanning.** `make secrets` runs gitleaks with `--redact` against the working tree; CI runs it on every PR. `.gitleaks.toml` is referenced by the Makefile and must exist in the repo (PR-01 follow-up for its owner).
- **Least privilege in containers.** api, worker and web images run as a non-root user, with a read-only root filesystem where the framework allows it; only the worker has egress to LLM providers and, from PR-03, to Tor.
- **Authentication.** PR-01 ships no auth; `/api/v1/*` is unauthenticated and must not be exposed beyond localhost. PR-02 puts everything under `/api/v1` behind authentication; `/health/live` and `/health/ready` stay unauthenticated for orchestrators and reveal nothing beyond up/down and dependency names.

## 8. Failure modes

| Failure | Detected by | Behaviour | Operator action |
|---|---|---|---|
| Postgres down or unreachable | `/health/ready` `checks.postgres.status = "error"` | api answers 503 on readiness and on any DB-backed route; worker tasks retry with backoff; compose healthcheck holds dependents | `make ps`, `make logs`; runbook §6.2 |
| Redis down | readiness `checks.redis`; Celery connection errors | api readiness 503; enqueue calls fail with 503 (never dropped silently); worker reconnects | runbook §6.3 |
| MinIO down or bucket missing | readiness `checks.minio` | api readiness 503; evidence writes fail the task (never written elsewhere); api creates the bucket idempotently at startup | runbook §6.4 |
| Worker down or queue stuck | `/api/v1/system/status` `worker.status = "unreachable"` | api stays ready (it can serve reads); jobs queue in Redis and run when the worker returns | `make logs`, restart worker |
| No LLM key configured | `/api/v1/llm/providers` `configured: false` | stack boots; AI tasks fail with `LLMProviderUnavailable` | runbook §6.5 |
| Provider outage / 429 | router retries then falls back; `fallback_depth > 0` recorded | degraded quality is visible on every derived row | none, or pin a different role binding in `.env` |
| All providers in the chain fail | `LLMAllProvidersFailed` | task fails visibly; nothing half-written (writes happen after span verification) | check keys, quotas, `NVIDIA_API_BASE_URL` |
| Monthly cost cap reached | `LLMBudgetExceeded` | AI tasks stop; ingestion without AI continues | raise `LLM_MONTHLY_COST_CAP_USD` deliberately or wait for the month |
| Model hallucinates a quote | span verification | claim stored `unverified`, excluded from findings and reports | none; a high unverified rate is a prompt/model regression signal |
| Prompt injection in scraped content | span verification + no-tool sandbox | at worst one rejected extraction | none |
| Tor bootstrap fails (PR-03) | readiness `checks.tor` | collection tasks fail; everything else unaffected | runbook Tor section (PR-03) |
| Typo in role provider/effort | settings validation | api and worker refuse to start with the offending variable named | fix `.env` |

## 9. Consequences

- Every cross-boundary change is one PR touching Python models, TS mirrors and golden fixtures together; CI catches drift.
- Swapping or upgrading a model is configuration. The price is that `.env.example` must document every role and fallback variable, and CI must enforce the no-model-id rule.
- Two toolchains (uv + pnpm) and two task runners (make + make.ps1) must be kept in parity; the PR template's acceptance checklist covers both.
- Evidence-span verification will drop some correct-but-paraphrased model output. That cost is accepted: an unverifiable claim is worth less than no claim in a report that may be shown to legal or law enforcement.
