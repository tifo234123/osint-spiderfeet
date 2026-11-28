# PR-06 contracts — AI Scout dark-web source discovery

**Authoritative references:** `docs/scout-architecture.md`, `docs/contracts/pr-02-data-model.md` (schema §3.4–3.5), `docs/contracts/pr-03-tor-subsystem.md`, `packages/shared/schemas/source_registry.schema.json`. Implementers of `apps/worker/sentinelforge_worker/scout/` (discovery), `apps/api/sentinelforge_api/scout/` (approval API) and `apps/web/src/app/api/scout/*` (Next.js proxy routes) adhere to this document.

PR-06 adds: Scout discovery (LLM watch-term-bound queries → Ahmia `.onion` index routed over Tor `scout-ahmia` when `TOR_ENABLED=true` → Tor link-graph BFS strictly on already-approved `.onion` hosts → deterministic 3-signal scoring → `source_candidates` upsert → human approval gate → `sources` promotion), the Scout API, Next.js proxy routes, and the Sources workspace AI Scout Queue + Discovery Runs tabs. It ships **no** endpoints outside the six listed below and no changes to the PR-02 schema; all invariants are enforced by existing `watchlist` / `source_candidates` / `sources` / `llm_runs` / `audit_log` checks.

## 0. Scope and invariant summary

PR-06 modifies no table, column, constraint name or migration number. Everything below is enforced by `pr-02-data-model.md` revision `0004` (§3.4 `source_candidates`, §3.5 `sources`) and the verbatim check constraints:

| Constraint | Meaning |
|---|---|
| `ck_source_candidates_auto_scrape_requires_approval` | `auto_scrape_eligible` true requires `composite_score >= 0.5` AND `status = 'approved'` |
| `ck_source_candidates_approval_requires_threshold` | `status = 'approved'` requires `composite_score >= 0.5` |
| `ck_source_candidates_onion_isolation` | `network_tier = 'tor_onion'` requires `tor_circuit_isolation_required` |
| `ck_source_candidates_query_when_query_discovered` | `discovered_via = 'query'` requires a non-blank `discovery_query` |
| `ck_sources_enabled_requires_approval` | `enabled` requires `approved_by` and `candidate_id` |
| `ck_llm_runs_status_consistent` | `status = 'succeeded'` requires `response_sha256` set and no `error_detail`; every other status has `error_detail` |

Database convention reminders (PR-02 §1): every table is tenant-scoped (`tenant_id` not null, no default, no `tenants` table); composite FKs are `(tenant_id, fk) REFERENCES parent(tenant_id, id)`; enums are `varchar` with named `CHECK`; floats reject `NaN` via range checks; model IDs are opaque, never hardcoded.

## 1. Architecture overview

The discovery loop is one unidirectional pass; the LLM proposes text (queries + reasoning) and never fetches anything. Code computes all scores and enforces every gate. A human makes the only promotion decision.

```
watchlist (tenant enabled watch terms)
      │
      ▼
LLMRouter (Role.SCOUT, TaskType.DISCOVERY)
      │  watch-term-bound query validation (query must contain ≥1 watch term;
      │  unconfigured provider → deterministic fallback query set)
      ▼
Ahmia .onion search (routed over Tor `scout-ahmia` when TOR_ENABLED=true,
│streaming 512 KiB cap via httpx.stream)
│+ Tor link-graph BFS strictly on already-approved .onion hosts (depth ≤ 2,
│streaming 512 KiB cap via TorHttpClient.get_capped; records cross-host
│.onion links as discovered candidate edges WITHOUT fetching unapproved hosts)
▼
Deterministic 3-signal Scorer
│  composite = 0.5·watch_term_hit_rate + 0.25·freshness(14-day half-life;
│            extracted timestamps only, 0.0 when absent)
│            + 0.25·normalized link centrality   (all in [0, 1])
▼
source_candidates upsert (tenant_id, canonical_url_or_handle)
│  auto_scrape_eligible = FALSE always on discovery
│  composite >= 0.5 → pending_review ; composite < 0.5 → discovered
│  never overwrites human-reviewed statuses (approved / rejected / quarantined)
▼
Human approval  POST /api/v1/scout/candidates/{candidate_id}/approve
│  discovered, pending_review, and rejected candidates with composite_score >= 0.5
│  may be approved; quarantined and already-approved candidates are blocked (409)
│  atomically promotes candidate → sources (candidate_id, approved_by,
│  approved_at, audit_log row source_candidate.approve in same transaction)
│  reject → status rejected ; quarantine → status quarantined
```

### 1.1 Scoring (deterministic, code only)

Three signals in `[0, 1]`, weights fixed by code:

- `watch_term_hit_rate` — weight `0.5`. Fraction of sampled evidence pages mentioning at least one watch term.
- `freshness_score` — weight `0.25`. Exponential decay `exp(-ln(2) · age_days / half_life_days)` computed from extracted post/page timestamps (`<time datetime>`, published meta tags, or HTTP `Last-Modified`); default half-life `14` days. When no post/page timestamp is present, `freshness_score = 0.0` (so zero-watch-term candidates cannot reach `>= 0.5` from clock-now rounding).
- `link_centrality_score` — weight `0.25`. Normalized in-degree of the candidate URL in the link graph built from approved `.onion` sources.

`composite_score = 0.5·hit_rate + 0.25·freshness + 0.25·centrality`, truncated to 4 decimals (`_floor4`) so a sub-threshold score cannot round up to `0.5000`. The model does not set any score; its only output is `reasoning` (mandatory, non-blank, ≤ 8000 chars).

### 1.2 Promotion gate

Discovery writes to `source_candidates` only. Promotion to `sources` happens exactly once per candidate, through `POST /api/v1/scout/candidates/{candidate_id}/approve`, in one transaction: candidate `status → 'approved'` and `auto_scrape_eligible → true`, source row inserted with `candidate_id`, `approved_by`, `approved_at = now()`, and `audit_log` entry `source_candidate.approve`. Candidates in `discovered`, `pending_review`, or `rejected` status with `composite_score >= 0.5` may be approved; `quarantined` candidates are blocked with HTTP `409` (`quarantined candidate cannot be approved`), alongside already-approved candidates (`409`). Reject sets `status = 'rejected'` (`source_candidate.reject`); quarantine sets `status = 'quarantined'` (`source_candidate.quarantine`). Only an approved source with `candidate_id` and `approved_by` can be enabled (`ck_sources_enabled_requires_approval`, `ck_sources_composite_score` bounds `composite_score` to `0.5..1`).

## 2. API wire schemas

All Scout API paths live under `/api/v1/scout`. Request bodies are JSON; every response is JSON with `Cache-Control: no-store`. Tenant scoping is resolved server-side from the service's tenant context (`DEV_TENANT_ID` until PR-13 auth/RBAC). All timestamps are RFC 3339 UTC. UUIDs are lowercase canonical form.

### 2.1 `GET /api/v1/scout/candidates` — review queue

Query params: `status` (optional, one of `discovered`, `pending_review`, `approved`, `rejected`, `quarantined`), `network_tier` (optional, one of `clearnet`, `tor_onion`, `telegram_mtproto`, `local`), `min_score` (optional float `0..1`), `limit` (int `1..200`, default `50`), `offset` (int `>= 0`, default `0`).

Response (200): `SourceCandidateListResponse` `{ "total": int, "items": SourceCandidateResponse[] }`, where each `SourceCandidateResponse` contains:

| Field | Type | Notes |
|---|---|---|
| `id` | UUID | candidate primary key |
| `source_type` | string | `paste_site`, `breach_forum`, `leak_forum`, `market_listing`, `telegram_channel`, `hibp_feed`, `local_corpus` |
| `network_tier` | string | `clearnet`, `tor_onion`, `telegram_mtproto`, `local` |
| `canonical_url_or_handle` | string | normalized URL/handle, ≤ 2048 |
| `discovered_via` | string | `query`, `link_graph`, `seed` |
| `discovery_query` | string \| null | present when `discovered_via = 'query'` |
| `reasoning` | string | explanation, non-blank |
| `watch_term_hit_rate` | float | `0..1` |
| `freshness_score` | float | `0..1` |
| `link_centrality_score` | float | `0..1` |
| `composite_score` | float | `0..1` |
| `admission_threshold` | float | always `0.5` |
| `auto_scrape_eligible` | boolean | `false` until human approval |
| `status` | string | queue status |
| `tor_circuit_isolation_required` | boolean | `true` for `tor_onion` |
| `evidence_doc_ids` | UUID[] | `raw_documents` references |
| `llm_run_id` | UUID \| null | audit provenance |
| `discovered_at` | timestamp | RFC 3339 UTC |

### 2.2 `POST /api/v1/scout/discover` — trigger a discovery run

Body (optional): `ScoutDiscoverRequest` `{ "max_candidates": int (1..200, default 50), "include_seeds": boolean (default false) }`. Enqueues the Celery task `sentinelforge.scout_discover` with kwargs `{ tenant_id, max_candidates, include_seeds }` and writes an `audit_log` row `scout.discover_triggered` when queued. Returns `202` with `ScoutDiscoverResponse`: `{ "task_id": string | null, "status": "queued" | "unavailable", "tenant_id": UUID, "detail": string | null }`. When the tenant has no enabled `watchlist` rows and `include_seeds` is false, the worker completes cleanly with `status: "no_watch_terms"`. When the LLM provider is unconfigured, the router falls back to the deterministic watch-term query set without calling any provider (see §4).

### 2.3 `POST /api/v1/scout/candidates/{candidate_id}/approve`, `/reject`, `/quarantine`

Approve body (`CandidateApproveRequest`):
- `name` (string, 1..200)
- `politeness_delay_seconds` (int, 1..86400, default 10)
- `max_circuits_per_source` (int, 0..8, default 3; `>= 1` required for `tor_onion`, `0` required for `telegram_mtproto` / `local`)
- `clearnet_fallback_allowed` (boolean, default false; must be false for `tor_onion`, `telegram_mtproto`, and `local`)
- `enabled` (boolean, default true)

Approve response (201): `CandidateApproveResponse` `{ "candidate": SourceCandidateResponse, "source": SourceResponse }`. `discovered`, `pending_review`, and `rejected` candidates with `composite_score >= 0.5` may be approved; `quarantined` candidates and already-approved candidates return `409 Conflict`.
Reject / quarantine body (optional `CandidateDecisionRequest`): `{ "reason": string | null }`.
Reject / quarantine response (200): `SourceCandidateResponse`.
Each decision atomically writes the `audit_log` row (`source_candidate.approve`, `source_candidate.reject`, or `source_candidate.quarantine`) in the same transaction.

### 2.4 `GET /api/v1/scout/runs` — discovery run history

Query params: `limit` (int `1..200`, default `25`), `offset` (int `>= 0`, default `0`).

Response (200): `ScoutRunListResponse` `{ "total": int, "items": ScoutRunResponse[] }`, where each `ScoutRunResponse` contains `{ id, task_type, provider, model, effort, prompt_tokens, completion_tokens, estimated_cost_usd, latency_ms, attempts, fallback_depth, status, error_detail, created_at }`. Backed by `llm_runs` rows where `role = 'scout'` scoped to the active tenant (status consistent per `ck_llm_runs_status_consistent`).

## 3. Next.js proxy routes (`apps/web/src/app/api/scout/*`)

Same-origin Next.js API routes proxy `apps/api` so the browser never calls the API directly. Every route validates responses with `@sentinelforge/shared-ts` guards, sanitizes upstream errors (hiding internal hostnames), and returns `Cache-Control: no-store`.

| Route | Forwards to | Method |
|---|---|---|
| `/api/scout/candidates` | `GET /api/v1/scout/candidates?status=…&network_tier=…&min_score=…&limit=…&offset=…` | GET |
| `/api/scout/discover` | `POST /api/v1/scout/discover` | POST |
| `/api/scout/candidates/[id]/approve` | `POST /api/v1/scout/candidates/{id}/approve` | POST |
| `/api/scout/candidates/[id]/reject` | `POST /api/v1/scout/candidates/{id}/reject` | POST |
| `/api/scout/candidates/[id]/quarantine` | `POST /api/v1/scout/candidates/{id}/quarantine` | POST |
| `/api/scout/runs` | `GET /api/v1/scout/runs?limit=…&offset=…` | GET |

Proxy routes add no business logic: they validate canonical UUID format on `[id]` for candidate action routes (returning `400` with `Cache-Control: no-store` if invalid), accept an empty request body cleanly on `/api/scout/discover` (defaulting to `{}` while rejecting malformed non-JSON bodies with `400`), forward allowlisted query parameters and JSON bodies, map upstream status codes (`201` on successful `/approve`, `200`, `4xx`/`5xx`, `504` on timeout, `502` on unreachable/invalid), and set `Cache-Control: no-store` on every response.

## 4. Threat model & defensive guardrails

- **Prompt-injection containment.** Every LLM-proposed query is post-validated against the tenant `watchlist`: a query containing no watch term is rejected before execution, so Scout cannot drift into monitoring third parties. The model's output is parsed into a strict schema (`additionalProperties: false`) and validated again on write; invalid output is rejected and logged, never repaired.
- **v3-only `.onion` canonicalization & approved-host crawl boundary.** Ahmia results and link-graph links are normalized to `http://<56 base32 chars>.onion`; v2 (16-char) and malformed addresses are dropped. Link-graph BFS stays strictly on already-approved `.onion` hosts (`depth <= 2`), recording cross-host `.onion` links as discovered candidate edges without fetching unapproved hosts. Both Ahmia (`httpx.stream`) and `LinkGraphCrawler` (`TorHttpClient.get_capped`) enforce a streaming 512 KiB body cap during download. Discovery never follows cross-host or clearnet redirects and never leaks to clearnet; when `TOR_ENABLED=true`, Ahmia searches also route over Tor (`scout-ahmia`) so watch terms are not exposed to clearnet.
- **Zero offensive/purchasing actions.** Scout only reads publicly reachable pages. It never authenticates with credentials it does not own, never posts, never interacts with sellers, never buys or downloads dumps, and never attempts account takeover. `clearnet_fallback_allowed` is false for `tor_onion` and never applies during discovery.
- **Human-in-the-loop gate.** No candidate becomes crawlable without `POST /api/v1/scout/candidates/{candidate_id}/approve`; `auto_scrape_eligible` is always false on discovery, and `enabled` requires `approved_by` + `candidate_id` (`ck_sources_enabled_requires_approval`). Scoring is deterministic code output, not a model decision, and every status change is appended to `audit_log`, never overwritten.

## 5. Observer notes (read-only)

None of the endpoints in §2 return an LLM key, a secret, or evidence text. `details_json` in `audit_log` holds ids and before/after non-secret values only. Model IDs are configured only in `.env` (`LLM_SCOUT_PROVIDER`, `LLM_SCOUT_MODEL`, `LLM_SCOUT_EFFORT`) and never appear in code, responses, or this contract.
