# PR-04 contracts — HIBP & Multi-Provider Breach Ingestion

Normative wire contracts, normalization rules, keyed password hashing, exposure risk scoring, and live provider specifications for SentinelForge PR-04 (HIBP & Multi-Provider Breach Ingestion).

Implementers of `packages/shared`, `packages/shared-ts`, `apps/api`, `apps/worker`, and `apps/web` adhere to this contract. Storage invariants and DDL build directly on [PR-02 contracts](pr-02-data-model.md).

---

## 1. Environment Configuration (`SharedSettings`)

All settings live on `sentinelforge_shared.config.SharedSettings` and are documented in `.env.example`. Secret fields are typed `SecretStr | None = None`, registered in `_SECRET_FIELDS` (blank strings normalize to `None`), and never serialized or logged in plaintext.

| Env Var | `SharedSettings` Field | Type | Default | Constraints |
|---|---|---|---|---|
| `HIBP_API_KEY` | `hibp_api_key` | `SecretStr \| None` | `None` | Secret; unset/blank -> provider returns `unconfigured` |
| `HIBP_USER_AGENT` | `hibp_user_agent` | `str` | `"SentinelForge/0.1 (defensive-security-monitor)"` | Sent as `user-agent` header on all HIBP / Pwned Passwords requests |
| `HIBP_RATE_LIMIT_SECONDS` | `hibp_rate_limit_seconds` | `float` | `1.6` | `>= 0.0`; minimum inter-request spacing for HIBP API v3 |
| `BREACH_CACHE_TTL_SECONDS` | `breach_cache_ttl_seconds` | `int` | `900` | `>= 0`; Redis cache TTL for normalized lookup results (`0` disables caching) |
| `BREACH_LOOKUP_TIMEOUT_SECONDS` | `breach_lookup_timeout_seconds` | `float` | `12.0` | `> 0`; per-provider HTTP timeout in seconds |
| `PASSWORD_HMAC_KEY` | `password_hmac_key` | `SecretStr \| None` | `None` | Secret; key for HMAC-SHA256 hashing of breached passwords |
| `CORPUS_IMPORT_ALLOWED_ROOTS` | `corpus_import_allowed_roots` | `str` | `"/tmp/sentinelforge-imports"` | Comma-separated allowlisted directory roots for local corpus imports |

---

## 2. Normalization, Password Hashing, and Risk Scoring

Implemented in `sentinelforge_shared.breach_normalize` and re-exported from `sentinelforge_shared`.

### 2.1 `normalize_email(raw: str) -> str`
- Rejects any ASCII/Unicode control characters (`ord(ch) < 32`, `ord(ch) == 127`, or Unicode category `C*`), preventing CRLF/header/null-byte injection.
- Strips outer spaces and lowercases.
- Rejects embedded whitespace, missing or multiple `@`, empty local part, local part `> 64` characters, or total length `> 320` characters.
- Validates and normalizes the domain via `normalize_domain` (including stripping a single trailing `.` and IDNA-encoding non-ASCII labels).
- Does **not** strip `+` tags (a tagged address may be the exact leaked identifier).

### 2.2 `normalize_domain(raw: str) -> str`
- Rejects control characters, embedded whitespace, and `@`.
- Strips outer spaces, lowercases, and strips at most one trailing `.`.
- IDNA-encodes non-ASCII domains (`xn--...`).
- Enforces total length `<= 253`, at least 2 dot-separated labels, RFC 1035/1123 label format `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`, and rejects all-numeric top-level labels (e.g., IPv4 literals).

### 2.3 `classify_lookup_query(raw: str) -> tuple[Literal["email", "domain"], str]`
- Rejects control characters and blank strings.
- Routes strings containing `@` to `("email", normalize_email(raw))`; all other queries route to `("domain", normalize_domain(raw))`.

### 2.4 `keyed_password_hash(password: str, hmac_key: str, *, version: int = 1) -> str`
- **Security invariant:** Cleartext breached passwords are NEVER stored in PostgreSQL, MinIO, Redis, OpenSearch, or logs.
- Computes `HMAC-SHA256(key=hmac_key.encode("utf-8"), msg=password.encode("utf-8"))` and formats the output as:
  ```text
  hmac-sha256$v1$<64 lowercase hex characters>
  ```
- Strictly satisfies the PostgreSQL `breach_accounts` constraint `ck_breach_accounts_password_keyed_hash_format` (`^hmac-sha256\$v[1-9][0-9]*\$[0-9a-f]{64}$`).
- Rejects empty `password`, blank `hmac_key`, or `version < 1`.

### 2.5 `compute_exposure_risk(breach_count, stealer_count, data_classes, has_plaintext_risk=False)`
Returns `(score, label, breakdown)` where:
- `score: float` in `[0.0, 100.0]` (rounded to 2 decimal places)
- `label: RiskLabel` (`"None"`, `"Low"`, `"Medium"`, `"High"`, `"Critical"`)
- `breakdown: dict[str, float]` containing the four additive, explainable components:

| Component Key | Formula | Cap |
|---|---|---|
| `breach_volume` | `0.0` if `breach_count == 0` else `min(35.0, 15.0 + (breach_count - 1) * 5.0)` | `35.0` |
| `stealer_exposure` | `0.0` if `stealer_count == 0` else `min(40.0, 35.0 + (stealer_count - 1) * 5.0)` | `40.0` |
| `sensitive_data_classes` | Sum over deduplicated, lowercased non-blank classes: High (`+12.0`: passwords, password hashes, credit cards, financial/banking, SSN/national/gov IDs, auth/session tokens, API/private keys, security questions, MFA/TOTP, medical/biometrics), Medium (`+4.0`: phone, address, DOB, IP, passport, driver license, password hints, private messages), Baseline (`+1.5`: emails, usernames, names, other) | `30.0` |
| `plaintext_password_risk` | `25.0` if `has_plaintext_risk` else `0.0` | `25.0` |

Score-to-label bands:
- `score == 0.0` → `"None"`
- `0.0 < score < 25.0` → `"Low"`
- `25.0 <= score < 50.0` → `"Medium"`
- `50.0 <= score < 75.0` → `"High"`
- `score >= 75.0` → `"Critical"`

---

## 3. Pydantic v2 Wire Contracts (`sentinelforge_shared.schemas`)

All models inherit from `_WireModel` (`extra="forbid"`, `frozen=True`).

### 3.1 Shared Literal Types
- `ProviderLookupState = Literal["ok", "not_found", "unconfigured", "rate_limited", "timeout", "error", "skipped"]`
- `RiskLabel = Literal["None", "Low", "Medium", "High", "Critical"]`

### 3.2 Breach Lookup Models

#### `BreachLookupRequest`
| Field | Type | Default / Constraint |
|---|---|---|
| `query` | `str` | required, `min_length=3`, `max_length=320` |
| `bypass_cache` | `bool` | `False` |
| `persist` | `bool` | `True` |
| `providers` | `list[BreachSourceProvider] \| None` | `None` (all applicable providers) |

#### `ProviderLookupStatus`
| Field | Type | Default / Constraint |
|---|---|---|
| `provider` | `BreachSourceProvider` | required |
| `status` | `ProviderLookupState` | required |
| `breach_count` | `int` | `0`, `ge=0` |
| `latency_ms` | `float` | `0.0`, `ge=0` |
| `cached` | `bool` | `False` |
| `detail` | `str \| None` | `None` (sanitized error/skip detail; never secrets) |

#### `BreachHit`
| Field | Type | Default / Constraint |
|---|---|---|
| `source_provider` | `BreachSourceProvider` | required |
| `external_key` | `str` | required |
| `name` | `str` | required |
| `title` | `str` | required |
| `domain` | `str \| None` | `None` |
| `breach_date` | `str \| None` | `None` |
| `added_date` | `str \| None` | `None` |
| `pwn_count` | `int` | `0`, `ge=0` |
| `description` | `str` | `""` |
| `data_classes` | `list[str]` | `[]` |
| `is_verified` | `bool` | `False` |
| `is_sensitive` | `bool` | `False` |
| `finding_type` | `FindingType` | `FindingType.BREACH_EXPOSURE` |
| `industry` | `str \| None` | `None` |
| `password_risk` | `str \| None` | `None` |
| `references` | `list[str]` | `[]` |
| `evidence_document_id` | `str \| None` | `None` |
| `finding_id` | `str \| None` | `None` |

#### `StealerExposure`
| Field | Type | Default / Constraint |
|---|---|---|
| `date_compromised` | `str \| None` | `None` |
| `operating_system` | `str \| None` | `None` |
| `computer_name_redacted` | `str \| None` | `None` |
| `total_corporate_services` | `int` | `0`, `ge=0` |
| `total_user_services` | `int` | `0`, `ge=0` |
| `antiviruses` | `list[str]` | `[]` |

#### `BreachLookupResponse`
| Field | Type | Default / Constraint |
|---|---|---|
| `query` | `str` | required (normalized) |
| `query_type` | `Literal["email", "domain"]` | required |
| `breached` | `bool` | required |
| `breach_count` | `int` | required, `ge=0` |
| `stealer_count` | `int` | required, `ge=0` |
| `risk_score` | `float` | required, `0.0 <= x <= 100.0` |
| `risk_label` | `RiskLabel` | required |
| `risk_breakdown` | `dict[str, float]` | `{}` |
| `exposed_data_classes` | `list[str]` | `[]` |
| `breaches` | `list[BreachHit]` | `[]` |
| `stealers` | `list[StealerExposure]` | `[]` |
| `providers` | `list[ProviderLookupStatus]` | `[]` |
| `persisted` | `bool` | `False` |
| `checked_at` | `AwareDatetime` | required (UTC) |

#### `BreachListResponse`
| Field | Type | Default / Constraint |
|---|---|---|
| `total` | `int` | required, `ge=0` |
| `items` | `list[BreachEventSummary]` | `[]` |

### 3.3 Pwned Passwords Models

#### `PwnedPasswordRequest`
| Field | Type | Default / Constraint |
|---|---|---|
| `sha1_prefix` | `str \| None` | `None`, regex `^[0-9A-Fa-f]{5}$` |
| `sha1_suffix` | `str \| None` | `None`, regex `^[0-9A-Fa-f]{35}$` |
| `password` | `SecretStr \| None` | `None` (never serialized in plaintext) |

Model validator:
- `sha1_prefix` and `sha1_suffix` must be supplied together (partial hash rejected).
- Either `(sha1_prefix AND sha1_suffix)` OR a non-empty `password` must be provided; never both empty.

#### `PwnedPasswordResponse`
| Field | Type | Default / Constraint |
|---|---|---|
| `pwned` | `bool` | required |
| `count` | `int` | required, `ge=0` |
| `checked_prefix` | `str` | required, regex `^[0-9A-F]{5}$` |

### 3.4 Local Corpus Import Models

#### `CorpusImportRequest`
| Field | Type | Default / Constraint |
|---|---|---|
| `file_path` | `str` | required, `min_length=1` |
| `source_name` | `str` | required, `min_length=1`, `max_length=120` |
| `format_hint` | `Literal["auto", "csv", "jsonl", "sql", "combo"]` | `"auto"` |
| `use_llm_column_inference` | `bool` | `True` |
| `dry_run` | `bool` | `False` |

#### `CorpusImportResponse`
| Field | Type | Default / Constraint |
|---|---|---|
| `source_name` | `str` | required |
| `detected_format` | `str` | required |
| `rows_processed` | `int` | required, `ge=0` |
| `entities_upserted` | `int` | required, `ge=0` |
| `breach_accounts_upserted` | `int` | required, `ge=0` |
| `findings_created` | `int` | required, `ge=0` |
| `llm_assisted` | `bool` | `False` |
| `dry_run` | `bool` | `False` |

---

## 4. Live Provider Specifications

All external providers run over HTTPS with `timeout = BREACH_LOOKUP_TIMEOUT_SECONDS`, structured telemetry (`latency_ms`, `cached`, `status`), and graceful partial degradation: one provider failing or being unconfigured never aborts the aggregated lookup.

### 4.1 Have I Been Pwned (HIBP) API v3 (`BreachSourceProvider.HIBP`)
- **Supported query types:** `email` (domain queries report `status="skipped"` unless HIBP domain-search subscription is explicitly supported).
- **Endpoint:** `GET https://haveibeenpwned.com/api/v3/breachedaccount/{url_encoded_email}?truncateResponse=false`
- **Headers:**
  - `hibp-api-key: <HIBP_API_KEY>`
  - `user-agent: <HIBP_USER_AGENT>`
- **Precondition:** If `HIBP_API_KEY` is unset (`None`), do not send any HTTP request; return `ProviderLookupStatus(provider="hibp", status="unconfigured")`.
- **Rate limiting:** Enforce minimum inter-request spacing of `HIBP_RATE_LIMIT_SECONDS` (default `1.6s`).
- **Response mapping:**
  - `200 OK`: JSON array of HIBP breach objects mapped to `BreachHit` (`external_key=Name`, `name=Name`, `title=Title`, `domain=Domain or None`, `breach_date=BreachDate`, `added_date=AddedDate`, `pwn_count=PwnCount`, `description=Description`, `data_classes=DataClasses`, `is_verified=IsVerified`, `is_sensitive=IsSensitive`).
  - `404 Not Found`: `status="not_found"`, `breach_count=0`.
  - `429 Too Many Requests`: `status="rate_limited"`, include `Retry-After` seconds in `detail` (sanitized).
  - `401 / 403`: `status="error"`, detail `"HIBP API key rejected"` (never echo key).
  - Timeout / network error: `status="timeout"` / `status="error"`.

### 4.2 Pwned Passwords k-Anonymity API
- **Privacy invariant:** Neither the cleartext password nor its full SHA-1 digest is ever transmitted over the network or logged.
- **Endpoint:** `GET https://api.pwnedpasswords.com/range/{PREFIX5}`
- **Headers:**
  - `user-agent: <HIBP_USER_AGENT>`
  - `Add-Padding: true` (pads responses to obscure response-size side channels)
- **Protocol:**
  1. If `PwnedPasswordRequest.password` is supplied, compute `sha1_hex = hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()`, split into `prefix = sha1_hex[:5]` and `suffix = sha1_hex[5:]`.
  2. If `sha1_prefix` and `sha1_suffix` are supplied, uppercase both.
  3. Request `/range/{prefix}` and parse lines of `<35-HEX-SUFFIX>:<COUNT>`. Ignore padded lines where `count == 0`.
  4. Return `PwnedPasswordResponse(pwned=count > 0, count=count, checked_prefix=prefix)`.

### 4.3 XposedOrNot (`BreachSourceProvider.XPOSEDORNOT`)
- **Auth:** Free, no API key required.
- **Supported query types:** `email` (domain queries report `status="skipped"`).
- **Endpoints:**
  1. `GET https://api.xposedornot.com/v1/check-email/{url_encoded_email}` — fast presence check (`{"breaches": [[...]]}` or `404` / `{"Error": "Not found"}`).
  2. `GET https://api.xposedornot.com/v1/breach-analytics?email={url_encoded_email}` — detailed breach metadata (`ExposedBreaches.breaches_details[]`) providing `breach`, `domain`, `xposed_date`, `xposed_records`, `details`, `xposed_data` (semicolon-delimited data classes), `industry`, `password_risk`, `references`, and `verified`.
- **Response mapping:**
  - Each breach maps to `BreachHit` with `source_provider=BreachSourceProvider.XPOSEDORNOT`, `external_key=breach`, `industry`, `password_risk`, and split/deduplicated `data_classes` and `references`.
  - If `password_risk` indicates plaintext/easytocrack (e.g., `"plaintext"`, `"easytocrack"`), propagate `has_plaintext_risk=True` into `compute_exposure_risk`.
  - `404` or `"Not found"` payload maps to `status="not_found"`.
  - `429` maps to `status="rate_limited"`.

### 4.4 LeakCheck Public API (`BreachSourceProvider.LEAKCHECK`)
- **Auth:** Free public tier, no API key required.
- **Supported query types:** `email` (domain queries report `status="skipped"` on the public endpoint).
- **Endpoint:** `GET https://leakcheck.io/api/public?check={url_encoded_email}`
- **Response mapping:**
  - JSON body: `{"success": true, "found": <int>, "fields": [...], "sources": [{"name": "...", "date": "YYYY-MM"}]}`.
  - When `success=true` and `found == 0` (or empty `sources`): `status="not_found"`.
  - When `sources` is non-empty: each entry maps to `BreachHit` (`source_provider=BreachSourceProvider.LEAKCHECK`, `external_key=name`, `name=name`, `title=name`, `breach_date=date or None`, `data_classes=fields`).
  - `429` maps to `status="rate_limited"`; `success=false` maps to `status="error"` (or `not_found` if `"Not found"`).

### 4.5 HudsonRock Cavalier OSINT API (`BreachSourceProvider.HUDSONROCK`)
- **Auth:** Free OSINT endpoint, no API key required.
- **Supported query types:** `email` AND `domain`.
- **Endpoints:**
  - Email: `GET https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={url_encoded_email}`
  - Domain: `GET https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={url_encoded_domain}`
- **Response mapping:**
  - `stealers[]` entries map to `StealerExposure`:
    - `date_compromised` ← `date_compromised`
    - `operating_system` ← `operating_system`
    - `computer_name_redacted` ← redacted/masked host identifier (never expose sensitive raw workstation names if unredacted)
    - `total_corporate_services` ← `total_corporate_services` (int >= 0)
    - `total_user_services` ← `total_user_services` (int >= 0)
    - `antiviruses` ← `antiviruses` (list of non-blank strings)
  - Each stealer exposure may also produce a `BreachHit` with `finding_type=FindingType.STEALER_LOG` and `source_provider=BreachSourceProvider.HUDSONROCK`.
  - Empty `stealers[]` (and zero domain compromise stats) maps to `status="not_found"`.

### 4.6 LocalCorpusImporter (`BreachSourceProvider.LOCAL_CORPUS`)
- **Scope:** Operator-authorized ingestion of local breach dump files (e.g., incident response exports or licensed breach feeds).
- **Path confinement:** `CorpusImportRequest.file_path` MUST resolve (after `Path.resolve()`, following symlinks) strictly inside one of the directories listed in `CORPUS_IMPORT_ALLOWED_ROOTS`. Any path traversal (`..`), symlink escape, or out-of-root path is rejected with HTTP 400/403 before opening the file.
- **Supported formats (`format_hint`):**
  - `auto`: inspects file extension and header/first lines to classify into `csv`, `jsonl`, `sql`, or `combo`.
  - `csv`: delimited tabular records (CSV/TSV) with header inference.
  - `jsonl`: newline-delimited JSON objects.
  - `sql`: `INSERT INTO ... VALUES (...)` dump rows.
  - `combo`: line-oriented `email:password` or `email;password` pairs.
- **Optional LLM column inference (`use_llm_column_inference=True`):**
  - When column names are ambiguous in `csv`/`jsonl`/`sql`, sends **only** column headers and redacted structural samples (NEVER raw passwords or secrets) through `LLMRouter` (`role=Role.CORPUS_ANALYST`, `task_type=LLMTaskType.EXTRACTION`). Sets `CorpusImportResponse.llm_assisted = True` when used.
- **Password handling & persistence:**
  - Every discovered password is immediately hashed via `keyed_password_hash(password, settings.password_hmac_key.get_secret_value())` and discarded from memory; cleartext is never persisted or returned.
  - Archives the raw file metadata/SHA-256 to `raw_documents`, upserts `entities`, `breach_events`, `breach_accounts`, and `findings` (skipped when `dry_run=True`, while still returning accurate counts).

---

## 5. Caching, Persistence, and Evidence Integrity

- **Cache key:** `sf:breach:lookup:v1:{tenant_id}:{query_type}:{sha256(normalized_query)}:{sorted_providers}` with TTL `BREACH_CACHE_TTL_SECONDS`. Bypassed when `bypass_cache=True`.
- **Evidence archival:** When `persist=True`, raw JSON responses from providers with hits are archived into `raw_documents` (per PR-02 §3.7) so `BreachHit.evidence_document_id` and `findings.evidence_spans` carry cryptographic provenance.
- **No secret leakage:** Neither `HIBP_API_KEY`, `PASSWORD_HMAC_KEY`, nor `PwnedPasswordRequest.password` may appear in HTTP responses, `ProviderLookupStatus.detail`, structured logs, or `audit_log.details_json`.
