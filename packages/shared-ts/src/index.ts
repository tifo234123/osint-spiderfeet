// TypeScript mirror of packages/shared/sentinelforge_shared/schemas.py. A change to a
// shape there changes this file in the same PR.
//
// The guards check the fields a client reads and deliberately accept unknown keys:
// the wire contract evolves additively, so a newer api must not break an older web.

// ---------------------------------------------------------------- enums

export const LLM_PROVIDERS = ["anthropic", "nvidia", "gemini"] as const;
export type LLMProvider = (typeof LLM_PROVIDERS)[number];

export const ROLES = [
  "architect",
  "scout",
  "implementer_core",
  "implementer_surface",
  "corpus_analyst",
  "verifier",
  "reviewer",
  "redteamer",
] as const;
export type Role = (typeof ROLES)[number];

export const EFFORTS = ["low", "medium", "high"] as const;
export type Effort = (typeof EFFORTS)[number];

// The three below come from packages/shared/schemas/source_registry.schema.json.
export const SOURCE_TYPES = [
  "paste_site",
  "breach_forum",
  "leak_forum",
  "market_listing",
  "telegram_channel",
  "hibp_feed",
  "local_corpus",
] as const;
export type SourceType = (typeof SOURCE_TYPES)[number];

export const NETWORK_TIERS = ["clearnet", "tor_onion", "telegram_mtproto", "local"] as const;
export type NetworkTier = (typeof NETWORK_TIERS)[number];

export const CANDIDATE_STATUSES = [
  "discovered",
  "pending_review",
  "approved",
  "rejected",
  "quarantined",
] as const;
export type CandidateStatus = (typeof CANDIDATE_STATUSES)[number];

export const DISCOVERED_VIA = ["query", "link_graph", "seed"] as const;
export type DiscoveredVia = (typeof DISCOVERED_VIA)[number];

export const DEPENDENCY_CHECK_STATUSES = ["ok", "error", "unconfigured"] as const;
export type DependencyCheckStatus = (typeof DEPENDENCY_CHECK_STATUSES)[number];

// The sets below mirror the CHECK constraints in docs/contracts/pr-02-data-model.md.

export const ENTITY_TYPES = [
  "email",
  "domain",
  "username",
  "phone",
  "ip",
  "hash",
  "keyword",
] as const;
export type EntityType = (typeof ENTITY_TYPES)[number];

export const FINDING_TYPES = [
  "breach_exposure",
  "darkweb_mention",
  "paste_leak",
  "stealer_log",
] as const;
export type FindingType = (typeof FINDING_TYPES)[number];

/** Ascending; the scorer derives it from `risk_score`. */
export const SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const FINDING_STATUSES = ["open", "triaged", "resolved", "false_positive"] as const;
export type FindingStatus = (typeof FINDING_STATUSES)[number];

export const WATCH_TYPES = ["domain", "email", "keyword", "ip"] as const;
export type WatchType = (typeof WATCH_TYPES)[number];

export const ALERT_RULE_TYPES = ["keyword", "source", "risk_threshold", "new_finding"] as const;
export type AlertRuleType = (typeof ALERT_RULE_TYPES)[number];

export const NOTIFICATION_CHANNELS = ["email", "webhook", "slack", "teams"] as const;
export type NotificationChannel = (typeof NOTIFICATION_CHANNELS)[number];

export const NOTIFICATION_STATUSES = ["pending", "sent", "failed", "suppressed"] as const;
export type NotificationStatus = (typeof NOTIFICATION_STATUSES)[number];

export const CRAWL_JOB_STATUSES = [
  "queued",
  "running",
  "succeeded",
  "failed",
  "cancelled",
] as const;
export type CrawlJobStatus = (typeof CRAWL_JOB_STATUSES)[number];

// PR-05: Sources & Crawl Jobs wire shapes
export interface SourceRecord {
  id: string;
  name: string;
  source_type: SourceType;
  network_tier: NetworkTier;
  canonical_url_or_handle: string;
  politeness_delay_seconds: number;
  max_circuits_per_source: number;
  clearnet_fallback_allowed: boolean;
  tor_circuit_isolation_required: boolean;
  composite_score: number;
  enabled: boolean;
  last_crawled_at: string | null;
  created_at: string;
}

export interface SourceListResponse {
  total: number;
  items: SourceRecord[];
}

export interface CrawlJobRecord {
  id: string;
  source_id: string;
  status: CrawlJobStatus;
  tor_circuit_id: string | null;
  pages_fetched: number;
  bytes_archived: number;
  error_detail: string | null;
  started_at: string | null;
  finished_at: string | null;
  created_at: string;
}

export interface CrawlJobListResponse {
  total: number;
  items: CrawlJobRecord[];
}

export const USER_ROLES = ["admin", "analyst", "viewer"] as const;
export type UserRole = (typeof USER_ROLES)[number];

export const AUDIT_ACTOR_TYPES = ["user", "system", "agent"] as const;
export type AuditActorType = (typeof AUDIT_ACTOR_TYPES)[number];

export const LLM_TASK_TYPES = [
  "architecture",
  "discovery",
  "extraction",
  "triage",
  "narrative",
  "review",
  "health_probe",
] as const;
export type LLMTaskType = (typeof LLM_TASK_TYPES)[number];

export const LLM_RUN_STATUSES = ["succeeded", "failed", "budget_exceeded"] as const;
export type LLMRunStatus = (typeof LLM_RUN_STATUSES)[number];

export const BREACH_SOURCE_PROVIDERS = [
  "hibp",
  "xposedornot",
  "leakcheck",
  "hudsonrock",
  "local_corpus",
  "darkweb",
] as const;
export type BreachSourceProvider = (typeof BREACH_SOURCE_PROVIDERS)[number];

// PR-04: Breach lookup provider states and risk labels
export const PROVIDER_LOOKUP_STATES = [
  "ok",
  "not_found",
  "unconfigured",
  "rate_limited",
  "timeout",
  "error",
  "skipped",
] as const;
export type ProviderLookupState = (typeof PROVIDER_LOOKUP_STATES)[number];

export const RISK_LABELS = ["None", "Low", "Medium", "High", "Critical"] as const;
export type RiskLabel = (typeof RISK_LABELS)[number];

/** Every PR-02 table, in migration creation order. */
export const SENTINELFORGE_TABLES = [
  "users",
  "audit_log",
  "llm_runs",
  "source_candidates",
  "sources",
  "crawl_jobs",
  "raw_documents",
  "entities",
  "breach_events",
  "breach_accounts",
  "findings",
  "watchlist",
  "alert_rules",
  "notifications",
] as const;
export type SentinelforgeTable = (typeof SENTINELFORGE_TABLES)[number];

/** Default names; each is overridable through its `MINIO_BUCKET_*` variable. */
export const DEFAULT_MINIO_BUCKETS = [
  "sentinelforge-evidence",
  "sentinelforge-warc",
  "sentinelforge-screenshots",
  "sentinelforge-reports",
] as const;

// ---------------------------------------------------------------- health and status

export const TOR_HEALTH_STATUSES = ["ok", "bootstrapping", "error", "unconfigured"] as const;
export type TorHealthState = (typeof TOR_HEALTH_STATUSES)[number];

export interface TorHealthStatus {
  enabled: boolean;
  status: TorHealthState;
  bootstrap_progress: number;
  socks_port: number;
  http_tunnel_port: number;
  active_circuits: number;
  excluded_nodes: number;
  newnym_cooldown_remaining_s: number;
  clearnet_fallback_enabled: boolean;
  detail: string | null;
}

export interface HealthLiveResponse {
  status: "ok";
  service: string;
  version: string;
}

export interface DependencyCheck {
  status: DependencyCheckStatus;
  latency_ms: number | null;
  detail: string | null;
}

export interface HealthReadyResponse {
  status: "ready" | "degraded";
  checks: Record<string, DependencyCheck>;
  /** ISO 8601 with offset; parse with `new Date(...)`. */
  timestamp: string;
}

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

export interface SystemStatusResponse {
  service: string;
  version: string;
  environment: string;
  status: string;
  checks: Record<string, DependencyCheck>;
  llm: LLMProvidersResponse;
  /** ISO 8601 with offset; parse with `new Date(...)`. */
  timestamp: string;
}

// ---------------------------------------------------------------- intelligence

/** Half-open range `[start_char, end_char)` of Unicode code points into the normalized
 * text of one evidence document; `excerpt_sha256` is the hex SHA-256 of the excerpt's
 * UTF-8 bytes. */
export interface EvidenceSpan {
  document_id: string;
  start_char: number;
  end_char: number;
  excerpt_sha256: string;
}

export interface BreachFindingRecord {
  finding_id: string;
  /** Free string on the wire; `SourceType` lists the values the source registry knows. */
  source_type: string;
  affected_email_or_domain: string;
  data_classes: string[];
  /** 0.0 – 1.0 */
  confidence: number;
  evidence_spans: EvidenceSpan[];
  /** ISO 8601, always with an offset. */
  discovered_at: string;
}

// ---------------------------------------------------------------- data model

export interface BreachEventSummary {
  id: string;
  source_provider: BreachSourceProvider;
  external_key: string;
  name: string;
  title: string;
  domain: string | null;
  /** `YYYY-MM-DD`, or null when the provider does not know it. */
  breach_date: string | null;
  added_date: string;
  pwn_count: number;
  data_classes: string[];
  is_verified: boolean;
  is_sensitive: boolean;
  raw_document_id: string | null;
}

// PR-04: Breach lookup wire shapes
export interface ProviderLookupStatus {
  provider: BreachSourceProvider;
  status: ProviderLookupState;
  breach_count: number;
  latency_ms: number;
  cached: boolean;
  detail: string | null;
}

export interface BreachHit {
  source_provider: BreachSourceProvider;
  external_key: string;
  name: string;
  title: string;
  domain: string | null;
  breach_date: string | null;
  added_date: string | null;
  pwn_count: number;
  description: string;
  data_classes: string[];
  is_verified: boolean;
  is_sensitive: boolean;
  finding_type: FindingType;
  industry: string | null;
  password_risk: string | null;
  references: string[];
  evidence_document_id: string | null;
  finding_id: string | null;
}

export interface StealerExposure {
  date_compromised: string | null;
  operating_system: string | null;
  computer_name_redacted: string | null;
  total_corporate_services: number;
  total_user_services: number;
  antiviruses: string[];
}

export interface BreachLookupResponse {
  query: string;
  query_type: "email" | "domain";
  breached: boolean;
  breach_count: number;
  stealer_count: number;
  risk_score: number;
  risk_label: RiskLabel;
  risk_breakdown: Record<string, number>;
  exposed_data_classes: string[];
  breaches: BreachHit[];
  stealers: StealerExposure[];
  providers: ProviderLookupStatus[];
  persisted: boolean;
  checked_at: string;
}

export interface BreachListResponse {
  total: number;
  items: BreachEventSummary[];
}

export interface PwnedPasswordResponse {
  pwned: boolean;
  count: number;
  checked_prefix: string;
}

export interface WatchlistItem {
  id: string;
  watch_type: WatchType;
  value: string;
  normalized_value: string;
  description: string | null;
  enabled: boolean;
  created_by: string | null;
  created_at: string;
}

export interface AuditLogEntry {
  id: string;
  /** Set exactly when `actor_type` is `user`. */
  actor_user_id: string | null;
  actor_type: AuditActorType;
  /** `<resource>.<verb>`, e.g. `finding.status_change`. */
  action: string;
  resource_type: string;
  resource_id: string;
  details_json: Record<string, unknown>;
  request_id: string | null;
  created_at: string;
}

/** Prompts and responses are never stored, only their SHA-256 digests. */
export interface LLMRunRecord {
  id: string;
  role: Role;
  task_type: LLMTaskType;
  provider: LLMProvider;
  model: string;
  effort: Effort;
  prompt_sha256: string;
  response_sha256: string | null;
  prompt_tokens: number;
  completion_tokens: number;
  estimated_cost_usd: number;
  latency_ms: number;
  attempts: number;
  fallback_depth: number;
  status: LLMRunStatus;
  error_detail: string | null;
  created_at: string;
}

/** Body of `GET /api/v1/system/schema`. */
export interface SchemaStatusResponse {
  /** Null when `alembic_version` has no row: nothing is migrated. */
  alembic_revision: string | null;
  /** Row count per table; a table not yet created is absent. */
  tables: Record<string, number>;
  buckets: string[];
}

// ---------------------------------------------------------------- guards

type UnknownRecord = Record<string, unknown>;

const SHA256_HEX = /^[0-9a-f]{64}$/;
// Pydantic's AwareDatetime rejects a timestamp without an offset.
const AWARE_ISO_DATETIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})$/i;

export function isRecord(value: unknown): value is UnknownRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isMember<T extends string>(values: readonly T[], value: unknown): value is T {
  return typeof value === "string" && (values as readonly string[]).includes(value);
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isNonNegativeInteger(value: unknown): value is number {
  return Number.isSafeInteger(value) && (value as number) >= 0;
}

function isNonNegativeNumber(value: unknown): value is number {
  return isFiniteNumber(value) && value >= 0;
}

function isSha256Hex(value: unknown): value is string {
  return typeof value === "string" && SHA256_HEX.test(value);
}

function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && !Number.isNaN(Date.parse(value));
}

function isCheckMap(value: unknown): value is Record<string, DependencyCheck> {
  return isRecord(value) && Object.values(value).every(isDependencyCheck);
}

export const isLLMProvider = (value: unknown): value is LLMProvider =>
  isMember(LLM_PROVIDERS, value);
export const isRole = (value: unknown): value is Role => isMember(ROLES, value);
export const isEffort = (value: unknown): value is Effort => isMember(EFFORTS, value);
export const isSourceType = (value: unknown): value is SourceType => isMember(SOURCE_TYPES, value);
export const isNetworkTier = (value: unknown): value is NetworkTier =>
  isMember(NETWORK_TIERS, value);
export const isCandidateStatus = (value: unknown): value is CandidateStatus =>
  isMember(CANDIDATE_STATUSES, value);
export const isEntityType = (value: unknown): value is EntityType => isMember(ENTITY_TYPES, value);
export const isFindingType = (value: unknown): value is FindingType =>
  isMember(FINDING_TYPES, value);
export const isSeverity = (value: unknown): value is Severity => isMember(SEVERITIES, value);
export const isFindingStatus = (value: unknown): value is FindingStatus =>
  isMember(FINDING_STATUSES, value);
export const isWatchType = (value: unknown): value is WatchType => isMember(WATCH_TYPES, value);
export const isAlertRuleType = (value: unknown): value is AlertRuleType =>
  isMember(ALERT_RULE_TYPES, value);
export const isNotificationChannel = (value: unknown): value is NotificationChannel =>
  isMember(NOTIFICATION_CHANNELS, value);
export const isNotificationStatus = (value: unknown): value is NotificationStatus =>
  isMember(NOTIFICATION_STATUSES, value);
export const isCrawlJobStatus = (value: unknown): value is CrawlJobStatus =>
  isMember(CRAWL_JOB_STATUSES, value);
export const isUserRole = (value: unknown): value is UserRole => isMember(USER_ROLES, value);
export const isAuditActorType = (value: unknown): value is AuditActorType =>
  isMember(AUDIT_ACTOR_TYPES, value);
export const isLLMTaskType = (value: unknown): value is LLMTaskType =>
  isMember(LLM_TASK_TYPES, value);
export const isLLMRunStatus = (value: unknown): value is LLMRunStatus =>
  isMember(LLM_RUN_STATUSES, value);
export const isBreachSourceProvider = (value: unknown): value is BreachSourceProvider =>
  isMember(BREACH_SOURCE_PROVIDERS, value);

export function isHealthLiveResponse(value: unknown): value is HealthLiveResponse {
  return (
    isRecord(value) &&
    value.status === "ok" &&
    isNonEmptyString(value.service) &&
    isNonEmptyString(value.version)
  );
}

export function isDependencyCheck(value: unknown): value is DependencyCheck {
  if (!isRecord(value) || !isMember(DEPENDENCY_CHECK_STATUSES, value.status)) return false;
  const latency = value.latency_ms ?? null;
  const detail = value.detail ?? null;
  return (
    (latency === null || (isFiniteNumber(latency) && latency >= 0)) &&
    (detail === null || typeof detail === "string")
  );
}

export function isHealthReadyResponse(value: unknown): value is HealthReadyResponse {
  return (
    isRecord(value) &&
    (value.status === "ready" || value.status === "degraded") &&
    isCheckMap(value.checks) &&
    isTimestamp(value.timestamp)
  );
}

export function isProviderSummary(value: unknown): value is ProviderSummary {
  return (
    isRecord(value) &&
    isNonEmptyString(value.provider) &&
    typeof value.configured === "boolean" &&
    isStringArray(value.roles) &&
    isStringArray(value.models)
  );
}

export function isLLMProvidersResponse(value: unknown): value is LLMProvidersResponse {
  return (
    isRecord(value) &&
    isStringArray(value.fallback_chain) &&
    isFiniteNumber(value.monthly_cost_cap_usd) &&
    value.monthly_cost_cap_usd >= 0 &&
    Array.isArray(value.providers) &&
    value.providers.every(isProviderSummary)
  );
}

export function isSystemStatusResponse(value: unknown): value is SystemStatusResponse {
  return (
    isRecord(value) &&
    isNonEmptyString(value.service) &&
    isNonEmptyString(value.version) &&
    isNonEmptyString(value.environment) &&
    isNonEmptyString(value.status) &&
    isCheckMap(value.checks) &&
    isLLMProvidersResponse(value.llm) &&
    isTimestamp(value.timestamp)
  );
}

export function isEvidenceSpan(value: unknown): value is EvidenceSpan {
  return (
    isRecord(value) &&
    isNonEmptyString(value.document_id) &&
    Number.isInteger(value.start_char) &&
    Number.isInteger(value.end_char) &&
    (value.start_char as number) >= 0 &&
    (value.end_char as number) > (value.start_char as number) &&
    typeof value.excerpt_sha256 === "string" &&
    SHA256_HEX.test(value.excerpt_sha256)
  );
}

export function isBreachFindingRecord(value: unknown): value is BreachFindingRecord {
  if (!isRecord(value)) return false;
  const target = value.affected_email_or_domain;
  const classes = value.data_classes;
  return (
    isNonEmptyString(value.finding_id) &&
    isNonEmptyString(value.source_type) &&
    typeof target === "string" &&
    target.length >= 3 &&
    target.length <= 320 &&
    !/\s/.test(target) &&
    (target.split("@").pop() ?? "").includes(".") &&
    isStringArray(classes) &&
    classes.length > 0 &&
    classes.every((item) => item.trim().length > 0) &&
    new Set(classes).size === classes.length &&
    isFiniteNumber(value.confidence) &&
    value.confidence >= 0 &&
    value.confidence <= 1 &&
    Array.isArray(value.evidence_spans) &&
    value.evidence_spans.length > 0 &&
    value.evidence_spans.every(isEvidenceSpan) &&
    typeof value.discovered_at === "string" &&
    AWARE_ISO_DATETIME.test(value.discovered_at) &&
    isTimestamp(value.discovered_at)
  );
}

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;
const AUDIT_ACTION = /^[a-z][a-z_]*(\.[a-z][a-z_]*)+$/;

export function isBreachEventSummary(value: unknown): value is BreachEventSummary {
  return (
    isRecord(value) &&
    isNonEmptyString(value.id) &&
    isBreachSourceProvider(value.source_provider) &&
    isNonEmptyString(value.external_key) &&
    isNonEmptyString(value.name) &&
    isNonEmptyString(value.title) &&
    isNullableString(value.domain) &&
    (value.breach_date === null ||
      (typeof value.breach_date === "string" && ISO_DATE.test(value.breach_date))) &&
    isTimestamp(value.added_date) &&
    isNonNegativeInteger(value.pwn_count) &&
    isStringArray(value.data_classes) &&
    typeof value.is_verified === "boolean" &&
    typeof value.is_sensitive === "boolean" &&
    isNullableString(value.raw_document_id)
  );
}

export function isWatchlistItem(value: unknown): value is WatchlistItem {
  return (
    isRecord(value) &&
    isNonEmptyString(value.id) &&
    isWatchType(value.watch_type) &&
    isNonEmptyString(value.value) &&
    isNonEmptyString(value.normalized_value) &&
    isNullableString(value.description) &&
    typeof value.enabled === "boolean" &&
    isNullableString(value.created_by) &&
    isTimestamp(value.created_at)
  );
}

export function isAuditLogEntry(value: unknown): value is AuditLogEntry {
  if (!isRecord(value) || !isAuditActorType(value.actor_type)) return false;
  const actor = value.actor_user_id;
  return (
    isNonEmptyString(value.id) &&
    (value.actor_type === "user" ? isNonEmptyString(actor) : actor === null) &&
    typeof value.action === "string" &&
    AUDIT_ACTION.test(value.action) &&
    isNonEmptyString(value.resource_type) &&
    isNonEmptyString(value.resource_id) &&
    isRecord(value.details_json) &&
    isNullableString(value.request_id) &&
    isTimestamp(value.created_at)
  );
}

export function isLLMRunRecord(value: unknown): value is LLMRunRecord {
  return (
    isRecord(value) &&
    isNonEmptyString(value.id) &&
    isRole(value.role) &&
    isLLMTaskType(value.task_type) &&
    isLLMProvider(value.provider) &&
    isNonEmptyString(value.model) &&
    isEffort(value.effort) &&
    isSha256Hex(value.prompt_sha256) &&
    (value.response_sha256 === null || isSha256Hex(value.response_sha256)) &&
    isNonNegativeInteger(value.prompt_tokens) &&
    isNonNegativeInteger(value.completion_tokens) &&
    isNonNegativeNumber(value.estimated_cost_usd) &&
    isNonNegativeNumber(value.latency_ms) &&
    isNonNegativeInteger(value.attempts) &&
    isNonNegativeInteger(value.fallback_depth) &&
    isLLMRunStatus(value.status) &&
    isNullableString(value.error_detail) &&
    isTimestamp(value.created_at)
  );
}

export function isSchemaStatusResponse(value: unknown): value is SchemaStatusResponse {
  return (
    isRecord(value) &&
    (value.alembic_revision === null || isNonEmptyString(value.alembic_revision)) &&
    isRecord(value.tables) &&
    Object.values(value.tables).every(isNonNegativeInteger) &&
    isStringArray(value.buckets)
  );
}

export function isTorHealthState(value: unknown): value is TorHealthState {
  return isMember(TOR_HEALTH_STATUSES, value);
}

export function isTorHealthStatus(value: unknown): value is TorHealthStatus {
  if (!isRecord(value)) return false;
  if (typeof value.enabled !== "boolean") return false;
  if (!isTorHealthState(value.status)) return false;
  const bootstrapProgress = value.bootstrap_progress;
  if (typeof bootstrapProgress !== "number" || !Number.isInteger(bootstrapProgress) || bootstrapProgress < 0 || bootstrapProgress > 100) return false;
  const socksPort = value.socks_port;
  if (typeof socksPort !== "number" || !Number.isInteger(socksPort) || socksPort < 0 || socksPort > 65535) return false;
  const httpTunnelPort = value.http_tunnel_port;
  if (typeof httpTunnelPort !== "number" || !Number.isInteger(httpTunnelPort) || httpTunnelPort < 0 || httpTunnelPort > 65535) return false;
  const activeCircuits = value.active_circuits;
  if (typeof activeCircuits !== "number" || !Number.isInteger(activeCircuits) || activeCircuits < 0) return false;
  const excludedNodes = value.excluded_nodes;
  if (typeof excludedNodes !== "number" || !Number.isInteger(excludedNodes) || excludedNodes < 0) return false;
  const newnymCooldown = value.newnym_cooldown_remaining_s;
  if (typeof newnymCooldown !== "number" || !Number.isFinite(newnymCooldown) || newnymCooldown < 0) return false;
  if (typeof value.clearnet_fallback_enabled !== "boolean") return false;
  const detail = value.detail;
  if (detail !== null && typeof detail !== "string") return false;
  return true;
}

export function isProviderLookupState(value: unknown): value is ProviderLookupState {
  return isMember(PROVIDER_LOOKUP_STATES, value);
}

export function isRiskLabel(value: unknown): value is RiskLabel {
  return isMember(RISK_LABELS, value);
}

export function isProviderLookupStatus(value: unknown): value is ProviderLookupStatus {
  return (
    isRecord(value) &&
    isBreachSourceProvider(value.provider) &&
    isProviderLookupState(value.status) &&
    isNonNegativeInteger(value.breach_count) &&
    isNonNegativeNumber(value.latency_ms) &&
    typeof value.cached === "boolean" &&
    isNullableString(value.detail)
  );
}

export function isBreachHit(value: unknown): value is BreachHit {
  return (
    isRecord(value) &&
    isBreachSourceProvider(value.source_provider) &&
    isNonEmptyString(value.external_key) &&
    isNonEmptyString(value.name) &&
    isNonEmptyString(value.title) &&
    isNullableString(value.domain) &&
    isNullableString(value.breach_date) &&
    isNullableString(value.added_date) &&
    isNonNegativeInteger(value.pwn_count) &&
    typeof value.description === "string" &&
    isStringArray(value.data_classes) &&
    typeof value.is_verified === "boolean" &&
    typeof value.is_sensitive === "boolean" &&
    isFindingType(value.finding_type) &&
    isNullableString(value.industry) &&
    isNullableString(value.password_risk) &&
    isStringArray(value.references) &&
    isNullableString(value.evidence_document_id) &&
    isNullableString(value.finding_id)
  );
}

export function isStealerExposure(value: unknown): value is StealerExposure {
  return (
    isRecord(value) &&
    isNullableString(value.date_compromised) &&
    isNullableString(value.operating_system) &&
    isNullableString(value.computer_name_redacted) &&
    isNonNegativeInteger(value.total_corporate_services) &&
    isNonNegativeInteger(value.total_user_services) &&
    isStringArray(value.antiviruses)
  );
}

export function isBreachLookupResponse(value: unknown): value is BreachLookupResponse {
  if (!isRecord(value)) return false;
  return (
    isNonEmptyString(value.query) &&
    (value.query_type === "email" || value.query_type === "domain") &&
    typeof value.breached === "boolean" &&
    isNonNegativeInteger(value.breach_count) &&
    isNonNegativeInteger(value.stealer_count) &&
    isFiniteNumber(value.risk_score) &&
    value.risk_score >= 0 &&
    value.risk_score <= 100 &&
    isRiskLabel(value.risk_label) &&
    isRecord(value.risk_breakdown) &&
    Object.values(value.risk_breakdown).every(isNonNegativeNumber) &&
    isStringArray(value.exposed_data_classes) &&
    Array.isArray(value.breaches) &&
    value.breaches.every(isBreachHit) &&
    Array.isArray(value.stealers) &&
    value.stealers.every(isStealerExposure) &&
    Array.isArray(value.providers) &&
    value.providers.every(isProviderLookupStatus) &&
    typeof value.persisted === "boolean" &&
    isTimestamp(value.checked_at)
  );
}

export function isBreachListResponse(value: unknown): value is BreachListResponse {
  return (
    isRecord(value) &&
    isNonNegativeInteger(value.total) &&
    Array.isArray(value.items) &&
    value.items.every(isBreachEventSummary)
  );
}

export function isPwnedPasswordResponse(value: unknown): value is PwnedPasswordResponse {
  return (
    isRecord(value) &&
    typeof value.pwned === "boolean" &&
    isNonNegativeInteger(value.count) &&
    isNonEmptyString(value.checked_prefix)
  );
}

// PR-05: Sources & Crawl Jobs type guards
export function isSourceRecord(value: unknown): value is SourceRecord {
  if (!isRecord(value)) return false;
  const networkTier = value.network_tier;
  const maxCircuits = value.max_circuits_per_source;
  const validCircuits =
    isNonNegativeInteger(maxCircuits) &&
    maxCircuits <= 8 &&
    (networkTier !== "tor_onion" || maxCircuits >= 1) &&
    (networkTier !== "telegram_mtproto" && networkTier !== "local" || maxCircuits === 0);
  const validFallback =
    (networkTier !== "tor_onion" && networkTier !== "telegram_mtproto" && networkTier !== "local") ||
    (value.clearnet_fallback_allowed === false &&
      (networkTier === "tor_onion" ? value.tor_circuit_isolation_required === true : true));
  return (
    isNonEmptyString(value.id) &&
    isNonEmptyString(value.name) &&
    isSourceType(value.source_type) &&
    isNetworkTier(networkTier) &&
    isNonEmptyString(value.canonical_url_or_handle) &&
    Number.isSafeInteger(value.politeness_delay_seconds) &&
    (value.politeness_delay_seconds as number) >= 1 &&
    (value.politeness_delay_seconds as number) <= 86400 &&
    validCircuits &&
    typeof value.clearnet_fallback_allowed === "boolean" &&
    typeof value.tor_circuit_isolation_required === "boolean" &&
    validFallback &&
    isFiniteNumber(value.composite_score) &&
    value.composite_score >= 0.5 &&
    value.composite_score <= 1.0 &&
    typeof value.enabled === "boolean" &&
    (value.last_crawled_at === null || isTimestamp(value.last_crawled_at)) &&
    isTimestamp(value.created_at)
  );
}

export function isSourceListResponse(value: unknown): value is SourceListResponse {
  return (
    isRecord(value) &&
    isNonNegativeInteger(value.total) &&
    Array.isArray(value.items) &&
    value.items.every(isSourceRecord)
  );
}

export function isCrawlJobRecord(value: unknown): value is CrawlJobRecord {
  if (!isRecord(value)) return false;
  return (
    isNonEmptyString(value.id) &&
    isNonEmptyString(value.source_id) &&
    isCrawlJobStatus(value.status) &&
    isNullableString(value.tor_circuit_id) &&
    isNonNegativeInteger(value.pages_fetched) &&
    isNonNegativeInteger(value.bytes_archived) &&
    isNullableString(value.error_detail) &&
    (value.started_at === null || isTimestamp(value.started_at)) &&
    (value.finished_at === null || isTimestamp(value.finished_at)) &&
    isTimestamp(value.created_at)
  );
}

export function isCrawlJobListResponse(value: unknown): value is CrawlJobListResponse {
  return (
    isRecord(value) &&
    isNonNegativeInteger(value.total) &&
    Array.isArray(value.items) &&
    value.items.every(isCrawlJobRecord)
  );
}

// PR-06: AI Scout Dark-Web Source Discovery wire shapes
export interface SourceCandidateRecord {
  id: string;
  source_type: SourceType;
  network_tier: NetworkTier;
  canonical_url_or_handle: string;
  discovered_via: DiscoveredVia;
  discovery_query: string | null;
  reasoning: string;
  watch_term_hit_rate: number;
  freshness_score: number;
  link_centrality_score: number;
  composite_score: number;
  admission_threshold: number;
  auto_scrape_eligible: boolean;
  status: CandidateStatus;
  tor_circuit_isolation_required: boolean;
  evidence_doc_ids: string[];
  llm_run_id: string | null;
  discovered_at: string;
}

export interface SourceCandidateListResponse {
  total: number;
  items: SourceCandidateRecord[];
}

export interface CandidateApproveResponse {
  candidate: SourceCandidateRecord;
  source: SourceRecord;
}

export interface ScoutDiscoverResponse {
  task_id: string | null;
  status: "queued" | "unavailable";
  tenant_id: string;
  detail: string | null;
}

export interface ScoutRunRecord {
  id: string;
  task_type: LLMTaskType;
  provider: LLMProvider;
  model: string;
  effort: Effort;
  prompt_tokens: number;
  completion_tokens: number;
  estimated_cost_usd: number;
  latency_ms: number;
  attempts: number;
  fallback_depth: number;
  status: string;
  error_detail: string | null;
  created_at: string;
}

export interface ScoutRunListResponse {
  total: number;
  items: ScoutRunRecord[];
}

// PR-06: Type guards for AI Scout
export const isDiscoveredVia = (value: unknown): value is DiscoveredVia =>
  isMember(DISCOVERED_VIA, value);

function isUnitInterval(value: unknown): value is number {
  return isFiniteNumber(value) && value >= 0 && value <= 1;
}

export function isSourceCandidateRecord(value: unknown): value is SourceCandidateRecord {
  if (!isRecord(value)) return false;
  const networkTier = value.network_tier;
  const autoScrape = value.auto_scrape_eligible;
  const composite = value.composite_score;
  const status = value.status;
  const discoveredVia = value.discovered_via;
  const discoveryQuery = value.discovery_query;
  const admissionThreshold = value.admission_threshold;
  const torIsolation = value.tor_circuit_isolation_required;

  return (
    isNonEmptyString(value.id) &&
    isSourceType(value.source_type) &&
    isNetworkTier(networkTier) &&
    isNonEmptyString(value.canonical_url_or_handle) &&
    isDiscoveredVia(discoveredVia) &&
    (discoveryQuery === null || typeof discoveryQuery === "string") &&
    (discoveredVia !== "query" || isNonEmptyString(discoveryQuery)) &&
    typeof value.reasoning === "string" &&
    isUnitInterval(value.watch_term_hit_rate) &&
    isUnitInterval(value.freshness_score) &&
    isUnitInterval(value.link_centrality_score) &&
    isFiniteNumber(composite) &&
    composite >= 0 &&
    composite <= 1 &&
    isFiniteNumber(admissionThreshold) &&
    admissionThreshold === 0.5 &&
    typeof autoScrape === "boolean" &&
    isCandidateStatus(status) &&
    typeof torIsolation === "boolean" &&
    (networkTier !== "tor_onion" || torIsolation === true) &&
    (autoScrape === false || (composite >= 0.5 && status === "approved")) &&
    (status !== "approved" || composite >= 0.5) &&
    isStringArray(value.evidence_doc_ids) &&
    (value.llm_run_id === null || isNonEmptyString(value.llm_run_id)) &&
    isTimestamp(value.discovered_at)
  );
}

export function isSourceCandidateListResponse(value: unknown): value is SourceCandidateListResponse {
  return (
    isRecord(value) &&
    isNonNegativeInteger(value.total) &&
    Array.isArray(value.items) &&
    value.items.every(isSourceCandidateRecord)
  );
}

export function isCandidateApproveResponse(value: unknown): value is CandidateApproveResponse {
  return (
    isRecord(value) &&
    isSourceCandidateRecord(value.candidate) &&
    isSourceRecord(value.source)
  );
}

export function isScoutDiscoverResponse(value: unknown): value is ScoutDiscoverResponse {
  if (!isRecord(value)) return false;
  return (
    (value.task_id === null || isNonEmptyString(value.task_id)) &&
    (value.status === "queued" || value.status === "unavailable") &&
    isNonEmptyString(value.tenant_id) &&
    (value.detail === null || typeof value.detail === "string")
  );
}

export function isScoutRunRecord(value: unknown): value is ScoutRunRecord {
  return (
    isRecord(value) &&
    isNonEmptyString(value.id) &&
    isLLMTaskType(value.task_type) &&
    isLLMProvider(value.provider) &&
    isNonEmptyString(value.model) &&
    isEffort(value.effort) &&
    isNonNegativeInteger(value.prompt_tokens) &&
    isNonNegativeInteger(value.completion_tokens) &&
    isNonNegativeNumber(value.estimated_cost_usd) &&
    isNonNegativeNumber(value.latency_ms) &&
    isNonNegativeInteger(value.attempts) &&
    isNonNegativeInteger(value.fallback_depth) &&
    typeof value.status === "string" &&
    isNullableString(value.error_detail) &&
    isTimestamp(value.created_at)
  );
}

export function isScoutRunListResponse(value: unknown): value is ScoutRunListResponse {
  return (
    isRecord(value) &&
    isNonNegativeInteger(value.total) &&
    Array.isArray(value.items) &&
    value.items.every(isScoutRunRecord)
  );
}

// ---------------------------------------------------------------- PR-07: AI Parser & Entity Extraction

export interface RawDocumentSummary {
  id: string;
  source_id: string | null;
  crawl_job_id: string | null;
  content_sha256: string;
  content_type: string;
  byte_size: number;
  has_normalized_text: boolean;
  text_excerpt_preview: string | null;
  finding_count: number;
  captured_at: string;
  created_at: string;
}

export interface RawDocumentListResponse {
  total: number;
  items: RawDocumentSummary[];
}

export interface ExtractedFindingRecord {
  id: string;
  finding_type: FindingType;
  title: string;
  summary: string;
  severity: Severity;
  risk_score: number;
  risk_breakdown: Record<string, unknown>;
  confidence: number;
  entity_id: string | null;
  entity_type: EntityType | null;
  entity_value: string | null;
  raw_document_id: string | null;
  evidence_spans: EvidenceSpan[];
  llm_run_id: string | null;
  status: FindingStatus;
  discovered_at: string;
  created_at: string;
}

export interface ExtractedFindingListResponse {
  total: number;
  items: ExtractedFindingRecord[];
}

export interface RawDocumentDetailResponse {
  id: string;
  source_id: string | null;
  crawl_job_id: string | null;
  content_sha256: string;
  content_type: string;
  byte_size: number;
  normalized_text_sha256: string | null;
  text_excerpt: string | null;
  metadata_json: Record<string, unknown>;
  captured_at: string;
  created_at: string;
  findings: ExtractedFindingRecord[];
}

export interface ParseTriggerResponse {
  task_id: string | null;
  document_id: string;
  status: "queued" | "unavailable";
  tenant_id: string;
  detail: string | null;
}

export interface ParserRunRecord {
  id: string;
  role: Role;
  task_type: LLMTaskType;
  provider: LLMProvider;
  model: string;
  effort: Effort;
  prompt_tokens: number;
  completion_tokens: number;
  estimated_cost_usd: number;
  latency_ms: number;
  attempts: number;
  fallback_depth: number;
  status: string;
  error_detail: string | null;
  created_at: string;
}

export interface ParserRunListResponse {
  total: number;
  items: ParserRunRecord[];
}

// PR-07: Type guards for AI Parser & Entity Extraction

function isNonEmptyRiskBreakdown(value: unknown): value is Record<string, unknown> {
  return isRecord(value) && Object.keys(value).length > 0;
}

export function isRawDocumentSummary(value: unknown): value is RawDocumentSummary {
  if (!isRecord(value)) return false;
  return (
    isNonEmptyString(value.id) &&
    isNullableString(value.source_id) &&
    isNullableString(value.crawl_job_id) &&
    isSha256Hex(value.content_sha256) &&
    isNonEmptyString(value.content_type) &&
    isNonNegativeInteger(value.byte_size) &&
    typeof value.has_normalized_text === "boolean" &&
    isNullableString(value.text_excerpt_preview) &&
    isNonNegativeInteger(value.finding_count) &&
    isTimestamp(value.captured_at) &&
    isTimestamp(value.created_at)
  );
}

export function isRawDocumentListResponse(value: unknown): value is RawDocumentListResponse {
  return (
    isRecord(value) &&
    isNonNegativeInteger(value.total) &&
    Array.isArray(value.items) &&
    value.items.every(isRawDocumentSummary)
  );
}

export function isExtractedFindingRecord(value: unknown): value is ExtractedFindingRecord {
  if (!isRecord(value)) return false;
  const spans = value.evidence_spans;
  return (
    isNonEmptyString(value.id) &&
    isFindingType(value.finding_type) &&
    isNonEmptyString(value.title) &&
    isNonEmptyString(value.summary) &&
    isSeverity(value.severity) &&
    isFiniteNumber(value.risk_score) &&
    value.risk_score >= 0 &&
    value.risk_score <= 100 &&
    isNonEmptyRiskBreakdown(value.risk_breakdown) &&
    isFiniteNumber(value.confidence) &&
    value.confidence >= 0 &&
    value.confidence <= 1 &&
    isNullableString(value.entity_id) &&
    (value.entity_type === null || isEntityType(value.entity_type)) &&
    isNullableString(value.entity_value) &&
    isNullableString(value.raw_document_id) &&
    Array.isArray(spans) &&
    spans.length >= 1 &&
    spans.every(isEvidenceSpan) &&
    isNullableString(value.llm_run_id) &&
    isFindingStatus(value.status) &&
    isTimestamp(value.discovered_at) &&
    isTimestamp(value.created_at)
  );
}

export function isExtractedFindingListResponse(value: unknown): value is ExtractedFindingListResponse {
  return (
    isRecord(value) &&
    isNonNegativeInteger(value.total) &&
    Array.isArray(value.items) &&
    value.items.every(isExtractedFindingRecord)
  );
}

export function isRawDocumentDetailResponse(value: unknown): value is RawDocumentDetailResponse {
  if (!isRecord(value)) return false;
  return (
    isNonEmptyString(value.id) &&
    isNullableString(value.source_id) &&
    isNullableString(value.crawl_job_id) &&
    isSha256Hex(value.content_sha256) &&
    isNonEmptyString(value.content_type) &&
    isNonNegativeInteger(value.byte_size) &&
    isNullableString(value.normalized_text_sha256) &&
    isNullableString(value.text_excerpt) &&
    isRecord(value.metadata_json) &&
    isTimestamp(value.captured_at) &&
    isTimestamp(value.created_at) &&
    Array.isArray(value.findings) &&
    value.findings.every(isExtractedFindingRecord)
  );
}

export function isParseTriggerResponse(value: unknown): value is ParseTriggerResponse {
  if (!isRecord(value)) return false;
  return (
    (value.task_id === null || isNonEmptyString(value.task_id)) &&
    isNonEmptyString(value.document_id) &&
    (value.status === "queued" || value.status === "unavailable") &&
    isNonEmptyString(value.tenant_id) &&
    isNullableString(value.detail)
  );
}

export function isParserRunRecord(value: unknown): value is ParserRunRecord {
  return (
    isRecord(value) &&
    isNonEmptyString(value.id) &&
    isRole(value.role) &&
    isLLMTaskType(value.task_type) &&
    isLLMProvider(value.provider) &&
    isNonEmptyString(value.model) &&
    isEffort(value.effort) &&
    isNonNegativeInteger(value.prompt_tokens) &&
    isNonNegativeInteger(value.completion_tokens) &&
    isNonNegativeNumber(value.estimated_cost_usd) &&
    isNonNegativeNumber(value.latency_ms) &&
    isNonNegativeInteger(value.attempts) &&
    isNonNegativeInteger(value.fallback_depth) &&
    typeof value.status === "string" &&
    isNullableString(value.error_detail) &&
    isTimestamp(value.created_at)
  );
}

export function isParserRunListResponse(value: unknown): value is ParserRunListResponse {
  return (
    isRecord(value) &&
    isNonNegativeInteger(value.total) &&
    Array.isArray(value.items) &&
    value.items.every(isParserRunRecord)
  );
}
