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

export const DEPENDENCY_CHECK_STATUSES = ["ok", "error", "unconfigured"] as const;
export type DependencyCheckStatus = (typeof DEPENDENCY_CHECK_STATUSES)[number];

// ---------------------------------------------------------------- health and status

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

// ---------------------------------------------------------------- guards

type UnknownRecord = Record<string, unknown>;

const SHA256_HEX = /^[0-9a-f]{64}$/;
// Pydantic's AwareDatetime rejects a timestamp without an offset.
const AWARE_ISO_DATETIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})$/i;

function isRecord(value: unknown): value is UnknownRecord {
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
