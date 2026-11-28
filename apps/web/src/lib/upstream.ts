import {
  isBreachListResponse,
  isBreachLookupResponse,
  isPwnedPasswordResponse,
  isSchemaStatusResponse,
  isSystemStatusResponse,
  isTorHealthStatus,
  isSourceListResponse,
  isSourceRecord,
  isCrawlJobListResponse,
  isCrawlJobRecord,
  isSourceCandidateListResponse,
  isSourceCandidateRecord,
  isCandidateApproveResponse,
  isScoutDiscoverResponse,
  isScoutRunListResponse,
  isRecord,
  isRawDocumentListResponse,
  isRawDocumentDetailResponse,
  isExtractedFindingListResponse,
  isParseTriggerResponse,
  isParserRunListResponse,
} from "@sentinelforge/shared-ts";
import type { SchemaEnvelope } from "./schema";
import type { StatusEnvelope, UpstreamEnvelope, UpstreamFailure } from "./status";
import type {
  BreachListResponse,
  BreachLookupResponse,
  BreachSourceProvider,
  PwnedPasswordResponse,
  TorHealthStatus,
  SourceRecord,
  SourceListResponse,
  CrawlJobRecord,
  CrawlJobListResponse,
  SourceCandidateRecord,
  SourceCandidateListResponse,
  CandidateApproveResponse,
  ScoutDiscoverResponse,
  ScoutRunListResponse,
  RawDocumentListResponse,
  RawDocumentDetailResponse,
  ExtractedFindingListResponse,
  ParseTriggerResponse,
  ParserRunListResponse,
} from "@sentinelforge/shared-ts";

export const DEFAULT_API_INTERNAL_URL = "http://127.0.0.1:8000";
// The api's own probe budget is ~2.5 s; 5 s leaves room for a cold container without
// letting a hung api pin the dashboard.
export const UPSTREAM_TIMEOUT_MS = 5000;
// Live multi-provider breach fan-out has a 12 s per-provider budget on the API.
export const BREACH_LOOKUP_TIMEOUT_MS = 20_000;
export const PWNED_PASSWORD_TIMEOUT_MS = 15_000;

/** Sanitize an error detail string for safe display in the browser. */
function sanitizeDetail(detail: string): string {
  // Strip http(s)://... URLs
  let sanitized = detail.replace(/https?:\/\/[^\s]+/g, "[URL]");
  // Strip host:port patterns (e.g., secret-host.internal:8000, 10.0.0.7:8000)
  sanitized = sanitized.replace(/\b(?:[a-zA-Z0-9.-]+\.)+[a-zA-Z]{2,}:\d{1,5}\b/g, "[HOST:PORT]");
  sanitized = sanitized.replace(/\b\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}\b/g, "[HOST:PORT]");
  // Strip bare internal-looking hostnames (e.g., api.internal, secret-host.internal)
  sanitized = sanitized.replace(/\b(?:[a-zA-Z0-9-]+\.)+(?:internal|local|corp|lan)\b/g, "[HOST]");
  // Strip control characters
  // eslint-disable-next-line no-control-regex
  sanitized = sanitized.replace(/[\x00-\x1F\x7F]/g, "");
  // Cap length to 200 chars
  if (sanitized.length > 200) {
    sanitized = sanitized.slice(0, 200) + "…";
  }
  return sanitized;
}

export function resolveApiBaseUrl(env: Record<string, string | undefined>): string | null {
  const raw = (env.API_INTERNAL_URL ?? "").trim() || DEFAULT_API_INTERNAL_URL;
  try {
    const url = new URL(raw);
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    return url.origin + url.pathname.replace(/\/+$/, "");
  } catch {
    return null;
  }
}

interface UpstreamEndpoint<T> {
  path: string;
  label: string;
  model: string;
  guard: (value: unknown) => value is T;
}

async function fetchUpstream<T>(
  endpoint: UpstreamEndpoint<T>,
  baseUrl: string | null,
  fetchImpl: typeof fetch,
  timeoutMs: number,
): Promise<UpstreamEnvelope<T>> {
  const fetchedAt = () => new Date().toISOString();
  const fail = (error: UpstreamFailure): UpstreamEnvelope<T> => ({
    ok: false,
    error,
    fetched_at: fetchedAt(),
  });

  if (baseUrl === null) {
    return fail({ kind: "unconfigured", message: "API_INTERNAL_URL is not a valid http(s) URL" });
  }

  let response: Response;
  try {
    response = await fetchImpl(`${baseUrl}${endpoint.path}`, {
      cache: "no-store",
      headers: { accept: "application/json" },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    const name = error instanceof Error ? error.name : "";
    if (name === "TimeoutError" || name === "AbortError") {
      return fail({ kind: "timeout", message: `no response within ${timeoutMs / 1000}s` });
    }
    // The underlying message can name internal hosts; the operator hint is enough.
    return fail({ kind: "unreachable", message: "connection to the api failed" });
  }

  if (!response.ok) {
    let detailMessage = `${endpoint.label} endpoint returned HTTP ${response.status}`;
    try {
      const errorBody = await response.json();
      if (errorBody && typeof errorBody === "object") {
        // Check FastAPI-style detail first
        if ("detail" in errorBody) {
          const detail = errorBody.detail;
          if (typeof detail === "string" && detail.trim().length > 0) {
            detailMessage = `${endpoint.label} endpoint returned HTTP ${response.status}: ${sanitizeDetail(detail)}`;
          }
        }
        // Check SentinelForge standard error envelope
        if (isRecord(errorBody.error) && typeof errorBody.error.message === "string") {
          const detail = errorBody.error.message;
          if (detail.trim().length > 0) {
            detailMessage = `${endpoint.label} endpoint returned HTTP ${response.status}: ${sanitizeDetail(detail)}`;
          }
        }
      }
    } catch {
      // Non-JSON error body; keep the default message
    }
    return fail({
      kind: "http",
      message: detailMessage,
      http_status: response.status,
    });
  }

  let body: unknown;
  try {
    body = await response.json();
  } catch {
    return fail({ kind: "invalid", message: "response body is not JSON" });
  }

  if (!endpoint.guard(body)) {
    return fail({ kind: "invalid", message: `response does not match ${endpoint.model}` });
  }
  return { ok: true, data: body, fetched_at: fetchedAt() };
}

async function postUpstream<T>(
  endpoint: UpstreamEndpoint<T>,
  baseUrl: string | null,
  fetchImpl: typeof fetch,
  timeoutMs: number,
  body: unknown,
): Promise<UpstreamEnvelope<T>> {
  const fetchedAt = () => new Date().toISOString();
  const fail = (error: UpstreamFailure): UpstreamEnvelope<T> => ({
    ok: false,
    error,
    fetched_at: fetchedAt(),
  });

  if (baseUrl === null) {
    return fail({ kind: "unconfigured", message: "API_INTERNAL_URL is not a valid http(s) URL" });
  }

  let response: Response;
  try {
    response = await fetchImpl(`${baseUrl}${endpoint.path}`, {
      method: "POST",
      cache: "no-store",
      headers: { accept: "application/json", "content-type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    const name = error instanceof Error ? error.name : "";
    if (name === "TimeoutError" || name === "AbortError") {
      return fail({ kind: "timeout", message: `no response within ${timeoutMs / 1000}s` });
    }
    // The underlying message can name internal hosts; the operator hint is enough.
    return fail({ kind: "unreachable", message: "connection to the api failed" });
  }

  if (!response.ok) {
    let detailMessage = `${endpoint.label} endpoint returned HTTP ${response.status}`;
    try {
      const errorBody = await response.json();
      if (errorBody && typeof errorBody === "object") {
        // Check FastAPI-style detail first
        if ("detail" in errorBody) {
          const detail = errorBody.detail;
          if (typeof detail === "string" && detail.trim().length > 0) {
            detailMessage = `${endpoint.label} endpoint returned HTTP ${response.status}: ${sanitizeDetail(detail)}`;
          }
        }
        // Check SentinelForge standard error envelope
        if (isRecord(errorBody.error) && typeof errorBody.error.message === "string") {
          const detail = errorBody.error.message;
          if (detail.trim().length > 0) {
            detailMessage = `${endpoint.label} endpoint returned HTTP ${response.status}: ${sanitizeDetail(detail)}`;
          }
        }
      }
    } catch {
      // Non-JSON error body; keep the default message
    }
    return fail({
      kind: "http",
      message: detailMessage,
      http_status: response.status,
    });
  }

  let responseBody: unknown;
  try {
    responseBody = await response.json();
  } catch {
    return fail({ kind: "invalid", message: "response body is not JSON" });
  }

  if (!endpoint.guard(responseBody)) {
    return fail({ kind: "invalid", message: `response does not match ${endpoint.model}` });
  }
  return { ok: true, data: responseBody, fetched_at: fetchedAt() };
}

export function fetchSystemStatus(
  baseUrl: string | null,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = UPSTREAM_TIMEOUT_MS,
): Promise<StatusEnvelope> {
  return fetchUpstream(
    {
      path: "/api/v1/system/status",
      label: "status",
      model: "SystemStatusResponse",
      guard: isSystemStatusResponse,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
  );
}

export function fetchSchemaStatus(
  baseUrl: string | null,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = UPSTREAM_TIMEOUT_MS,
): Promise<SchemaEnvelope> {
  return fetchUpstream(
    {
      path: "/api/v1/system/schema",
      label: "schema",
      model: "SchemaStatusResponse",
      guard: isSchemaStatusResponse,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
  );
}

export type TorHealthEnvelope = UpstreamEnvelope<TorHealthStatus>;

export function fetchTorHealth(
  baseUrl: string | null,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = UPSTREAM_TIMEOUT_MS,
): Promise<TorHealthEnvelope> {
  return fetchUpstream(
    {
      path: "/api/v1/tor/health",
      label: "tor-health",
      model: "TorHealthStatus",
      guard: isTorHealthStatus,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
  );
}

// PR-04: Breach lookup and history endpoints
export type BreachLookupEnvelope = UpstreamEnvelope<BreachLookupResponse>;
export type BreachListEnvelope = UpstreamEnvelope<BreachListResponse>;
export type PwnedPasswordEnvelope = UpstreamEnvelope<PwnedPasswordResponse>;

export interface BreachLookupPayload {
  query: string;
  persist?: boolean;
  bypass_cache?: boolean;
  providers?: BreachSourceProvider[];
}

export function postBreachLookup(
  baseUrl: string | null,
  input: string | BreachLookupPayload,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = BREACH_LOOKUP_TIMEOUT_MS,
): Promise<BreachLookupEnvelope> {
  const payload = typeof input === "string" ? { query: input } : input;
  return postUpstream(
    {
      path: "/api/v1/breaches/lookup",
      label: "breach-lookup",
      model: "BreachLookupResponse",
      guard: isBreachLookupResponse,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
    payload,
  );
}

export function fetchBreaches(
  baseUrl: string | null,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = UPSTREAM_TIMEOUT_MS,
  search: string = "",
): Promise<BreachListEnvelope> {
  const suffix = search && search.startsWith("?") ? search : search ? `?${search}` : "";
  return fetchUpstream(
    {
      path: `/api/v1/breaches${suffix}`,
      label: "breach-list",
      model: "BreachListResponse",
      guard: isBreachListResponse,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
  );
}

export interface PwnedPasswordRangeResponse {
  checked_prefix: string;
  suffix_counts: Record<string, number>;
}

export type PwnedPasswordRangeEnvelope = UpstreamEnvelope<PwnedPasswordRangeResponse>;

function isPwnedPasswordRangeResponse(value: unknown): value is PwnedPasswordRangeResponse {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const rec = value as Record<string, unknown>;
  if (typeof rec.checked_prefix !== "string" || !/^[0-9A-F]{5}$/.test(rec.checked_prefix)) {
    return false;
  }
  if (!rec.suffix_counts || typeof rec.suffix_counts !== "object" || Array.isArray(rec.suffix_counts)) {
    return false;
  }
  for (const [k, v] of Object.entries(rec.suffix_counts as Record<string, unknown>)) {
    if (!/^[0-9A-F]{35}$/.test(k) || typeof v !== "number" || !Number.isInteger(v) || v < 0) {
      return false;
    }
  }
  return true;
}

export function fetchPwnedPasswordRange(
  baseUrl: string | null,
  sha1Prefix: string,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = PWNED_PASSWORD_TIMEOUT_MS,
): Promise<PwnedPasswordRangeEnvelope> {
  const prefix = sha1Prefix.trim().toUpperCase();
  return fetchUpstream(
    {
      path: `/api/v1/breaches/pwned-password/range/${encodeURIComponent(prefix)}`,
      label: "pwned-password-range",
      model: "PwnedPasswordRangeResponse",
      guard: isPwnedPasswordRangeResponse,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
  );
}

export function postPwnedPassword(
  baseUrl: string | null,
  sha1Prefix: string,
  sha1Suffix: string,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = PWNED_PASSWORD_TIMEOUT_MS,
): Promise<PwnedPasswordEnvelope> {
  return postUpstream(
    {
      path: "/api/v1/breaches/pwned-password",
      label: "pwned-password",
      model: "PwnedPasswordResponse",
      guard: isPwnedPasswordResponse,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
    { sha1_prefix: sha1Prefix, sha1_suffix: sha1Suffix },
  );
}

// PR-05: Sources & Crawl Jobs endpoints
export type SourcesEnvelope = UpstreamEnvelope<SourceListResponse>;
export type SourceEnvelope = UpstreamEnvelope<SourceRecord>;
export type CrawlJobsEnvelope = UpstreamEnvelope<CrawlJobListResponse>;
export type CrawlJobEnvelope = UpstreamEnvelope<CrawlJobRecord>;

export interface SourceCreatePayload {
  name: string;
  source_type: string;
  network_tier: string;
  canonical_url_or_handle: string;
  politeness_delay_seconds: number;
  max_circuits_per_source: number;
  clearnet_fallback_allowed: boolean;
  tor_circuit_isolation_required: boolean;
}

export interface CrawlJobCreatePayload {
  source_id: string;
}

export function fetchSources(
  baseUrl: string | null,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = UPSTREAM_TIMEOUT_MS,
): Promise<SourcesEnvelope> {
  return fetchUpstream(
    {
      path: "/api/v1/sources",
      label: "sources-list",
      model: "SourceListResponse",
      guard: isSourceListResponse,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
  );
}

export function postSource(
  baseUrl: string | null,
  payload: SourceCreatePayload,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = UPSTREAM_TIMEOUT_MS,
): Promise<SourceEnvelope> {
  return postUpstream(
    {
      path: "/api/v1/sources",
      label: "source-create",
      model: "SourceRecord",
      guard: isSourceRecord,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
    payload,
  );
}

export function fetchCrawlJobs(
  baseUrl: string | null,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = UPSTREAM_TIMEOUT_MS,
): Promise<CrawlJobsEnvelope> {
  return fetchUpstream(
    {
      path: "/api/v1/crawl-jobs",
      label: "crawl-jobs-list",
      model: "CrawlJobListResponse",
      guard: isCrawlJobListResponse,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
  );
}

export function postCrawlJob(
  baseUrl: string | null,
  payload: CrawlJobCreatePayload,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = UPSTREAM_TIMEOUT_MS,
): Promise<CrawlJobEnvelope> {
  return postUpstream(
    {
      path: "/api/v1/crawl-jobs",
      label: "crawl-job-create",
      model: "CrawlJobRecord",
      guard: isCrawlJobRecord,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
    payload,
  );
}

export function cancelCrawlJob(
  baseUrl: string | null,
  jobId: string,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = UPSTREAM_TIMEOUT_MS,
): Promise<CrawlJobEnvelope> {
  return postUpstream(
    {
      path: `/api/v1/crawl-jobs/${encodeURIComponent(jobId)}/cancel`,
      label: "crawl-job-cancel",
      model: "CrawlJobRecord",
      guard: isCrawlJobRecord,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
    {},
  );
}

// PR-06: AI Scout Dark-Web Source Discovery endpoints
export type ScoutCandidatesEnvelope = UpstreamEnvelope<SourceCandidateListResponse>;
export type ScoutCandidateEnvelope = UpstreamEnvelope<SourceCandidateRecord>;
export type ScoutDiscoverEnvelope = UpstreamEnvelope<ScoutDiscoverResponse>;
export type ScoutApproveEnvelope = UpstreamEnvelope<CandidateApproveResponse>;
export type ScoutRunEnvelope = UpstreamEnvelope<ScoutRunListResponse>;

export interface ScoutDiscoverPayload {
  max_candidates?: number;
  include_seeds?: boolean;
}

export interface CandidateApprovePayload {
  name: string;
  politeness_delay_seconds: number;
  max_circuits_per_source: number;
  enabled: boolean;
}

export interface CandidateActionPayload {
  reason?: string;
}

export function fetchScoutCandidates(
  baseUrl: string | null,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = UPSTREAM_TIMEOUT_MS,
  queryString = "",
): Promise<ScoutCandidatesEnvelope> {
  const suffix = queryString && queryString.startsWith("?") ? queryString : queryString ? `?${queryString}` : "";
  return fetchUpstream(
    {
      path: `/api/v1/scout/candidates${suffix}`,
      label: "scout-candidates",
      model: "SourceCandidateListResponse",
      guard: isSourceCandidateListResponse,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
  );
}

export function postScoutDiscover(
  baseUrl: string | null,
  payload: ScoutDiscoverPayload,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = UPSTREAM_TIMEOUT_MS,
): Promise<ScoutDiscoverEnvelope> {
  return postUpstream(
    {
      path: "/api/v1/scout/discover",
      label: "scout-discover",
      model: "ScoutDiscoverResponse",
      guard: isScoutDiscoverResponse,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
    payload,
  );
}

export function approveScoutCandidate(
  baseUrl: string | null,
  candidateId: string,
  payload: CandidateApprovePayload,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = UPSTREAM_TIMEOUT_MS,
): Promise<ScoutApproveEnvelope> {
  return postUpstream(
    {
      path: `/api/v1/scout/candidates/${encodeURIComponent(candidateId)}/approve`,
      label: "scout-candidate-approve",
      model: "CandidateApproveResponse",
      guard: isCandidateApproveResponse,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
    payload,
  );
}

export function rejectScoutCandidate(
  baseUrl: string | null,
  candidateId: string,
  payload: CandidateActionPayload = {},
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = UPSTREAM_TIMEOUT_MS,
): Promise<ScoutCandidateEnvelope> {
  return postUpstream(
    {
      path: `/api/v1/scout/candidates/${encodeURIComponent(candidateId)}/reject`,
      label: "scout-candidate-reject",
      model: "SourceCandidateRecord",
      guard: isSourceCandidateRecord,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
    payload,
  );
}

export function quarantineScoutCandidate(
  baseUrl: string | null,
  candidateId: string,
  payload: CandidateActionPayload = {},
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = UPSTREAM_TIMEOUT_MS,
): Promise<ScoutCandidateEnvelope> {
  return postUpstream(
    {
      path: `/api/v1/scout/candidates/${encodeURIComponent(candidateId)}/quarantine`,
      label: "scout-candidate-quarantine",
      model: "SourceCandidateRecord",
      guard: isSourceCandidateRecord,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
    payload,
  );
}

export function fetchScoutRuns(
  baseUrl: string | null,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = UPSTREAM_TIMEOUT_MS,
  queryString = "",
): Promise<ScoutRunEnvelope> {
  const suffix = queryString && queryString.startsWith("?") ? queryString : queryString ? `?${queryString}` : "";
  return fetchUpstream(
    {
      path: `/api/v1/scout/runs${suffix}`,
      label: "scout-runs",
      model: "ScoutRunListResponse",
      guard: isScoutRunListResponse,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
  );
}

// PR-07: AI Parser & Entity Extraction endpoints
export type ParserDocumentsEnvelope = UpstreamEnvelope<RawDocumentListResponse>;
export type ParserDocumentDetailEnvelope = UpstreamEnvelope<RawDocumentDetailResponse>;
export type ParserFindingsEnvelope = UpstreamEnvelope<ExtractedFindingListResponse>;
export type ParseTriggerEnvelope = UpstreamEnvelope<ParseTriggerResponse>;
export type ParserRunsEnvelope = UpstreamEnvelope<ParserRunListResponse>;

export interface ParseDocumentPayload {
  document_id: string;
  force_deterministic?: boolean;
}

export function fetchParserDocuments(
  baseUrl: string | null,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = UPSTREAM_TIMEOUT_MS,
  queryString = "",
): Promise<ParserDocumentsEnvelope> {
  const suffix = queryString && queryString.startsWith("?") ? queryString : queryString ? `?${queryString}` : "";
  return fetchUpstream(
    {
      path: `/api/v1/parser/documents${suffix}`,
      label: "parser-documents",
      model: "RawDocumentListResponse",
      guard: isRawDocumentListResponse,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
  );
}

export function fetchParserDocumentDetail(
  baseUrl: string | null,
  documentId: string,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = UPSTREAM_TIMEOUT_MS,
): Promise<ParserDocumentDetailEnvelope> {
  return fetchUpstream(
    {
      path: `/api/v1/parser/documents/${encodeURIComponent(documentId)}`,
      label: "parser-document-detail",
      model: "RawDocumentDetailResponse",
      guard: isRawDocumentDetailResponse,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
  );
}

export function fetchParserFindings(
  baseUrl: string | null,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = UPSTREAM_TIMEOUT_MS,
  queryString = "",
): Promise<ParserFindingsEnvelope> {
  const suffix = queryString && queryString.startsWith("?") ? queryString : queryString ? `?${queryString}` : "";
  return fetchUpstream(
    {
      path: `/api/v1/parser/findings${suffix}`,
      label: "parser-findings",
      model: "ExtractedFindingListResponse",
      guard: isExtractedFindingListResponse,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
  );
}

export function postParseDocument(
  baseUrl: string | null,
  payload: ParseDocumentPayload,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = UPSTREAM_TIMEOUT_MS,
): Promise<ParseTriggerEnvelope> {
  return postUpstream(
    {
      path: "/api/v1/parser/parse",
      label: "parser-parse",
      model: "ParseTriggerResponse",
      guard: isParseTriggerResponse,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
    payload,
  );
}

export function fetchParserRuns(
  baseUrl: string | null,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = UPSTREAM_TIMEOUT_MS,
  queryString = "",
): Promise<ParserRunsEnvelope> {
  const suffix = queryString && queryString.startsWith("?") ? queryString : queryString ? `?${queryString}` : "";
  return fetchUpstream(
    {
      path: `/api/v1/parser/runs${suffix}`,
      label: "parser-runs",
      model: "ParserRunListResponse",
      guard: isParserRunListResponse,
    },
    baseUrl,
    fetchImpl,
    timeoutMs,
  );
}
