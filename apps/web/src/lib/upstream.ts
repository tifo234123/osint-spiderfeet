import {
  isBreachListResponse,
  isBreachLookupResponse,
  isPwnedPasswordResponse,
  isSchemaStatusResponse,
  isSystemStatusResponse,
  isTorHealthStatus,
} from "@sentinelforge/shared-ts";
import type { SchemaEnvelope } from "./schema";
import type { StatusEnvelope, UpstreamEnvelope, UpstreamFailure } from "./status";
import type {
  BreachListResponse,
  BreachLookupResponse,
  BreachSourceProvider,
  PwnedPasswordResponse,
  TorHealthStatus,
} from "@sentinelforge/shared-ts";

export const DEFAULT_API_INTERNAL_URL = "http://127.0.0.1:8000";
// The api's own probe budget is ~2.5 s; 5 s leaves room for a cold container without
// letting a hung api pin the dashboard.
export const UPSTREAM_TIMEOUT_MS = 5000;
// Live multi-provider breach fan-out has a 12 s per-provider budget on the API.
export const BREACH_LOOKUP_TIMEOUT_MS = 20_000;
export const PWNED_PASSWORD_TIMEOUT_MS = 15_000;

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
    return fail({
      kind: "http",
      message: `${endpoint.label} endpoint returned HTTP ${response.status}`,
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
    return fail({
      kind: "http",
      message: `${endpoint.label} endpoint returned HTTP ${response.status}`,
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
