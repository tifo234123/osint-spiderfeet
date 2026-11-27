import { isSchemaStatusResponse, isSystemStatusResponse, isTorHealthStatus } from "@sentinelforge/shared-ts";
import type { SchemaEnvelope } from "./schema";
import type { StatusEnvelope, UpstreamEnvelope, UpstreamFailure } from "./status";
import type { TorHealthStatus } from "@sentinelforge/shared-ts";

export const DEFAULT_API_INTERNAL_URL = "http://127.0.0.1:8000";
// The api's own probe budget is ~2.5 s; 5 s leaves room for a cold container without
// letting a hung api pin the dashboard.
export const UPSTREAM_TIMEOUT_MS = 5000;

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
