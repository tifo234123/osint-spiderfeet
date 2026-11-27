import { isSystemStatusResponse } from "@sentinelforge/shared-ts";
import type { StatusEnvelope, UpstreamFailure } from "./status";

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

export async function fetchSystemStatus(
  baseUrl: string | null,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = UPSTREAM_TIMEOUT_MS,
): Promise<StatusEnvelope> {
  const fetchedAt = () => new Date().toISOString();
  const fail = (error: UpstreamFailure): StatusEnvelope => ({
    ok: false,
    error,
    fetched_at: fetchedAt(),
  });

  if (baseUrl === null) {
    return fail({ kind: "unconfigured", message: "API_INTERNAL_URL is not a valid http(s) URL" });
  }

  let response: Response;
  try {
    response = await fetchImpl(`${baseUrl}/api/v1/system/status`, {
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
      message: `status endpoint returned HTTP ${response.status}`,
      http_status: response.status,
    });
  }

  let body: unknown;
  try {
    body = await response.json();
  } catch {
    return fail({ kind: "invalid", message: "response body is not JSON" });
  }

  if (!isSystemStatusResponse(body)) {
    return fail({ kind: "invalid", message: "response does not match SystemStatusResponse" });
  }
  return { ok: true, data: body, fetched_at: fetchedAt() };
}
