import type {
  DependencyCheck,
  LLMProvidersResponse,
  ProviderSummary,
  SystemStatusResponse,
} from "@sentinelforge/shared-ts";

export type Tone = "ok" | "warn" | "down" | "idle";

export type UpstreamFailureKind = "unconfigured" | "unreachable" | "timeout" | "http" | "invalid";

export interface UpstreamFailure {
  kind: UpstreamFailureKind;
  message: string;
  http_status?: number;
}

export type UpstreamEnvelope<T> =
  | { ok: true; data: T; fetched_at: string }
  | { ok: false; error: UpstreamFailure; fetched_at: string };

/** Body of `GET /api/status`, the web's same-origin proxy of `/api/v1/system/status`. */
export type StatusEnvelope = UpstreamEnvelope<SystemStatusResponse>;

export type StackState = "operational" | "degraded" | "unreachable";

// Shown first and in this order; any other check the api adds later follows alphabetically.
export const CORE_CHECKS = ["postgres", "redis", "minio", "worker"] as const;

export function formatLatency(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms < 0) return "—";
  if (ms < 1) return `${ms.toFixed(2)} ms`;
  if (ms < 1000) return `${ms.toFixed(1)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

export function formatCostCap(usd: number): string {
  const amount = new Intl.NumberFormat("en-US", {
    style: "currency",
    currency: "USD",
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  }).format(usd);
  return `${amount} / month`;
}

export function formatAge(iso: string, now: Date): string {
  const then = Date.parse(iso);
  if (Number.isNaN(then)) return "unknown";
  const seconds = Math.round((now.getTime() - then) / 1000);
  if (seconds < 0) return "just now";
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  return `${hours}h ago`;
}

export function checkTone(status: DependencyCheck["status"] | undefined): Tone {
  switch (status) {
    case "ok":
      return "ok";
    case "unconfigured":
      return "warn";
    case "error":
      return "down";
    default:
      return "idle";
  }
}

// Defence in depth: the api already sanitizes `detail`, but the web never renders a
// credential even if a future api regresses.
export function sanitizeDetail(detail: string | null | undefined): string | null {
  if (detail === null || detail === undefined) return null;
  const cleaned = detail
    .replace(/([a-z][a-z0-9+.-]*:\/\/)[^\s/@]+@/gi, "$1***@")
    .replace(/\b(password|passwd|pwd|secret|token|key|api_key|apikey)=([^\s&;,]+)/gi, "$1=***")
    .replace(/\b(nvapi-|sk-ant-|sk-|AIza)[A-Za-z0-9_-]{8,}/g, "***");
  return cleaned.length > 200 ? `${cleaned.slice(0, 199)}…` : cleaned;
}

export interface CheckRow {
  name: string;
  check: DependencyCheck;
  tone: Tone;
  latency: string;
  detail: string | null;
}

export interface CheckSummary {
  rows: CheckRow[];
  ok: number;
  error: number;
  unconfigured: number;
  missingCore: string[];
}

export function summarizeChecks(checks: Record<string, DependencyCheck>): CheckSummary {
  const core: readonly string[] = CORE_CHECKS;
  const names = [
    ...CORE_CHECKS.filter((name) => name in checks),
    ...Object.keys(checks)
      .filter((name) => !core.includes(name))
      .sort(),
  ];
  const rows = names.map((name): CheckRow => {
    const check = checks[name] as DependencyCheck;
    return {
      name,
      check,
      tone: checkTone(check.status),
      latency: formatLatency(check.latency_ms),
      detail: sanitizeDetail(check.detail),
    };
  });
  return {
    rows,
    ok: rows.filter((row) => row.check.status === "ok").length,
    error: rows.filter((row) => row.check.status === "error").length,
    unconfigured: rows.filter((row) => row.check.status === "unconfigured").length,
    missingCore: CORE_CHECKS.filter((name) => !(name in checks)),
  };
}

export function deriveStackState(envelope: StatusEnvelope | null): StackState | null {
  if (envelope === null) return null;
  if (!envelope.ok) return "unreachable";
  const { data } = envelope;
  const anyError = Object.values(data.checks).some((check) => check.status === "error");
  if (anyError) return "degraded";
  return data.status.toLowerCase() === "ok" ? "operational" : "degraded";
}

export function stackTone(state: StackState | null): Tone {
  switch (state) {
    case "operational":
      return "ok";
    case "degraded":
      return "warn";
    case "unreachable":
      return "down";
    default:
      return "idle";
  }
}

export interface ProviderRow {
  provider: string;
  configured: boolean;
  roles: string[];
  models: string[];
  /** 1-based position in the fallback chain, or null when the chain skips it. */
  chainPosition: number | null;
}

export interface ProviderMatrix {
  rows: ProviderRow[];
  chain: { provider: string; configured: boolean; known: boolean }[];
  configuredCount: number;
  /** Roles bound to a provider that has no credentials: the first thing to check when an AI task fails. */
  rolesOnUnconfigured: string[];
  /** The first chain entry that can actually serve, or null when none can. */
  firstUsable: string | null;
  costCap: string;
}

export function buildProviderMatrix(llm: LLMProvidersResponse): ProviderMatrix {
  const byName = new Map<string, ProviderSummary>(llm.providers.map((p) => [p.provider, p]));
  const chain = dedupe(llm.fallback_chain.map((entry) => entry.trim()).filter(Boolean));

  const ordered = [
    ...chain.filter((name) => byName.has(name)),
    ...llm.providers.map((p) => p.provider).filter((name) => !chain.includes(name)),
  ];

  const rows = ordered.map((name): ProviderRow => {
    const summary = byName.get(name) as ProviderSummary;
    const index = chain.indexOf(name);
    return {
      provider: name,
      configured: summary.configured,
      roles: [...summary.roles],
      models: dedupe(summary.models),
      chainPosition: index === -1 ? null : index + 1,
    };
  });

  const chainEntries = chain.map((provider) => ({
    provider,
    configured: byName.get(provider)?.configured ?? false,
    known: byName.has(provider),
  }));

  return {
    rows,
    chain: chainEntries,
    configuredCount: rows.filter((row) => row.configured).length,
    rolesOnUnconfigured: rows.filter((row) => !row.configured).flatMap((row) => row.roles),
    firstUsable: chainEntries.find((entry) => entry.configured)?.provider ?? null,
    costCap: formatCostCap(llm.monthly_cost_cap_usd),
  };
}

export interface Diagnostic {
  title: string;
  hint: string;
}

export function describeFailure(failure: UpstreamFailure): Diagnostic {
  switch (failure.kind) {
    case "unconfigured":
      return {
        title: "API base URL is not configured",
        hint: "Set API_INTERNAL_URL for the web server (http://api:8000 in compose, http://127.0.0.1:8000 locally).",
      };
    case "unreachable":
      return {
        title: "API is unreachable",
        hint: "Check that the api container is running: make ps, then make logs and look at the api service.",
      };
    case "timeout":
      return {
        title: "API did not answer in time",
        hint: "The api accepted the connection but did not reply. A dependency probe may be hanging; check make logs.",
      };
    case "http":
      return {
        title: `API answered HTTP ${failure.http_status ?? "error"}`,
        hint: "The api is up but the status endpoint failed. Check the api logs for the request id.",
      };
    case "invalid":
      return {
        title: "API answered with an unexpected shape",
        hint: "The web and api disagree on the wire contract. Rebuild both from the same commit.",
      };
  }
}

function dedupe(values: string[]): string[] {
  return [...new Set(values)];
}
