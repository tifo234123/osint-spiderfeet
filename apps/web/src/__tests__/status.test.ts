import { describe, expect, it } from "vitest";
import {
  buildProviderMatrix,
  checkTone,
  deriveStackState,
  describeFailure,
  formatAge,
  formatCostCap,
  formatLatency,
  sanitizeDetail,
  summarizeChecks,
  type StatusEnvelope,
} from "@/lib/status";
import { systemStatus } from "./fixtures";

const FETCHED_AT = "2026-11-27T13:45:03.000Z";

describe("formatLatency", () => {
  it("formats sub-millisecond, millisecond and second ranges", () => {
    expect(formatLatency(0.42)).toBe("0.42 ms");
    expect(formatLatency(1.4)).toBe("1.4 ms");
    expect(formatLatency(999.94)).toBe("999.9 ms");
    expect(formatLatency(2000)).toBe("2.00 s");
  });

  it("renders a dash for null, negative and non-finite values", () => {
    expect(formatLatency(null)).toBe("—");
    expect(formatLatency(-1)).toBe("—");
    expect(formatLatency(Number.NaN)).toBe("—");
  });
});

describe("formatCostCap", () => {
  it("renders dollars per month with cents", () => {
    expect(formatCostCap(250)).toBe("$250.00 / month");
    expect(formatCostCap(1234.5)).toBe("$1,234.50 / month");
  });
});

describe("formatAge", () => {
  const now = new Date("2026-11-27T13:50:00Z");

  it("renders seconds, minutes and hours", () => {
    expect(formatAge("2026-11-27T13:49:48Z", now)).toBe("12s ago");
    expect(formatAge("2026-11-27T13:45:00Z", now)).toBe("5m ago");
    expect(formatAge("2026-11-27T11:40:00Z", now)).toBe("2h ago");
  });

  it("handles a future and an unparseable timestamp", () => {
    expect(formatAge("2026-11-27T13:51:00Z", now)).toBe("just now");
    expect(formatAge("not-a-date", now)).toBe("unknown");
  });
});

describe("sanitizeDetail", () => {
  it("masks URL userinfo, key=value secrets and provider key shapes", () => {
    expect(sanitizeDetail("OperationalError: postgresql://sf:hunter22@db:5432/sf refused")).toBe(
      "OperationalError: postgresql://***@db:5432/sf refused",
    );
    expect(sanitizeDetail("bad password=hunter22 for user")).toBe("bad password=*** for user");
    // Built at runtime so the secret scanner does not flag the test itself.
    expect(sanitizeDetail(`rejected nvapi-${"A".repeat(24)}`)).toBe("rejected ***");
  });

  it("truncates to 200 characters and passes null through", () => {
    expect(sanitizeDetail("x".repeat(300))).toHaveLength(200);
    expect(sanitizeDetail(null)).toBeNull();
  });
});

describe("checkTone", () => {
  it("maps each status to a tone", () => {
    expect(checkTone("ok")).toBe("ok");
    expect(checkTone("unconfigured")).toBe("warn");
    expect(checkTone("error")).toBe("down");
    expect(checkTone(undefined)).toBe("idle");
  });
});

describe("summarizeChecks", () => {
  it("orders core checks first, then unknown checks alphabetically", () => {
    const summary = summarizeChecks({
      zeta: { status: "ok", latency_ms: 1, detail: null },
      tor: { status: "unconfigured", latency_ms: null, detail: null },
      minio: { status: "error", latency_ms: 4.1, detail: "S3Error: bucket missing" },
      postgres: { status: "ok", latency_ms: 1.4, detail: null },
    });
    expect(summary.rows.map((row) => row.name)).toEqual(["postgres", "minio", "tor", "zeta"]);
    expect([summary.ok, summary.error, summary.unconfigured]).toEqual([2, 1, 1]);
    expect(summary.missingCore).toEqual(["redis", "worker"]);
  });
});

describe("deriveStackState", () => {
  it("is operational when the api says ok and every check is ok", () => {
    expect(deriveStackState({ ok: true, data: systemStatus(), fetched_at: FETCHED_AT })).toBe(
      "operational",
    );
  });

  it("is degraded when any check errors, even if the api status says ok", () => {
    const data = systemStatus({
      checks: { postgres: { status: "error", latency_ms: 2000, detail: "timeout after 2.0s" } },
    });
    expect(deriveStackState({ ok: true, data, fetched_at: FETCHED_AT })).toBe("degraded");
  });

  it("is degraded when the api reports degraded", () => {
    const data = systemStatus({ status: "degraded" });
    expect(deriveStackState({ ok: true, data, fetched_at: FETCHED_AT })).toBe("degraded");
  });

  it("is unreachable on a proxy failure and null before the first probe", () => {
    const failed: StatusEnvelope = {
      ok: false,
      error: { kind: "unreachable", message: "connection to the api failed" },
      fetched_at: FETCHED_AT,
    };
    expect(deriveStackState(failed)).toBe("unreachable");
    expect(deriveStackState(null)).toBeNull();
  });
});

describe("describeFailure", () => {
  it("gives an operator hint for each failure kind", () => {
    expect(describeFailure({ kind: "http", message: "", http_status: 503 }).title).toBe(
      "API answered HTTP 503",
    );
    expect(describeFailure({ kind: "unreachable", message: "" }).hint).toContain("make ps");
    expect(describeFailure({ kind: "invalid", message: "" }).title).toContain("unexpected shape");
  });
});

describe("buildProviderMatrix", () => {
  it("orders providers by fallback chain and numbers their positions", () => {
    const matrix = buildProviderMatrix({
      fallback_chain: ["nvidia", "anthropic"],
      monthly_cost_cap_usd: 250,
      providers: systemStatus().llm.providers,
    });
    expect(matrix.rows.map((row) => [row.provider, row.chainPosition])).toEqual([
      ["nvidia", 1],
      ["anthropic", 2],
      ["gemini", null],
    ]);
    expect(matrix.costCap).toBe("$250.00 / month");
  });

  it("reports roles on unconfigured providers and the first usable provider", () => {
    const matrix = buildProviderMatrix({
      fallback_chain: ["gemini", "nvidia", "anthropic"],
      monthly_cost_cap_usd: 0,
      providers: systemStatus().llm.providers,
    });
    expect(matrix.configuredCount).toBe(2);
    expect(matrix.rolesOnUnconfigured).toEqual(["scout"]);
    expect(matrix.firstUsable).toBe("nvidia");
  });

  it("de-duplicates the chain, keeps unknown chain entries and dedupes models", () => {
    const matrix = buildProviderMatrix({
      fallback_chain: [" anthropic", "anthropic", "mystery", ""],
      monthly_cost_cap_usd: 10,
      providers: [{ provider: "anthropic", configured: false, roles: [], models: ["m", "m"] }],
    });
    expect(matrix.chain).toEqual([
      { provider: "anthropic", configured: false, known: true },
      { provider: "mystery", configured: false, known: false },
    ]);
    expect(matrix.rows[0]?.models).toEqual(["m"]);
    expect(matrix.firstUsable).toBeNull();
  });
});
