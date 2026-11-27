import { describe, expect, it } from "vitest";
import { describeSchemaFailure, schemaTone, summarizeSchema } from "@/lib/schema";

const ALL_TABLES = {
  users: 2,
  audit_log: 1204,
  llm_runs: 37,
  source_candidates: 0,
  sources: 0,
  crawl_jobs: 0,
  raw_documents: 0,
  entities: 0,
  breach_events: 0,
  breach_accounts: 0,
  findings: 0,
  watchlist: 3,
  alert_rules: 1,
  notifications: 0,
};

const BUCKETS = [
  "sentinelforge-evidence",
  "sentinelforge-warc",
  "sentinelforge-screenshots",
  "sentinelforge-reports",
];

describe("summarizeSchema", () => {
  it("reports a fully migrated schema in creation order", () => {
    const summary = summarizeSchema({
      alembic_revision: "0008",
      tables: ALL_TABLES,
      buckets: BUCKETS,
    });
    expect(summary.state).toBe("migrated");
    expect(summary.revision).toBe("0008");
    expect(summary.presentCount).toBe(14);
    expect(summary.missingTables).toEqual([]);
    expect(summary.totalRows).toBe(1247);
    expect(summary.tables.map((table) => table.name).slice(0, 3)).toEqual([
      "users",
      "audit_log",
      "llm_runs",
    ]);
    expect(summary.tables[1]).toEqual({ name: "audit_log", rows: 1204, display: "1,204" });
    expect(summary.buckets).toEqual(BUCKETS);
    expect(summary.expectedBucketCount).toBe(4);
  });

  it("marks a database without a revision as unmigrated", () => {
    const summary = summarizeSchema({ alembic_revision: null, tables: {}, buckets: [] });
    expect(summary.state).toBe("unmigrated");
    expect(summary.presentCount).toBe(0);
    expect(summary.missingTables).toHaveLength(14);
    expect(summary.tables[0]).toEqual({ name: "users", rows: null, display: "—" });
  });

  it("marks a revision part way up the chain as partial and names the missing tables", () => {
    const summary = summarizeSchema({
      alembic_revision: "0003",
      tables: { users: 1, audit_log: 0, llm_runs: 0 },
      buckets: BUCKETS,
    });
    expect(summary.state).toBe("partial");
    expect(summary.presentCount).toBe(3);
    expect(summary.missingTables[0]).toBe("source_candidates");
    expect(summary.missingTables).toHaveLength(11);
  });

  it("lists tables beyond the PR-02 set separately and dedupes buckets", () => {
    const summary = summarizeSchema({
      alembic_revision: "0009",
      tables: { ...ALL_TABLES, reports: 5 },
      buckets: ["sentinelforge-evidence", "sentinelforge-evidence"],
    });
    expect(summary.extraTables).toEqual([{ name: "reports", rows: 5, display: "5" }]);
    expect(summary.totalRows).toBe(1252);
    expect(summary.buckets).toEqual(["sentinelforge-evidence"]);
  });
});

describe("schemaTone", () => {
  it("maps each state", () => {
    expect(schemaTone("migrated")).toBe("ok");
    expect(schemaTone("partial")).toBe("warn");
    expect(schemaTone("unmigrated")).toBe("warn");
    expect(schemaTone("unavailable")).toBe("down");
    expect(schemaTone(null)).toBe("idle");
  });
});

describe("describeSchemaFailure", () => {
  it("explains a 404 as an api that predates the endpoint", () => {
    const hint = describeSchemaFailure({ kind: "http", message: "", http_status: 404 });
    expect(hint).toContain("/api/v1/system/schema");
  });

  it("points at Postgres for any other HTTP failure", () => {
    const hint = describeSchemaFailure({ kind: "http", message: "", http_status: 503 });
    expect(hint).toContain("Postgres");
  });
});
