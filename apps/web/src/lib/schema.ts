import {
  DEFAULT_MINIO_BUCKETS,
  SENTINELFORGE_TABLES,
  type SchemaStatusResponse,
} from "@sentinelforge/shared-ts";
import type { Tone, UpstreamEnvelope, UpstreamFailure } from "./status";

/** Body of `GET /api/schema`, the web's same-origin proxy of `/api/v1/system/schema`. */
export type SchemaEnvelope = UpstreamEnvelope<SchemaStatusResponse>;

export type SchemaState = "migrated" | "partial" | "unmigrated" | "unavailable";

export interface TableRow {
  name: string;
  /** Null when the api did not report the table: it has not been created. */
  rows: number | null;
  display: string;
}

export interface SchemaSummary {
  state: SchemaState;
  revision: string | null;
  tables: TableRow[];
  /** Tables the api reports beyond the PR-02 set, e.g. from a later migration. */
  extraTables: TableRow[];
  presentCount: number;
  missingTables: string[];
  totalRows: number;
  buckets: string[];
  expectedBucketCount: number;
}

const COUNT_FORMAT = new Intl.NumberFormat("en-US");

export function formatRowCount(rows: number | null): string {
  return rows === null ? "—" : COUNT_FORMAT.format(rows);
}

function row(name: string, rows: number | null): TableRow {
  return { name, rows, display: formatRowCount(rows) };
}

export function summarizeSchema(data: SchemaStatusResponse): SchemaSummary {
  const known: readonly string[] = SENTINELFORGE_TABLES;
  const tables = SENTINELFORGE_TABLES.map((name) =>
    row(name, Object.hasOwn(data.tables, name) ? (data.tables[name] as number) : null),
  );
  const extraTables = Object.keys(data.tables)
    .filter((name) => !known.includes(name))
    .sort()
    .map((name) => row(name, data.tables[name] as number));
  const missingTables = tables.filter((table) => table.rows === null).map((table) => table.name);
  const presentCount = tables.length - missingTables.length;

  let state: SchemaState;
  if (data.alembic_revision === null || presentCount === 0) state = "unmigrated";
  else if (missingTables.length > 0) state = "partial";
  else state = "migrated";

  return {
    state,
    revision: data.alembic_revision,
    tables,
    extraTables,
    presentCount,
    missingTables,
    totalRows: [...tables, ...extraTables].reduce((sum, table) => sum + (table.rows ?? 0), 0),
    buckets: [...new Set(data.buckets)],
    expectedBucketCount: DEFAULT_MINIO_BUCKETS.length,
  };
}

export function schemaTone(state: SchemaState | null): Tone {
  switch (state) {
    case "migrated":
      return "ok";
    case "partial":
    case "unmigrated":
      return "warn";
    case "unavailable":
      return "down";
    default:
      return "idle";
  }
}

export function describeSchemaFailure(failure: UpstreamFailure): string {
  if (failure.kind === "http" && failure.http_status === 404) {
    return "The api does not expose /api/v1/system/schema yet. Rebuild the api and web from the same commit.";
  }
  switch (failure.kind) {
    case "unconfigured":
      return "API_INTERNAL_URL is not set to a valid http(s) URL for the web server.";
    case "unreachable":
    case "timeout":
      return "The api did not answer the schema probe. See the dependency health panel above.";
    case "http":
      return "The schema endpoint failed; most often Postgres is down. Check the api logs for the request id.";
    case "invalid":
      return "The schema endpoint answered with an unexpected shape. Rebuild both from the same commit.";
  }
}
