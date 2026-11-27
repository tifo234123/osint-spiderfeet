import { DEFAULT_MINIO_BUCKETS } from "@sentinelforge/shared-ts";
import {
  describeSchemaFailure,
  formatRowCount,
  schemaTone,
  summarizeSchema,
  type SchemaEnvelope,
  type SchemaSummary,
  type TableRow,
} from "@/lib/schema";
import { Panel, SignalPill } from "./signal";

const STATE_LABEL = {
  migrated: "migrated",
  partial: "partially migrated",
  unmigrated: "not migrated",
  unavailable: "unavailable",
} as const;

export function DataModelPanel({ envelope }: { envelope: SchemaEnvelope | null }) {
  if (envelope === null) {
    return (
      <Panel
        title="Data model & evidence storage"
        meta={<SignalPill tone="idle">probing…</SignalPill>}
      >
        <p className="telemetry px-4 py-3.5 text-[11px] text-ink-faint">awaiting first probe</p>
      </Panel>
    );
  }

  if (!envelope.ok) {
    return (
      <Panel
        title="Data model & evidence storage"
        meta={<SignalPill tone={schemaTone("unavailable")}>{STATE_LABEL.unavailable}</SignalPill>}
      >
        <div className="flex flex-col gap-1.5 px-4 py-3.5">
          <p className="text-[13px] text-ink-muted">{describeSchemaFailure(envelope.error)}</p>
          <p className="telemetry text-[11px] text-ink-faint">
            {envelope.error.kind} · {envelope.error.message}
          </p>
        </div>
      </Panel>
    );
  }

  const summary = summarizeSchema(envelope.data);
  return (
    <Panel
      title="Data model & evidence storage"
      meta={<SignalPill tone={schemaTone(summary.state)}>{STATE_LABEL[summary.state]}</SignalPill>}
    >
      <div className="flex flex-col gap-4 p-4">
        <SchemaHeadline summary={summary} />
        {summary.state === "unmigrated" ? (
          <p className="telemetry border border-signal-warn/30 bg-signal-warn/5 px-3 py-2 text-[11px] text-signal-warn">
            no schema applied — run make migrate (alembic upgrade head)
          </p>
        ) : summary.missingTables.length > 0 ? (
          <p className="telemetry border border-signal-warn/30 bg-signal-warn/5 px-3 py-2 text-[11px] text-signal-warn">
            missing tables: {summary.missingTables.join(", ")}
          </p>
        ) : null}
        <BucketList buckets={summary.buckets} expected={summary.expectedBucketCount} />
        <TableGrid tables={[...summary.tables, ...summary.extraTables]} />
        <p className="telemetry text-[11px] text-ink-faint">
          Counts only. Table contents and evidence objects are never sent to this page.
        </p>
      </div>
    </Panel>
  );
}

function SchemaHeadline({ summary }: { summary: SchemaSummary }) {
  return (
    <dl className="grid gap-px border border-line bg-line sm:grid-cols-3">
      <Stat label="alembic revision" value={summary.revision ?? "none"} />
      <Stat label="tables present" value={`${summary.presentCount} / ${summary.tables.length}`} />
      <Stat label="total rows" value={formatRowCount(summary.totalRows)} />
    </dl>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex flex-col gap-1.5 bg-panel px-4 py-3">
      <dt className="telemetry text-[10px] text-ink-faint">{label}</dt>
      <dd className="telemetry break-all text-lg font-medium text-ink">{value}</dd>
    </div>
  );
}

function BucketList({ buckets, expected }: { buckets: string[]; expected: number }) {
  const known: readonly string[] = DEFAULT_MINIO_BUCKETS;
  return (
    <div className="flex flex-col gap-2">
      <p className="telemetry text-[11px] text-ink-faint">
        minio buckets · {buckets.length} / {expected} reported
      </p>
      {buckets.length === 0 ? (
        <p className="telemetry text-[12px] text-signal-warn">
          none reported — the api creates them at startup; check checks.minio
        </p>
      ) : (
        <ul className="flex flex-wrap gap-1.5">
          {buckets.map((bucket) => (
            <li
              key={bucket}
              className={`telemetry border px-2 py-1 text-[12px] ${
                known.includes(bucket)
                  ? "border-line-strong text-ink"
                  : "border-line text-ink-muted"
              }`}
            >
              {bucket}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function TableGrid({ tables }: { tables: TableRow[] }) {
  return (
    <div className="flex flex-col gap-2">
      <p className="telemetry text-[11px] text-ink-faint">row counts</p>
      <ul className="grid gap-px border border-line bg-line sm:grid-cols-2 lg:grid-cols-4">
        {tables.map((table) => (
          <li
            key={table.name}
            className="flex items-baseline justify-between gap-3 bg-panel px-3 py-2"
          >
            <span
              className={`telemetry truncate text-[12px] ${
                table.rows === null ? "text-ink-faint" : "text-ink-muted"
              }`}
            >
              {table.name}
            </span>
            <span
              className={`telemetry text-[13px] ${
                table.rows === null ? "text-ink-faint" : "text-ink"
              }`}
            >
              {table.rows === null ? "missing" : table.display}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}
