import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Panel, SignalPill } from "@/components/signal";
import { findModule, PLANNED_MODULES } from "@/lib/modules";

type Params = Promise<{ slug: string }>;

export const dynamicParams = false;

export function generateStaticParams() {
  return PLANNED_MODULES.map((entry) => ({ slug: entry.slug }));
}

export async function generateMetadata({ params }: { params: Params }): Promise<Metadata> {
  const entry = findModule((await params).slug);
  return { title: entry?.label ?? "Module" };
}

export default async function ModulePage({ params }: { params: Params }) {
  const entry = findModule((await params).slug);
  if (!entry || entry.state !== "planned") notFound();

  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-4 px-4 py-6 md:px-8 md:py-8">
      <header className="flex flex-col gap-2 border-b border-line pb-5">
        <p className="telemetry text-[11px] text-ink-faint">{entry.code} · roadmap</p>
        <div className="flex flex-wrap items-center gap-3">
          <h1 className="text-xl font-semibold tracking-tight">{entry.label}</h1>
          <SignalPill tone="idle">not built · {entry.backlogPr}</SignalPill>
        </div>
        <p className="max-w-2xl text-[14px] leading-relaxed text-ink-muted">{entry.summary}</p>
      </header>

      <Panel title="Planned scope" meta={`ships in ${entry.backlogPr}`}>
        <ul className="flex flex-col divide-y divide-line">
          {entry.capabilities.map((capability) => (
            <li
              key={capability}
              className="flex items-start gap-3 px-4 py-2.5 text-[13px] text-ink-muted"
            >
              <span className="telemetry mt-px text-[11px] text-ink-faint">○</span>
              {capability}
            </li>
          ))}
        </ul>
      </Panel>

      <p className="telemetry border border-line px-4 py-3 text-[11px] leading-relaxed text-ink-faint">
        This module holds no data yet. Nothing on this page is a finding, sample or placeholder
        record. Stack health is on the{" "}
        <Link
          href="/"
          className="text-ink-muted underline decoration-line-strong underline-offset-2 hover:text-ink"
        >
          Overview
        </Link>
        .
      </p>
    </div>
  );
}
