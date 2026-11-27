import type { Metadata } from "next";
import { findModule } from "@/lib/modules";
import { Panel } from "@/components/signal";
import { BreachSearchWorkspace } from "@/components/breach-search-workspace";

export const dynamic = "force-dynamic";

export async function generateMetadata({ searchParams }: { searchParams: Promise<{ q?: string; autorun?: string }> }): Promise<Metadata> {
  const params = await searchParams;
  const entry = findModule("search");
  return {
    title: params.q ? `Search: ${params.q} — ${entry?.label}` : entry?.label,
    description: "Unified breach search across HIBP, XposedOrNot, LeakCheck, Hudson Rock and local corpus with k-anonymity password checking.",
  };
}

export default async function SearchPage({
  searchParams,
}: {
  searchParams: Promise<{ q?: string; autorun?: string }>;
}) {
  const params = await searchParams;
  const initialQuery = params.q ?? "";
  const autorun = params.autorun === "1";

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-4 px-4 py-6 md:px-8 md:py-8">
      <header className="flex flex-col gap-2 border-b border-line pb-5">
        <p className="telemetry text-[11px] text-ink-faint">SRC · breach intelligence & credential exposure</p>
        <div className="flex flex-wrap items-center gap-3">
          <h1 className="text-xl font-semibold tracking-tight">Unified Breach Search</h1>
        </div>
        <p className="max-w-2xl text-[14px] leading-relaxed text-ink-muted">
          Search email addresses or domains across Have I Been Pwned, XposedOrNot, LeakCheck, Hudson Rock and local corpus.
          Includes infostealer exposure timeline and client-side k-anonymity password checking.
        </p>
      </header>

      <Panel title="Search Console">
        <BreachSearchWorkspace initialQuery={initialQuery} autorun={autorun} />
      </Panel>
    </div>
  );
}