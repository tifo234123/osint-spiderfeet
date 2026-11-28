import type { Metadata } from "next";
import { findModule } from "@/lib/modules";
import { Panel } from "@/components/signal";
import { DarkWebWorkspace } from "@/components/darkweb-workspace";

export const dynamic = "force-dynamic";

export async function generateMetadata(): Promise<Metadata> {
  const entry = findModule("darkweb");
  return {
    title: entry?.label,
    description: "AI-extracted findings from dark web sources with verifiable evidence spans and LLM audit trail.",
  };
}

export default async function DarkWebPage() {
  const entry = findModule("darkweb");

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-4 px-4 py-6 md:px-8 md:py-8">
      <header className="flex flex-col gap-2 border-b border-line pb-5">
        <p className="telemetry text-[11px] text-ink-faint">DWF · dark web intelligence & AI extraction</p>
        <div className="flex flex-wrap items-center gap-3">
          <h1 className="text-xl font-semibold tracking-tight">{entry?.label}</h1>
        </div>
        <p className="max-w-2xl text-[14px] leading-relaxed text-ink-muted">
          Review AI-extracted findings from Tor-isolated dark web crawls. Each finding is tied to verifiable evidence spans
          with SHA-256 verification. The Extraction Runs tab provides a complete LLM audit trail with token counts and cost tracking.
        </p>
      </header>

      <Panel title="Dark Web Feed">
        <DarkWebWorkspace />
      </Panel>
    </div>
  );
}