"use client";

import dynamic from "next/dynamic";
import { Suspense } from "react";

const SourcesWorkspace = dynamic(
  () => import("@/components/sources-workspace").then((mod) => mod.SourcesWorkspace),
  {
    ssr: false,
    loading: () => <div className="flex h-64 items-center justify-center" data-testid="sources-loading" />,
  },
);

export default function SourcesPage() {
  return (
    <div className="mx-auto max-w-6xl px-4 py-6 md:px-8 md:py-8" data-testid="sources-page">
      <header className="mb-4 flex flex-col gap-2 border-b border-line pb-5" data-testid="sources-header">
        <p className="telemetry text-[11px] text-ink-faint">SCE · source registry & crawl control</p>
        <h1 className="text-xl font-semibold tracking-tight">Sources & Crawl Engine</h1>
        <p className="max-w-2xl text-[14px] leading-relaxed text-ink-muted">
          Manage approved crawl sources and monitor live crawl jobs across Tor circuits.
        </p>
      </header>
      <Suspense fallback={<div className="flex h-64 items-center justify-center" data-testid="sources-suspense" />}>
        <SourcesWorkspace />
      </Suspense>
    </div>
  );
}