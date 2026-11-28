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
    <div className="container mx-auto px-4 py-6" data-testid="sources-page">
      <header className="mb-6" data-testid="sources-header">
        <h1 className="text-2xl font-semibold text-slate-100">Sources & Crawl Engine</h1>
        <p className="mt-1 text-slate-400">
          Manage approved crawl sources and monitor live crawl jobs across Tor circuits.
        </p>
      </header>
      <Suspense fallback={<div className="flex h-64 items-center justify-center" data-testid="sources-suspense" />}>
        <SourcesWorkspace />
      </Suspense>
    </div>
  );
}