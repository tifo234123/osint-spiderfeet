import { type NextRequest, NextResponse } from "next/server";
import { cancelCrawlJob, resolveApiBaseUrl } from "@/lib/upstream";

export const dynamic = "force-dynamic";

export async function POST(_request: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const envelope = await cancelCrawlJob(resolveApiBaseUrl(process.env), id, fetch);
  const status = envelope.ok
    ? 200
    : envelope.error.kind === "timeout"
    ? 504
    : envelope.error.kind === "http" && envelope.error.http_status
    ? envelope.error.http_status
    : 502;
  return NextResponse.json(envelope, {
    status,
    headers: { "cache-control": "no-store" },
  });
}