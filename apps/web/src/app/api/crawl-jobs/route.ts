import { type NextRequest, NextResponse } from "next/server";
import { fetchCrawlJobs, postCrawlJob, resolveApiBaseUrl } from "@/lib/upstream";

export const dynamic = "force-dynamic";

export async function GET() {
  const envelope = await fetchCrawlJobs(resolveApiBaseUrl(process.env), fetch);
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

export async function POST(request: NextRequest) {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { ok: false, error: { kind: "invalid", message: "request body is not JSON" }, fetched_at: new Date().toISOString() },
      { status: 400, headers: { "cache-control": "no-store" } },
    );
  }
  const envelope = await postCrawlJob(resolveApiBaseUrl(process.env), body as Parameters<typeof postCrawlJob>[1], fetch);
  const status = envelope.ok
    ? 201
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