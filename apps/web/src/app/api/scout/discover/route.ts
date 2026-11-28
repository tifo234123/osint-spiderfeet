import { type NextRequest, NextResponse } from "next/server";
import { postScoutDiscover, resolveApiBaseUrl, UPSTREAM_TIMEOUT_MS } from "@/lib/upstream";

export const dynamic = "force-dynamic";

export async function POST(request: NextRequest) {
  let body: unknown = {};
  try {
    const raw = await request.text();
    if (raw.trim().length > 0) {
      body = JSON.parse(raw);
    }
  } catch {
    return NextResponse.json(
      { ok: false, error: { kind: "invalid", message: "request body is not JSON" }, fetched_at: new Date().toISOString() },
      { status: 400, headers: { "cache-control": "no-store" } },
    );
  }

  const envelope = await postScoutDiscover(resolveApiBaseUrl(process.env), body as Parameters<typeof postScoutDiscover>[1], fetch, UPSTREAM_TIMEOUT_MS);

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