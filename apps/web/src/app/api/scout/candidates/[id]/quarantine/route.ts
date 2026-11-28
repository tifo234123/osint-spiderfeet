import { type NextRequest, NextResponse } from "next/server";
import { quarantineScoutCandidate, resolveApiBaseUrl, UPSTREAM_TIMEOUT_MS } from "@/lib/upstream";

export const dynamic = "force-dynamic";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  const { id } = await params;
  if (!id || !UUID_RE.test(id)) {
    return NextResponse.json(
      { ok: false, error: { kind: "invalid", message: "candidate id must be a valid UUID" }, fetched_at: new Date().toISOString() },
      { status: 400, headers: { "cache-control": "no-store" } },
    );
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { ok: false, error: { kind: "invalid", message: "request body is not JSON" }, fetched_at: new Date().toISOString() },
      { status: 400, headers: { "cache-control": "no-store" } },
    );
  }

  const envelope = await quarantineScoutCandidate(resolveApiBaseUrl(process.env), id, body as Parameters<typeof quarantineScoutCandidate>[2], fetch, UPSTREAM_TIMEOUT_MS);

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