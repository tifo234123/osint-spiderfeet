import { type NextRequest, NextResponse } from "next/server";
import { postParseDocument, resolveApiBaseUrl, UPSTREAM_TIMEOUT_MS } from "@/lib/upstream";

export const dynamic = "force-dynamic";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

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

  const documentId = body && typeof body === "object" && "document_id" in body ? (body as Record<string, unknown>).document_id : undefined;
  if (!documentId || typeof documentId !== "string" || !UUID_RE.test(documentId)) {
    return NextResponse.json(
      { ok: false, error: { kind: "invalid", message: "document_id must be a valid UUID" }, fetched_at: new Date().toISOString() },
      { status: 400, headers: { "cache-control": "no-store" } },
    );
  }

  const forceDeterministic = body && typeof body === "object" && "force_deterministic" in body ? (body as Record<string, unknown>).force_deterministic : undefined;
  if (forceDeterministic !== undefined && typeof forceDeterministic !== "boolean") {
    return NextResponse.json(
      { ok: false, error: { kind: "invalid", message: "force_deterministic must be a boolean" }, fetched_at: new Date().toISOString() },
      { status: 400, headers: { "cache-control": "no-store" } },
    );
  }

  const envelope = await postParseDocument(
    resolveApiBaseUrl(process.env),
    { document_id: documentId, force_deterministic: forceDeterministic },
    fetch,
    UPSTREAM_TIMEOUT_MS,
  );

  const status = envelope.ok
    ? 202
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