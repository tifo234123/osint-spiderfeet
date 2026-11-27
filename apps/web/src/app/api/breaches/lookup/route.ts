import { type NextRequest, NextResponse } from "next/server";
import { isBreachSourceProvider } from "@sentinelforge/shared-ts";
import { type BreachLookupPayload, postBreachLookup, resolveApiBaseUrl } from "@/lib/upstream";

export const dynamic = "force-dynamic";

function badRequest(message: string) {
  return NextResponse.json(
    {
      ok: false,
      error: { kind: "invalid", message },
      fetched_at: new Date().toISOString(),
    },
    { status: 400, headers: { "cache-control": "no-store" } },
  );
}

export async function POST(request: NextRequest) {
  let body: Record<string, unknown>;
  try {
    const parsed: unknown = await request.json();
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return badRequest("request body must be a JSON object");
    }
    body = parsed as Record<string, unknown>;
  } catch {
    return badRequest("invalid request");
  }

  const query = typeof body.query === "string" ? body.query.trim() : "";
  if (!query) {
    return badRequest("query is required");
  }

  const payload: BreachLookupPayload = { query };
  if (typeof body.persist === "boolean") {
    payload.persist = body.persist;
  }
  if (typeof body.bypass_cache === "boolean") {
    payload.bypass_cache = body.bypass_cache;
  }
  if (Array.isArray(body.providers)) {
    const validProviders = body.providers.filter(isBreachSourceProvider);
    if (validProviders.length !== body.providers.length) {
      return badRequest("invalid provider in providers list");
    }
    payload.providers = validProviders;
  }

  const envelope = await postBreachLookup(resolveApiBaseUrl(process.env), payload);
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
