import { type NextRequest, NextResponse } from "next/server";
import { fetchPwnedPasswordRange, postPwnedPassword, resolveApiBaseUrl } from "@/lib/upstream";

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

/** True end-to-end k-anonymity GET proxy: accepts ONLY the 5-char SHA-1 prefix. */
export async function GET(request: NextRequest) {
  const prefix = (request.nextUrl.searchParams.get("prefix") ?? "").trim().toUpperCase();
  if (!/^[0-9A-F]{5}$/.test(prefix)) {
    return badRequest("prefix must be exactly 5 hexadecimal characters");
  }
  const envelope = await fetchPwnedPasswordRange(resolveApiBaseUrl(process.env), prefix);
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

  const sha1Prefix =
    typeof body.sha1_prefix === "string" ? body.sha1_prefix.trim().toUpperCase() : "";
  const sha1Suffix =
    typeof body.sha1_suffix === "string" ? body.sha1_suffix.trim().toUpperCase() : "";
  if (!sha1Prefix || !sha1Suffix) {
    return badRequest("sha1_prefix and sha1_suffix are required");
  }
  if (sha1Prefix.length !== 5 || sha1Suffix.length !== 35) {
    return badRequest("invalid SHA-1 prefix/suffix length");
  }
  if (!/^[0-9A-F]{5}$/.test(sha1Prefix) || !/^[0-9A-F]{35}$/.test(sha1Suffix)) {
    return badRequest("sha1_prefix/suffix must be hex");
  }

  const envelope = await postPwnedPassword(
    resolveApiBaseUrl(process.env),
    sha1Prefix,
    sha1Suffix,
  );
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
