import { type NextRequest, NextResponse } from "next/server";
import { fetchBreaches, resolveApiBaseUrl } from "@/lib/upstream";

export const dynamic = "force-dynamic";

export async function GET(request?: NextRequest) {
  const search = request?.nextUrl?.search ?? "";
  const envelope = await fetchBreaches(resolveApiBaseUrl(process.env), fetch, undefined, search);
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
