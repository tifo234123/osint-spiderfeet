import { NextResponse } from "next/server";
import { fetchSystemStatus, resolveApiBaseUrl } from "@/lib/upstream";

export const dynamic = "force-dynamic";

// Same-origin proxy: the browser never needs the api's address or CORS, and the same
// image works under compose (api:8000) and in local dev (127.0.0.1:8000).
export async function GET() {
  const envelope = await fetchSystemStatus(resolveApiBaseUrl(process.env));
  return NextResponse.json(envelope, {
    status: envelope.ok ? 200 : 502,
    headers: { "cache-control": "no-store" },
  });
}
