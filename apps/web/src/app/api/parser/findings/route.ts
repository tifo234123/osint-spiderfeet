import { type NextRequest, NextResponse } from "next/server";
import { fetchParserFindings, resolveApiBaseUrl, UPSTREAM_TIMEOUT_MS } from "@/lib/upstream";

export const dynamic = "force-dynamic";

export async function GET(request: NextRequest) {
  const searchParams = request.nextUrl.searchParams;
  const allowedParams = ["finding_type", "severity", "status", "document_id", "min_confidence", "limit", "offset"];
  const queryParts: string[] = [];

  for (const param of allowedParams) {
    const value = searchParams.get(param);
    if (value !== null) {
      queryParts.push(`${encodeURIComponent(param)}=${encodeURIComponent(value)}`);
    }
  }

  const queryString = queryParts.length > 0 ? `?${queryParts.join("&")}` : "";
  const envelope = await fetchParserFindings(resolveApiBaseUrl(process.env), fetch, UPSTREAM_TIMEOUT_MS, queryString);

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