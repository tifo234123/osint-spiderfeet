import { NextResponse } from "next/server";
import { fetchTorHealth, resolveApiBaseUrl } from "@/lib/upstream";

export const dynamic = "force-dynamic";

export async function GET() {
  const envelope = await fetchTorHealth(resolveApiBaseUrl(process.env));
  return NextResponse.json(envelope, {
    status: envelope.ok ? 200 : 502,
    headers: { "cache-control": "no-store" },
  });
}