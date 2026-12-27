import { NextResponse } from "next/server";

export const dynamic = "force-dynamic";

export async function GET() {
  return NextResponse.json(
    {
      engineHttpUrl: process.env.ENGINE_HTTP_URL || process.env.NEXT_PUBLIC_ENGINE_HTTP_URL || "",
      engineWsUrl: process.env.ENGINE_WS_URL || process.env.NEXT_PUBLIC_ENGINE_WS_URL || "",
    },
    {
      headers: {
        "Cache-Control": "no-store",
      },
    }
  );
}
