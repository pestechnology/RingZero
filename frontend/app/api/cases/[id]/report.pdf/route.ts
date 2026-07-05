import { NextRequest, NextResponse } from "next/server";

// Node runtime — proxies the court-report PDF from the backend (only reachable server-side).
// Next's dynamic [id]/route.ts does NOT match `/api/cases/{id}/report.pdf` (that's a distinct static
// segment), which is why the download 404'd — this handler serves that path.
export const runtime = "nodejs";

const BACKEND_API_URL = process.env.BACKEND_API_URL ?? "http://localhost:8000";

export async function GET(_req: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  try {
    const got = await fetch(`${BACKEND_API_URL}/api/cases/${encodeURIComponent(id)}/report.pdf`, {
      signal: AbortSignal.timeout(60_000),
      cache: "no-store",
    });
    if (!got.ok) {
      const detail =
        got.status === 404
          ? "Report not available yet — the case must finish analysing before the PDF can be generated."
          : `backend report.pdf → ${got.status}`;
      return NextResponse.json({ error: detail }, { status: got.status });
    }
    return new NextResponse(await got.arrayBuffer(), {
      status: 200,
      headers: {
        "content-type": got.headers.get("content-type") ?? "application/pdf",
        "content-disposition":
          got.headers.get("content-disposition") ?? `inline; filename="forensic-report-${id}.pdf"`,
      },
    });
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    return NextResponse.json({ error: `could not reach report service: ${msg}` }, { status: 502 });
  }
}
