import { NextRequest, NextResponse } from "next/server";
import { normalizeEnvelope } from "@/lib/envelope";

// Node runtime — proxies the browser's poll to the real backend (which is only reachable
// server-side). Returns the normalized async envelope { status, stage, result }.
export const runtime = "nodejs";

const BACKEND_API_URL = process.env.BACKEND_API_URL ?? "http://localhost:8000";

export async function GET(_req: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  try {
    const got = await fetch(`${BACKEND_API_URL}/api/cases/${encodeURIComponent(id)}`, {
      signal: AbortSignal.timeout(30_000),
      cache: "no-store",
    });
    if (got.status === 404) {
      // Case not persisted yet (or backend still creating it) — treat as still running so the
      // client keeps polling rather than hard-failing.
      return NextResponse.json({ status: "running", stage: "preparing", result: null, case_id: id });
    }
    if (!got.ok) {
      return NextResponse.json(
        { status: "error", stage: "error", result: null, case_id: id, error: `backend GET case → ${got.status}` },
        { status: 502 },
      );
    }
    return NextResponse.json(normalizeEnvelope(await got.json(), id));
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    // A transient poll error (backend restart, brief timeout) — report as running so the client
    // retries; the client's own deadline is the ultimate guard.
    if (/abort|timed? ?out|ETIMEDOUT|ECONNREFUSED|fetch failed/i.test(msg)) {
      return NextResponse.json({ status: "running", stage: "reconnecting", result: null, case_id: id });
    }
    return NextResponse.json(
      { status: "error", stage: "error", result: null, case_id: id, error: msg },
      { status: 500 },
    );
  }
}
