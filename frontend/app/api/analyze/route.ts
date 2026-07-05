import { NextRequest, NextResponse } from "next/server";
import { execFile } from "node:child_process";
import { promises as fs, existsSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { normalizeEnvelope, type Envelope } from "@/lib/envelope";

// Node runtime — talks to the real backend two ways (see below).
export const runtime = "nodejs";
export const maxDuration = 300;

// ---- config ----------------------------------------------------------------
const FRONTEND_DIR = process.cwd();
const BACKEND_DIR = process.env.BACKEND_DIR ?? path.resolve(FRONTEND_DIR, "..", "backend");
const BACKEND_API_URL = process.env.BACKEND_API_URL ?? "http://localhost:8000";
const RUNNER = path.join(FRONTEND_DIR, "scripts", "static_analyze.py");
// The runner has its OWN graceful watchdog (BACKEND_ANALYSIS_TIMEOUT_S, default 90s) that emits a
// clean "likely packed → route to dynamic" result. Our hard kill sits ABOVE it so the graceful
// path always fires first (a packed/anti-analysis APK must never surface a killed-process dump).
const RUNNER_TIMEOUT_S = Number(process.env.BACKEND_ANALYSIS_TIMEOUT_S ?? 90);
const HARD_TIMEOUT_MS = (RUNNER_TIMEOUT_S + 30) * 1000;

/** Keep any message shown to the user short and free of log/stack noise. */
function cleanMessage(msg: string): string {
  // strip loguru/androguard log lines and stack traces that must never reach the UI
  if (/DEBUG|INFO\s+\||androguard|Traceback|at Object|\bfile:/.test(msg)) {
    return "The analyzer could not process this APK — it may be malformed, corrupt, or packed. A dynamic run is recommended.";
  }
  return msg.length > 300 ? msg.slice(0, 300) + "…" : msg;
}

function resolvePython(): string {
  if (process.env.BACKEND_PYTHON) return process.env.BACKEND_PYTHON;
  const win = path.join(BACKEND_DIR, ".venv", "Scripts", "python.exe");
  const nix = path.join(BACKEND_DIR, ".venv", "bin", "python");
  if (existsSync(win)) return win;
  if (existsSync(nix)) return nix;
  return win;
}
const PYTHON = resolvePython();

// ---- path 1: the real FastAPI API (preferred — persistence + custody + keys)
// The client always receives an Envelope { status, stage, result, case_id }. The backend's
// GET /api/cases/{id} is being migrated to that shape by a parallel agent; until then it returns
// a raw CaseResult. normalizeEnvelope() (lib/envelope) handles BOTH shapes defensively.
async function viaApi(
  bytes: Buffer,
  fileName: string,
  meta: Record<string, string>,
  runDynamic: boolean,
): Promise<{ ok: true; env: Envelope } | { ok: false; reachable: boolean; error: string }> {
  try {
    const fd = new FormData();
    fd.append(
      "apk",
      new Blob([new Uint8Array(bytes)], { type: "application/vnd.android.package-archive" }),
      fileName,
    );
    fd.append("fir_no", meta.firNo ?? "");
    fd.append("seizing_officer", meta.officer ?? "");
    fd.append("purpose", meta.purpose ?? "");
    // Ask the backend to also detonate. Extra form fields are ignored by the current
    // synchronous backend, so this is forward-compatible with the async endpoint.
    fd.append("run_dynamic", runDynamic ? "1" : "0");

    const post = await fetch(`${BACKEND_API_URL}/api/cases`, {
      method: "POST",
      body: fd,
      signal: AbortSignal.timeout(HARD_TIMEOUT_MS),
    });
    if (!post.ok) {
      return { ok: false, reachable: true, error: `backend /api/cases → ${post.status}` };
    }
    const created = (await post.json()) as { case_id?: string };
    if (!created.case_id) return { ok: false, reachable: true, error: "backend returned no case_id" };

    const got = await fetch(`${BACKEND_API_URL}/api/cases/${created.case_id}`, {
      signal: AbortSignal.timeout(30_000),
    });
    if (!got.ok) return { ok: false, reachable: true, error: `backend GET case → ${got.status}` };
    return { ok: true, env: normalizeEnvelope(await got.json(), created.case_id) };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    // A timeout/abort means the backend IS up but the sample hung it — surface it (don't fall back
    // and re-run). Connection errors mean the API isn't running ⇒ let the caller use the runner.
    if (/abort|timed? ?out|ETIMEDOUT/i.test(msg)) {
      return {
        ok: false,
        reachable: true,
        error: "Analysis timed out — this APK is likely packed or uses anti-analysis. Flagged for dynamic analysis.",
      };
    }
    const reachable = !/ECONNREFUSED|fetch failed|ENOTFOUND|and the request|network/i.test(msg);
    return { ok: false, reachable, error: msg };
  }
}

// ---- path 2: run the real pipeline directly as a library (no HTTP needed) ---
function viaRunner(apkPath: string, caseId: string): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(
      PYTHON,
      [RUNNER, apkPath, caseId],
      {
        env: { ...process.env, BACKEND_DIR, PYTHONUTF8: "1", BACKEND_ANALYSIS_TIMEOUT_S: String(RUNNER_TIMEOUT_S) },
        timeout: HARD_TIMEOUT_MS,
        maxBuffer: 128 * 1024 * 1024,
        windowsHide: true,
      },
      (err, stdout) => {
        // The runner always prints JSON (result OR {"error"/"timeout"}), even on its own watchdog.
        if (stdout && stdout.trim().startsWith("{")) return resolve(stdout);
        // No JSON + error ⇒ hard-killed or crashed. NEVER surface stderr (it's a log/androguard dump).
        if (err) {
          const killed = (err as NodeJS.ErrnoException & { killed?: boolean }).killed || /timed? ?out|ETIMEDOUT/i.test(err.message);
          return reject(
            new Error(
              killed
                ? "Analysis timed out — this APK is likely packed or uses anti-analysis. Flagged for dynamic analysis."
                : "The analyzer could not process this APK — it may be malformed, corrupt, or packed.",
            ),
          );
        }
        resolve(stdout);
      },
    );
  });
}

export async function POST(req: NextRequest) {
  let tmp: string | null = null;
  try {
    const form = await req.formData();
    const file = form.get("apk");
    if (!(file instanceof File)) return NextResponse.json({ error: "No APK file provided." }, { status: 400 });
    const caseId = (form.get("case_id") as string) || "CID-2026-LOCAL";
    const runDynamic = ["1", "true", "yes", "on"].includes(String(form.get("run_dynamic") ?? "").toLowerCase());
    const meta = {
      firNo: (form.get("fir_no") as string) ?? "",
      officer: (form.get("seizing_officer") as string) ?? "",
      purpose: (form.get("purpose") as string) ?? "",
    };
    const bytes = Buffer.from(await file.arrayBuffer());

    // Prefer the real FastAPI API (persistence, custody, enrichment); fall back to the
    // direct-library runner when the API isn't running so it still works out of the box.
    const api = await viaApi(bytes, file.name, meta, runDynamic);
    if (api.ok) {
      // Envelope: { status, stage, result, case_id }. status may be "running" (client then polls
      // /api/cases/{id}), "done" (synchronous backend), or "error".
      if (api.env.status === "error") {
        return NextResponse.json({ ...api.env, error: api.env.error ?? "Analysis failed." }, { status: 422 });
      }
      return NextResponse.json({ ...api.env, _source: "api" });
    }
    if (api.reachable) {
      // API is up but the analysis itself failed — surface it, don't mask with a second run.
      return NextResponse.json(
        { status: "error", stage: "error", result: null, error: api.error },
        { status: 422 },
      );
    }

    // API unreachable → run the pipeline directly. This path is static-only (no emulator),
    // so it always completes synchronously — no polling needed.
    tmp = path.join(os.tmpdir(), `apk-${randomUUID()}.apk`);
    await fs.writeFile(tmp, bytes);
    const out = await viaRunner(tmp, caseId);
    const parsed = JSON.parse(out);
    if (parsed.error) {
      return NextResponse.json(
        { status: "error", stage: "error", result: null, error: parsed.error },
        { status: 422 },
      );
    }
    return NextResponse.json({ status: "done", stage: "complete", result: parsed, case_id: caseId, _source: "runner" });
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    const hint = /ENOENT|not found|No such file/i.test(msg)
      ? "Backend not reachable and local Python runner not found. Start the API (uvicorn app.main:app) or set BACKEND_PYTHON / BACKEND_DIR."
      : cleanMessage(msg);
    return NextResponse.json({ status: "error", stage: "error", result: null, error: hint }, { status: 500 });
  } finally {
    if (tmp) fs.unlink(tmp).catch(() => {});
  }
}
