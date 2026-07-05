import type { CaseResult, CaseEnvelope, CaseStatus } from "./types";

export interface AnalyzeOptions {
  caseId?: string;
  meta?: { firNo?: string; officer?: string; purpose?: string };
  /** Ask the backend to also detonate the sample. When on, the flow polls until the run finishes. */
  runDynamic?: boolean;
  onUploadProgress?: (pct: number) => void; // 0..100, real bytes uploaded
  /** Called on every state change while running (upload done, each poll) so the UI can show
   *  the live "Detonating…" stage and any partial (static) result as it becomes available. */
  onStage?: (env: CaseEnvelope) => void;
  signal?: AbortSignal;
}

const POLL_INTERVAL_MS = 1500;
const POLL_TIMEOUT_MS = 5 * 60 * 1000; // hard stop so a stuck run can't poll forever

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** Defensive client-side normalizer — accepts the envelope OR a bare CaseResult OR {error}. */
function toEnvelope(body: unknown): CaseEnvelope {
  const b = body as {
    status?: string;
    stage?: string;
    result?: CaseResult | null;
    error?: string;
  } | null;
  if (
    b &&
    typeof b.status === "string" &&
    ["running", "done", "error"].includes(b.status) &&
    "result" in b
  ) {
    return {
      status: b.status as CaseStatus,
      stage: b.stage ?? "",
      result: (b.result as CaseResult) ?? null,
      error: b.error ?? null,
    };
  }
  if (b && b.error) return { status: "error", stage: "error", result: null, error: b.error };
  // A raw CaseResult ⇒ already complete.
  return { status: "done", stage: "complete", result: (body as CaseResult) ?? null };
}

/** POST the APK (XHR so we get real upload progress). Resolves with the parsed response body. */
function postAnalyze(file: File, opts: AnalyzeOptions): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const form = new FormData();
    form.append("apk", file);
    if (opts.caseId) form.append("case_id", opts.caseId);
    if (opts.meta?.firNo) form.append("fir_no", opts.meta.firNo);
    if (opts.meta?.officer) form.append("seizing_officer", opts.meta.officer);
    if (opts.meta?.purpose) form.append("purpose", opts.meta.purpose);
    form.append("run_dynamic", opts.runDynamic ? "1" : "0");

    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/analyze");

    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable && opts.onUploadProgress) {
        opts.onUploadProgress(Math.round((e.loaded / e.total) * 100));
      }
    };

    xhr.onload = () => {
      let body: unknown;
      try {
        body = JSON.parse(xhr.responseText);
      } catch {
        return reject(new Error(`Unexpected server response (${xhr.status}).`));
      }
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(body);
      } else {
        const msg =
          (body as { error?: string })?.error ?? `Analysis failed (${xhr.status}).`;
        reject(new Error(msg));
      }
    };

    xhr.onerror = () => reject(new Error("Network error contacting the analysis service."));
    xhr.ontimeout = () => reject(new Error("Analysis timed out."));

    if (opts.signal) {
      if (opts.signal.aborted) return reject(new Error("Analysis cancelled."));
      opts.signal.addEventListener("abort", () => xhr.abort());
    }
    xhr.send(form);
  });
}

/** Poll GET /api/cases/{id} until status === "done" (or "error"). */
async function pollUntilDone(caseId: string, opts: AnalyzeOptions): Promise<CaseResult> {
  const deadline = Date.now() + POLL_TIMEOUT_MS;
  while (Date.now() < deadline) {
    if (opts.signal?.aborted) throw new Error("Analysis cancelled.");
    await sleep(POLL_INTERVAL_MS);
    let env: CaseEnvelope;
    try {
      const res = await fetch(`/api/cases/${encodeURIComponent(caseId)}`, {
        signal: opts.signal,
        cache: "no-store",
      });
      env = toEnvelope(await res.json());
    } catch {
      if (opts.signal?.aborted) throw new Error("Analysis cancelled.");
      // Transient poll failure — keep trying until the deadline.
      continue;
    }
    opts.onStage?.(env);
    if (env.status === "error") throw new Error(env.error ?? "Dynamic analysis failed.");
    if (env.status === "done") {
      if (!env.result) throw new Error("Analysis completed but returned no result.");
      return env.result;
    }
  }
  throw new Error("Dynamic analysis timed out while polling.");
}

/**
 * Upload an APK and run the real pipeline. With `runDynamic`, the sample is detonated and this
 * polls GET /api/cases/{id} until the run finishes, streaming stage updates through `onStage`.
 * Without it, the static-only path completes in a single request (unchanged behaviour).
 * Always resolves with the final CaseResult.
 */
export async function analyzeApk(file: File, opts: AnalyzeOptions = {}): Promise<CaseResult> {
  const first = await postAnalyze(file, opts);
  const env = toEnvelope(first);
  const caseId = (first as { case_id?: string })?.case_id ?? opts.caseId;

  if (env.status === "error") throw new Error(env.error ?? "Analysis failed.");

  if (env.status === "done") {
    if (!env.result) throw new Error("Analysis returned no result.");
    return env.result;
  }

  // status === "running" → surface the partial (static) result, then poll for the dynamic run.
  opts.onStage?.(env);
  if (!caseId) {
    if (env.result) return env.result; // best-effort: nothing to poll, use what we have
    throw new Error("Analysis is running but no case id was returned to poll.");
  }
  return pollUntilDone(caseId, opts);
}
