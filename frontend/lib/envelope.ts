// Server-side helper (pure — no client/browser deps). Normalizes whatever the backend returns
// for a case into the async envelope { status, stage, result }.
//
// The backend's GET /api/cases/{id} is being migrated to the envelope shape by a parallel agent;
// until then it returns a RAW CaseResult. Both shapes (and a bare {error}) are handled defensively.

export type CaseStatus = "running" | "done" | "error";

export interface Envelope {
  status: CaseStatus;
  stage: string;
  result: unknown | null;
  case_id?: string;
  error?: string | null;
}

function isEnvelope(
  b: unknown,
): b is { status: string; stage?: string; result?: unknown; error?: string } {
  return (
    !!b &&
    typeof b === "object" &&
    typeof (b as { status?: unknown }).status === "string" &&
    ["running", "done", "error"].includes((b as { status: string }).status) &&
    "result" in (b as object)
  );
}

/** Coerce an envelope OR a raw CaseResult OR a bare {error} into a normalized Envelope. */
export function normalizeEnvelope(body: unknown, caseId?: string): Envelope {
  if (isEnvelope(body)) {
    return {
      status: body.status as CaseStatus,
      stage: body.stage ?? "",
      result: body.result ?? null,
      case_id: caseId,
      error: body.error ?? null,
    };
  }
  const err = (body as { error?: string } | null)?.error;
  if (err) return { status: "error", stage: "error", result: null, case_id: caseId, error: err };
  // A raw CaseResult from the current (synchronous) backend ⇒ already complete.
  return { status: "done", stage: "complete", result: body ?? null, case_id: caseId };
}
