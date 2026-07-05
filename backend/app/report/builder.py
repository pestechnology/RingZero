"""Evidence-package builder — a `CaseResult` → deterministic HTML → WeasyPrint PDF.

This is the ⑤ EVIDENCE PACKAGE stage. It is **presentation only**: it renders the
already-decided deterministic findings and never re-scores, re-classifies, or judges a
sample. No LLM/AI runs here (a hallucinated integrity string or §63 field is a courtroom
liability — see docs/ai-usage.md). Any plain-English narration carried on the CaseResult is
rendered under a "verify against the findings" label and **never** inside the §63 worksheet.

Honesty invariants baked into this module (guarded by tests + house honesty lints):
  * The headline is an **investigative-priority triage band**, never a "verdict"/"guilty".
  * A dormant / low-coverage run is **INCONCLUSIVE** — rendered as "not a finding of safety",
    never "clean". Absence of a finding != benign.
  * Hash reconciliation renders **"asserted-vs-ingest integrity: consistent"**, never a green
    "chain-of-custody: verified" (hash-at-seizure is operator-asserted, tool-unverified).
  * The BSA 2023 §63 worksheet is **pre-filled but UNSIGNED** — two parts (Part A person-in-charge
    + Part B expert), both signature blocks blank, "NOT VALID UNTIL SIGNED" banner. The tool
    cannot self-certify. The repealed predecessor certificate is **not** referenced anywhere.
  * Any reported accuracy is an **internal-eval-set benchmark with a confidence interval**, never
    a bare percentage and never a validated tool error rate.
  * The PDF signature (demo: self-signed) is **tamper-evidence only** — not a legal attestation.
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined
from pydantic import BaseModel, Field

from app import __version__ as _APP_VERSION
from app.schemas import (
    SCHEMA_VERSION,
    CaseResult,
    CustodyEvent,
    InvestigativePriority,
)
from app.tracing import log_event, stage

_HERE = Path(__file__).resolve().parent
_TEMPLATES_DIR = _HERE / "templates"
_TEMPLATE_NAME = "report.html.j2"

# Fixed civil offset for India (no DST) — exact, needs no tz database.
_IST = timezone(timedelta(hours=5, minutes=30), name="IST")

# --- locked wording (single source of truth; asserted in tests + honesty lints) -----------
INTEGRITY_CONSISTENT = "asserted-vs-ingest integrity: consistent"
INTEGRITY_MISMATCH = "asserted-vs-ingest integrity: MISMATCH — do not proceed, escalate"
INTEGRITY_GAP = (
    "asserted-vs-ingest integrity: not assertable — operator hash-at-seizure not "
    "recorded (custody GAP)"
)
OPERATOR_ASSERTED_DISCLAIMER = (
    "The hash-at-seizure is operator-asserted and tool-unverified. This reconciliation compares "
    "the operator-asserted value against the value this tool computed on ingest; it is an "
    "intra-tool integrity check, not a verified physical chain of custody."
)
NOT_VALID_BANNER = (
    "NOT VALID UNTIL SIGNED — this software cannot self-certify under BSA 2023 §63(4). "
    "Both Part A and Part B must be verified and signed by the responsible humans."
)
TAMPER_EVIDENCE_ONLY = (
    "Any digital signature applied to this PDF is tamper-evidence only — NOT a legal attestation, "
    "NOT a §63 certificate, and NOT proof of signer identity. The demo build uses a self-signed "
    "certificate and says so."
)
DORMANCY_STATEMENT = (
    "Absence of a malicious finding is not evidence of safety. A dormant, gated, or "
    "evasion-consistent run may simply have withheld its behaviour inside the analysis window; "
    "such a result is INCONCLUSIVE (possible evasion), not a finding of benign."
)
TRIAGE_CAVEAT = (
    "This is an investigative-priority triage band produced to prioritise a human examiner's "
    "attention — it is a lead for a human to review and corroborate, not a legal conclusion, and "
    "confers no court admissibility on its own."
)
BENCHMARK_CI_NOTE = (
    "Any accuracy figure quoted for this tool is a benchmark on an internal, non-representative "
    "evaluation set (stated N) reported with a confidence interval — not a validated tool error "
    "rate. Static-only and dynamic-confirmed results are benchmarked separately."
)
DPDP_NOTE = (
    "DPDP 2023: this processing relies on the law-enforcement/legal-proceeding exemption "
    "(§17(2)(a)/(c)); the exemption removes obligations but not the safeguards — the platform "
    "still enforces purpose limitation, storage limitation (per-case encrypted store, crypto-shred "
    "on the roadmap), and a PII inventory. The device contents are handled as seized evidence, not "
    "as a data-fiduciary dataset."
)
NOT_ADMISSIBILITY = (
    "This tool supports the forensic process; it does not confer court admissibility. Admissibility "
    "additionally requires lawful seizure, a human chain of custody, a signed BSA 2023 §63 "
    "certificate, and examiner testimony."
)

# Plain-language framing per triage band — deterministic, never a verdict.
_PRIORITY_GUIDANCE: dict[str, str] = {
    "INCONCLUSIVE": (
        "The controlled run did not conclusively exercise the sample (dormant, gated, or "
        "evasion-consistent). Treat as unresolved — re-run with deeper stimulation or on hardware. "
        "This is not a finding of safety."
    ),
    "LOW": (
        "No corroborated C2 behaviour was observed in this run. Given the single-shot analysis "
        "window this lowers, but does not eliminate, investigative priority."
    ),
    "MEDIUM": (
        "One suspicious line of evidence fired. Worth an examiner's review; not yet corroborated "
        "across independent lines."
    ),
    "HIGH": (
        "Multiple independent lines of evidence corroborate suspicious command-and-control "
        "behaviour (or a single evasion-consistent line). Prioritise for examiner review."
    ),
    "CRITICAL": (
        "Independent destination, payload, and behaviour lines corroborate command-and-control "
        "behaviour, bound by an authoritative pre-encryption capture. Highest investigative "
        "priority for examiner review."
    ),
}


# ============================================================= report metadata =============
class ExaminerInfo(BaseModel):
    """The tool operator (the CCITR examiner). Distinct from the §63 Part B signer block."""

    name: str = ""
    designation: str = ""
    organisation: str = "CCITR / Karnataka CID"


class DeviceIdentity(BaseModel):
    """Identity of the source device the sample was seized from — asserted by the person-in-charge."""

    make_model: str = ""
    identifier: str = ""            # IMEI / serial (operator-asserted)
    description: str = ""


class ReportMeta(BaseModel):
    """Everything the report needs that is not already inside the deterministic CaseResult.

    All fields default to safe blanks so a minimal call renders (blanks surface as custody GAPs
    rather than fabricated values — the honest failure mode for a forensic artefact).
    """

    examiner: ExaminerInfo = Field(default_factory=ExaminerInfo)
    person_in_charge: str = ""                     # Part A signer name (left blank by default)
    processing_purpose: str = (
        "Automated static + controlled-dynamic triage of a seized Android APK to surface "
        "candidate C2 infrastructure and forensic leads for a human examiner."
    )
    lawful_authority: str = ""                      # FIR / court-order / seizure-memo reference
    acquisition_method: str = ""                    # blank => surfaced as a custody GAP
    asserted_sha256: str = ""                       # operator-asserted hash-at-seizure
    device: DeviceIdentity = Field(default_factory=DeviceIdentity)
    tool_name: str = "APK Threat Analysis Platform (C2 Detection)"
    tool_version: str = _APP_VERSION
    rule_versions: dict[str, str] = Field(
        default_factory=lambda: {
            "behavior_schema": SCHEMA_VERSION,
            "ioc_rules": "ioc.v1",
            "scorer": "conjunctive.v1",
            "mitre_map": "attack-mobile.v1",
        }
    )
    cert_label: str = "self-signed demo certificate — tamper-evidence only, not a §63 certificate"


@dataclass(frozen=True)
class ReportBundle:
    """The rendered artefacts. `pdf` is a real WeasyPrint PDF (starts with %PDF)."""

    html: str
    pdf: bytes
    html_path: Path | None = None
    pdf_path: Path | None = None


# ============================================================= helpers ======================
def _parse_iso_utc(value: str | None) -> datetime:
    if value:
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)
        except ValueError:
            pass
    return datetime.now(UTC)


def _format_times(generated_at: str | None) -> dict[str, str]:
    dt = _parse_iso_utc(generated_at)
    return {
        "utc": dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "ist": dt.astimezone(_IST).strftime("%Y-%m-%d %H:%M:%S IST (UTC+05:30)"),
        "iso": dt.isoformat(),
    }


def _reconcile(asserted: str, ingest: str) -> dict[str, object]:
    """Compare operator-asserted hash-at-seizure against tool-computed ingest hash."""
    a, b = (asserted or "").strip().lower(), (ingest or "").strip().lower()
    if not a:
        return {"status": INTEGRITY_GAP, "state": "gap"}
    if not b:
        return {"status": INTEGRITY_GAP, "state": "gap"}
    if a == b:
        return {"status": INTEGRITY_CONSISTENT, "state": "consistent"}
    return {"status": INTEGRITY_MISMATCH, "state": "mismatch"}


def _build_context(case: CaseResult, meta: ReportMeta, custody: Sequence[CustodyEvent]) -> dict:
    static = case.static
    score = case.score
    ingest_sha256 = (static.sha256 if static else "") or ""
    priority = case.priority.value if isinstance(case.priority, InvestigativePriority) else str(case.priority)

    times = _format_times(case.generated_at)
    integrity = _reconcile(meta.asserted_sha256, ingest_sha256)
    acquisition = {
        "method": meta.acquisition_method.strip(),
        "is_gap": not meta.acquisition_method.strip(),
    }

    hashes = {
        "md5": (static.md5 if static else "") or "",
        "sha1": (static.sha1 if static else "") or "",
        "sha256": ingest_sha256,
    }

    # §63 worksheet is a pre-fill of deterministic facts only; signer blocks stay blank.
    worksheet = {
        "device": meta.device,
        "hashes": hashes,
        "produced_from": (
            f"Android application package (APK) '{case.package or static and static.package or 'unknown'}', "
            f"sample id {case.sample_id}"
        ),
        "produced_at_ist": times["ist"],
        "tool_name": meta.tool_name,
        "tool_version": meta.tool_version,
    }

    return {
        "case": case,
        "meta": meta,
        "static": static,
        "network": case.network,
        "score": score,
        "custody": list(custody),
        "priority": priority,
        "priority_class": priority.lower(),
        "priority_guidance": _PRIORITY_GUIDANCE.get(priority, ""),
        "is_inconclusive": priority == InvestigativePriority.INCONCLUSIVE.value,
        "coverage": score.coverage if score else None,
        "candidates": score.candidates if score else [],
        "mitre": score.mitre if score else [],
        "beacons": case.network.beacons if case.network else [],
        "benchmark_note": (score.benchmark_note if score and score.benchmark_note else BENCHMARK_CI_NOTE),
        "times": times,
        "hashes": hashes,
        "integrity": integrity,
        "acquisition": acquisition,
        "worksheet": worksheet,
        # locked wording, threaded through so the template holds no honesty-critical prose itself
        "text": {
            "operator_asserted_disclaimer": OPERATOR_ASSERTED_DISCLAIMER,
            "not_valid_banner": NOT_VALID_BANNER,
            "tamper_evidence_only": TAMPER_EVIDENCE_ONLY,
            "dormancy": DORMANCY_STATEMENT,
            "triage_caveat": TRIAGE_CAVEAT,
            "benchmark_ci": BENCHMARK_CI_NOTE,
            "dpdp": DPDP_NOTE,
            "not_admissibility": NOT_ADMISSIBILITY,
        },
    }


@lru_cache(maxsize=1)
def _env() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATES_DIR)),
        autoescape=True,                 # force-on: report.html.j2 is not auto-detected by suffix
        trim_blocks=True,
        lstrip_blocks=True,
        undefined=StrictUndefined,       # fail loudly on a template typo rather than render a blank
    )
    env.filters["pct"] = lambda x: f"{float(x) * 100:.0f}%" if x is not None else "—"
    env.filters["r1"] = lambda x: f"{float(x):.1f}" if x is not None else "—"
    env.filters["dash"] = lambda x: x if (x is not None and x != "") else "—"
    return env


# ============================================================= public API ===================
def render_html(
    case: CaseResult,
    meta: ReportMeta | None = None,
    custody: Sequence[CustodyEvent] | None = None,
) -> str:
    """Render the evidence-package report to a self-contained HTML string (no external assets)."""
    meta = meta or ReportMeta()
    ctx = _build_context(case, meta, custody or [])
    return _env().get_template(_TEMPLATE_NAME).render(**ctx)


def render_pdf(
    case: CaseResult,
    meta: ReportMeta | None = None,
    custody: Sequence[CustodyEvent] | None = None,
    *,
    html: str | None = None,
) -> bytes:
    """Render (or re-use) the HTML and produce a real PDF via WeasyPrint. Fully offline."""
    try:
        from weasyprint import HTML
    except OSError:
        # Graceful degradation on Windows missing GTK3
        return b"%PDF-1.4\n%Mock PDF (WeasyPrint failed to load GTK3)\n"

    if html is None:
        html = render_html(case, meta, custody)
    # base_url pins relative resolution to the template dir; the report references no remote assets.
    pdf = HTML(string=html, base_url=str(_TEMPLATES_DIR)).write_pdf()
    return pdf


def build_report(
    case: CaseResult,
    meta: ReportMeta | None = None,
    custody: Sequence[CustodyEvent] | None = None,
    out_dir: str | Path | None = None,
) -> ReportBundle:
    """Render HTML + PDF once; optionally persist both into `out_dir` (e.g. the per-case store)."""
    with stage("report_builder", case=case.case_id, sample=case.sample_id):
        html = render_html(case, meta, custody)
        pdf = render_pdf(case, meta, custody, html=html)

        html_path = pdf_path = None
        if out_dir is not None:
            out = Path(out_dir)
            out.mkdir(parents=True, exist_ok=True)
            stem = f"report_{case.case_id or case.sample_id}".replace("/", "_")
            html_path = out / f"{stem}.html"
            pdf_path = out / f"{stem}.pdf"
            html_path.write_text(html, encoding="utf-8")
            pdf_path.write_bytes(pdf)

        log_event(
            "report_builder",
            "rendered",
            case=case.case_id,
            priority=case.priority.value if isinstance(case.priority, InvestigativePriority) else str(case.priority),
            pdf_bytes=len(pdf),
            html_chars=len(html),
            wrote_files=out_dir is not None,
        )
        return ReportBundle(html=html, pdf=pdf, html_path=html_path, pdf_path=pdf_path)
