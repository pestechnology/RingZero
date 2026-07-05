"""Evidence-package builder tests — the honesty gate for the ⑤ report stage.

The rendered artefact is the thing a court sees, so these tests are strict about wording:
  * a real PDF is produced (starts with %PDF);
  * the headline is an "Investigative priority" band, never a "verdict"/"guilty";
  * a dormant / low-coverage sample renders INCONCLUSIVE and is never called safe;
  * hash reconciliation says "asserted-vs-ingest integrity: consistent", never
    "chain-of-custody: verified";
  * the two-part BSA 2023 §63 worksheet is pre-filled but UNSIGNED (Part A + Part B);
  * the repealed predecessor provision (the "65B" token / "§65" family) never appears.

Text assertions run against the HTML (the exact content WeasyPrint renders): PDF content
streams are Flate-compressed, so substring checks on PDF bytes are unreliable by design —
we check %PDF + non-empty on the bytes and the wording on the HTML source of those bytes.
"""
from __future__ import annotations

from pathlib import Path

from app.report.builder import (
    BENCHMARK_CI_NOTE,
    INTEGRITY_CONSISTENT,
    DeviceIdentity,
    ExaminerInfo,
    ReportMeta,
    build_report,
    render_html,
    render_pdf,
)
from app.schemas import (
    IOC,
    Beacon,
    Binding,
    C2Candidate,
    CaseResult,
    CorrelationClass,
    Coverage,
    CustodyEvent,
    Endpoint,
    EvidenceLine,
    Flow,
    InvestigativePriority,
    MitreTechnique,
    NetworkResult,
    Permission,
    ScoreResult,
    SignalHit,
    SigningCert,
    StaticResult,
)


# ---------------------------------------------------------------- fixtures --
def _rich_case() -> tuple[CaseResult, ReportMeta, list[CustodyEvent]]:
    """A CRITICAL hero-shaped case that exercises every section of the template."""
    ingest_sha = "9f2c0a11bd44e7aa77c0ffaa1200aa9911223344556677889900aabbccddeeff"
    static = StaticResult(
        package="com.rupeequick.loan", app_label="RupeeQuick", version_name="1.4", version_code=14,
        md5="d41d8cd98f00b204e9800998ecf8427e",
        sha1="da39a3ee5e6b4b0d3255bfef95601890afd80709", sha256=ingest_sha,
        cert=SigningCert(subject="CN=RupeeQuick", sha256="aabbccddeeff00112233445566778899", is_self_signed=True),
        permissions=[Permission(name="android.permission.READ_SMS", severity="HIGH", category="sms")],
        dangerous_combos=["READ_SMS + INTERNET + READ_CONTACTS"],
        iocs=[
            IOC(type="domain", value="cdn.decoy-loans.top", provenance="dex:com/x/Api"),
            IOC(type="telegram_token", value="1234:AA_redacted", provenance="asset:cfg", decoded_from="base64"),
        ],
        packer_score=40, static_extraction_yield=2, native_abis=["arm64-v8a"], must_run_dynamically=True,
        notes=["decoy URL never used at runtime"],
    )
    network = NetworkResult(
        dns=[{"qname": "api.telegram.org", "answers": ["149.154.167.220"]}],
        http=[{"host": "api.telegram.org", "uri": "/botXXX/sendDocument", "method": "POST", "user_agent": "okhttp/4"}],
        flows=[Flow(src_ip="10.0.2.15", dst_ip="45.147.230.10", dst_port=443, packets=9, bytes_out=9000, had_dns=False)],
        beacons=[Beacon(dst_ip="45.147.230.10", dst_port=443, count=3, interval_mean_s=30.0,
                        jitter=0.02, regular=True, periodicity_inconclusive=True)],
    )
    crit = C2Candidate(
        endpoint=Endpoint(key="45.147.230.10", ip="45.147.230.10",
                          correlation_class=CorrelationClass.DYNAMIC_ONLY, asn=99999, asn_org="BadHost",
                          country="RU", inconsistency="hardcoded decoy never used; runtime went to 45.147.230.10"),
        priority=InvestigativePriority.CRITICAL, score=92.0,
        lines_fired=[EvidenceLine.DESTINATION, EvidenceLine.PAYLOAD, EvidenceLine.BEHAVIOUR],
        signals=[
            SignalHit(name="suspicious_destination", line=EvidenceLine.DESTINATION, weight=34,
                      contribution=34, evidence="direct-IP with no DNS"),
            SignalHit(name="pii_exfil", line=EvidenceLine.PAYLOAD, weight=34, contribution=34,
                      evidence="POST contacts+SMS+imei"),
            SignalHit(name="on_device_harvest", line=EvidenceLine.BEHAVIOUR, weight=24, contribution=24,
                      capped=True, evidence="content-provider harvest"),
        ],
        binding=Binding.AUTHORITATIVE, recovered_endpoint="45.147.230.10", why=["direct-IP no DNS"],
    )
    score = ScoreResult(
        overall_priority=InvestigativePriority.CRITICAL, candidates=[crit],
        coverage=Coverage(adequate=True, activities_exercised=4, sensitive_apis_reached=5, note="adequate"),
        mitre=[MitreTechnique(id="T1636.003", name="Contacts", tactic="Collection",
                              evidence=["ContentResolver.query contacts"])],
        degradations=[],
    )
    case = CaseResult(
        case_id="CID-2026-0007", sample_id="sha256:hero_rupeequick", package="com.rupeequick.loan",
        priority=InvestigativePriority.CRITICAL,
        plain_english="The app read contacts and SMS and sent them to a bad-ASN server reached by raw IP.",
        static=static, network=network, score=score, behavior_present=True,
        generated_at="2026-07-03T02:00:00Z",
    )
    custody = [
        CustodyEvent(seq=1, ts="2026-07-03T01:59:00Z", actor="officer_a", action="acquired",
                     detail="ingest", prev_hash="", event_hash="abc123def456aa00"),
        CustodyEvent(seq=2, ts="2026-07-03T02:00:00Z", actor="examiner_b", action="report_generated",
                     detail="pdf", prev_hash="abc123def456aa00", event_hash="ff9988776655bb00"),
    ]
    meta = ReportMeta(
        examiner=ExaminerInfo(name="Insp. R. Rao", designation="CCITR examiner"),
        person_in_charge="", lawful_authority="FIR 123/2026",
        acquisition_method="physical seizure — logical extraction",
        # operator-asserted equals ingest (different case) => reconciliation must read "consistent"
        asserted_sha256=ingest_sha.upper(),
        device=DeviceIdentity(make_model="Samsung SM-A032F", identifier="35xxxx", description="seized handset"),
    )
    return case, meta, custody


def _dormant_case() -> CaseResult:
    """A low-coverage, no-finding run — must render INCONCLUSIVE, never safe."""
    return CaseResult(
        case_id="CID-2026-0008", sample_id="sha256:dormant",
        priority=InvestigativePriority.INCONCLUSIVE,
        score=ScoreResult(
            overall_priority=InvestigativePriority.INCONCLUSIVE, candidates=[],
            coverage=Coverage(adequate=False, activities_exercised=0, sensitive_apis_reached=0,
                              note="low coverage — run did not exercise the app"),
        ),
        behavior_present=True, generated_at="2026-07-03T02:00:00Z",
    )


# ------------------------------------------------------------------- tests --
def test_render_produces_a_real_pdf():
    case, meta, custody = _rich_case()
    pdf = render_pdf(case, meta, custody)
    assert pdf.startswith(b"%PDF"), "must be a real PDF"
    assert len(pdf) > 2000, "PDF should be non-trivial"


def test_headline_is_investigative_priority_never_a_verdict():
    case, meta, custody = _rich_case()
    html = render_html(case, meta, custody)
    assert "Investigative priority" in html
    assert case.priority.value in html                       # the band label renders
    # honesty invariant: the artefact must never use verdict/guilt language
    low = html.lower()
    assert "verdict" not in low
    assert "guilty" not in low
    assert "guilt" not in low


def test_two_part_unsigned_bsa63_worksheet_present():
    case, meta, custody = _rich_case()
    html = render_html(case, meta, custody)
    assert "Part A" in html and "Part B" in html
    assert "person in charge" in html.lower()
    assert "expert" in html.lower()
    assert "NOT VALID UNTIL SIGNED" in html
    assert "§63" in html                                     # operative provision is cited


def test_repealed_provision_never_referenced():
    # The "65B" lint token must be absent; and no reference to the repealed §65 family at all.
    case, meta, custody = _rich_case()
    html = render_html(case, meta, custody)
    assert "65B" not in html
    assert "§65" not in html
    assert "65b" not in html.lower()


def test_integrity_reconciliation_wording_is_locked():
    case, meta, custody = _rich_case()
    html = render_html(case, meta, custody)
    assert INTEGRITY_CONSISTENT in html
    assert INTEGRITY_CONSISTENT == "asserted-vs-ingest integrity: consistent"
    # must NOT overclaim a verified physical chain of custody
    assert "chain-of-custody: verified" not in html
    assert "chain of custody: verified" not in html.lower()


def test_dormant_run_is_inconclusive_never_called_safe():
    html = render_html(_dormant_case())
    assert "INCONCLUSIVE" in html
    assert "Investigative priority" in html
    # the dormancy safeguard must be spelled out and the sample must not be called clean/benign-safe
    assert "Absence" in html and "benign" in html
    low = html.lower()
    assert "clean" not in low                                # never label a sample "clean"
    assert "verdict" not in low


def test_benchmark_is_a_ci_not_an_error_rate():
    case, meta, custody = _rich_case()
    html = render_html(case, meta, custody)
    assert "confidence interval" in html
    assert "not a validated tool error rate" in html
    assert "confidence interval" in BENCHMARK_CI_NOTE        # constant is the single source of truth


def test_findings_show_why_breakdown_and_signals():
    case, meta, custody = _rich_case()
    html = render_html(case, meta, custody)
    # per-signal breakdown + correlation class + authoritative binding are all surfaced
    assert "suspicious_destination" in html and "pii_exfil" in html
    assert "DYNAMIC_ONLY" in html
    assert "authoritative" in html
    # MITRE technique renders
    assert "T1636.003" in html


def test_minimal_caseresult_renders_and_surfaces_gaps():
    # Sparse input (no static/network/score) must still render — StrictUndefined-safe — and
    # honestly surface custody GAPs rather than fabricate values.
    case = CaseResult(case_id="C-MIN", sample_id="s-min")
    html = render_html(case)
    pdf = render_pdf(case, html=html)
    assert pdf.startswith(b"%PDF")
    assert "INCONCLUSIVE" in html                            # default priority
    assert "GAP" in html                                     # missing acquisition/authority surfaced
    assert "65B" not in html and "verdict" not in html.lower()


def test_build_report_writes_html_and_pdf(tmp_path: Path):
    case, meta, custody = _rich_case()
    bundle = build_report(case, meta, custody, out_dir=tmp_path)
    assert bundle.html_path and bundle.html_path.exists()
    assert bundle.pdf_path and bundle.pdf_path.exists()
    assert bundle.pdf_path.read_bytes().startswith(b"%PDF")
    assert "Investigative priority" in bundle.html_path.read_text(encoding="utf-8")


def test_builder_uses_no_ai():
    # The report stage must remain pure/deterministic — a hallucinated §63 field is a liability.
    import app.report.builder as m

    src = Path(m.__file__).read_text()
    for forbidden in ("import openai", "from openai", "chat.completions", "app.ai",
                      "bifrost_base_url", "get_settings("):
        assert forbidden not in src, f"the report builder must not call AI/model code — found {forbidden!r}"
