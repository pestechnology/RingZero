"""Static analysis engine — androguard wrapper producing a schema-valid `StaticResult`.

This is deterministic triage input for a human examiner, never a verdict on the app. It extracts
package/signing/permission/component/native/obfuscation facts and hands text blobs to the (separate)
IOC extractor. The score/decision lives downstream in `c2_scorer.py`; nothing here labels a sample.

INVARIANTS (enforced by tests + honesty lints):
  * NO LLM / AI here — pure parsing + rule tables → reproducible + explainable.
  * ALWAYS emit a schema-valid `StaticResult`, even on a parse crash/hang. androguard parses
    100%-attacker-controlled bytes in the host worker (not the detonation VM), so a crash is a
    first-class `static_parse_failed` degradation = "inconclusive — possibly anti-analysis; route
    to dynamic", NEVER "benign". (Unlike detect-then-exit it is NOT scored as affirmative malice.)
  * Near-zero `static_extraction_yield` ⇒ "heavily obfuscated — rely on dynamic recovery"; an empty
    static side must NOT inflate dynamic-only scoring (that guard lives in the scorer; here we only
    report the yield honestly).
  * Importing this module never touches androguard or an APK — the pure helpers below are unit-tested
    with synthetic inputs; the androguard call is guarded/lazy (real APK arrives in the integration
    phase). No live emulator, no network.
  * Static Telegram-token recovery is a demo-app convenience, not a robust path — packers encrypt
    tokens first. It is surfaced as a lead, corroborated at runtime, never claimed as "more robust".
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from app.pipeline import binutils, deobfuscate, dex_deep, signatures, yara_engine
from app.schemas import IOC, Component, Permission, Severity, SigningCert, StaticResult
from app.tracing import log_event, stage

if TYPE_CHECKING:  # androguard is imported lazily inside analyze_apk (never at import time)
    from androguard.core.apk import APK

# =============================================================== tables =====
_DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DEFAULT_SANDBOX_ABI = "arm64-v8a"          # the analysis emulator image ABI (arm64 only)
VALID_ABIS = ("armeabi", "armeabi-v7a", "arm64-v8a", "x86", "x86_64", "mips", "mips64", "riscv64")
PACKER_FLAG_THRESHOLD = 50                 # packer_score at/above this => must_run_dynamically

_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3}
_SEV_ALIASES = {"MED": Severity.MEDIUM, "MEDIUM": Severity.MEDIUM, "CRIT": Severity.CRITICAL,
                "CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "LOW": Severity.LOW}

# IOC types that are NOT, on their own, an actionable plaintext lead (a raw container, not a target).
_NOISE_IOC_TYPES = {"base64"}

# Packer / protector native-lib + staged-asset signatures (substring match, lower-cased).
# sa2.0: now maintained in a DATA FILE (app/data/packer_signatures.json) so an analyst can add a
# packer without touching engine code. Loaded at import (androguard-free); an empty table if the
# file is missing. Signature-recognition = an obfuscation hint, never a verdict. (The npdcc /
# np-protect / medusa / appguard / dumecc names from the dynamic-engine branch now live in the JSON.)
PACKER_SIGNATURES: dict[str, str] = signatures.load_packer_signatures()

# sa2.0 obfuscation-scoring knobs (additive on top of assess_packer's base, capped at 100).
_ENTROPY_SCAN_MAX_BYTES = 12 * 1024 * 1024   # per-file cap when measuring entropy (defensive)
_ASSET_STRING_SCAN_MAX_BYTES = 4 * 1024 * 1024
_NATIVE_STRING_MIN_LEN = 5

# Formats that are LEGITIMATELY high-entropy (compressed/media/native) — never flagged as an encrypted
# payload on entropy alone (they are supposed to look random). Checked against the blob's first bytes.
_KNOWN_HIENTROPY_MAGIC: tuple[bytes, ...] = (
    b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"RIFF", b"PK\x03\x04", b"\x1f\x8b",   # png/jpg/gif/webp/zip/gzip
    b"OggS", b"ID3", b"\xff\xfb", b"fLaC", b"ftyp", b"\x00\x00\x00", b"BZh",     # ogg/mp3/flac/mp4/bzip2
    b"\xfd7zXZ", b"7z\xbc\xaf", b"\x7fELF", b"dex\n", b"\x00asm",                # xz/7z/elf/dex/wasm
)
_ENC_ASSET_MIN_SIZE = 16 * 1024            # ignore small assets (keys/tokens are handled by the IOC path)
_ENC_ASSET_ENTROPY = 7.2                   # bits/byte over a large blob ⇒ encrypted/compressed stage-2

# Manifest intent-filter actions that flag an auto-start / interception capability on a receiver.
_DANGEROUS_ACTIONS: dict[str, str] = {
    "android.intent.action.BOOT_COMPLETED": "auto-start on boot (persistence)",
    "android.provider.Telephony.SMS_RECEIVED": "SMS intercept (reads incoming SMS)",
    "android.provider.Telephony.WAP_PUSH_RECEIVED": "WAP-push intercept",
    "android.intent.action.NEW_OUTGOING_CALL": "outgoing-call intercept",
    "android.intent.action.QUICKBOOT_POWERON": "auto-start on boot (persistence)",
}

# Dalvik/reflection markers -> human label for the dynamic-code-loading signal list.
_DYNLOAD_MARKERS: dict[str, str] = {
    "dalvik.system.dexclassloader": "DexClassLoader (loads code at runtime)",
    "ldalvik/system/dexclassloader": "DexClassLoader (loads code at runtime)",
    "inmemorydexclassloader": "InMemoryDexClassLoader (in-memory code load)",
    "dalvik.system.dexfile": "DexFile (raw dex open)",
    "opendexfile": "DexFile.openDexFile (raw dex open)",
    "java.lang.reflect.method": "reflection (Method.invoke)",
    "ljava/lang/reflect/method": "reflection (Method.invoke)",
    "java.lang.class": "reflection (Class.forName)",
    "getdeclaredmethod": "reflection (getDeclaredMethod)",
    "setaccessible": "reflection (setAccessible — access tampering)",
    "getclassloader": "custom ClassLoader lookup",
}


def _load_permission_table() -> dict[str, dict[str, str]]:
    """Load the curated permission table; import must never fail if the file is missing/corrupt."""
    try:
        raw = json.loads((_DATA_DIR / "permission_severity.json").read_text(encoding="utf-8"))
        table = raw.get("permissions", raw)
        return {k: v for k, v in table.items() if isinstance(v, dict)}
    except Exception:  # noqa: BLE001 — a bad data file must not break the worker
        return {}


PERMISSION_TABLE: dict[str, dict[str, str]] = _load_permission_table()


# ================================================= pure helpers (unit-tested) ===
def _short_perm_name(name: str) -> str:
    return name.rsplit(".", 1)[-1].strip().upper()


def _coerce_severity(value: object) -> Severity:
    return _SEV_ALIASES.get(str(value).strip().upper(), Severity.LOW)


def join_permissions(names: Iterable[str], table: dict[str, dict[str, str]] | None = None) -> list[Permission]:
    """Join requested permission names to the curated severity/category table.

    Unknown / third-party permissions default to LOW / 'other'. Result is sorted most-severe first
    so a report surfaces the malware-defining permissions before commodity ones.
    """
    tbl = PERMISSION_TABLE if table is None else table
    out: list[Permission] = []
    for raw in names:
        entry = tbl.get(_short_perm_name(raw))
        if entry:
            out.append(Permission(name=raw, severity=_coerce_severity(entry.get("severity")),
                                   category=entry.get("category", "other")))
        else:
            out.append(Permission(name=raw, severity=Severity.LOW, category="other"))
    return sorted(out, key=lambda p: (_SEV_ORDER[p.severity], p.name))


def detect_dangerous_combos(perms: Iterable[str]) -> list[str]:
    """Flag the malware-defining permission combinations/capabilities.

    `perms` is any iterable of permission names (full or short); normalised to short upper-case here so
    it can be fed the union of uses-permissions and component `android:permission` guards.
    """
    have = {_short_perm_name(p) for p in perms}
    combos: list[str] = []
    sms_read = have & {"READ_SMS", "RECEIVE_SMS", "RECEIVE_MMS", "RECEIVE_WAP_PUSH"}
    if sms_read and (have & {"SEND_SMS", "WRITE_SMS"}):
        combos.append("SMS read+send (intercept & relay OTPs)")
    if "BIND_ACCESSIBILITY_SERVICE" in have:
        combos.append("BIND_ACCESSIBILITY_SERVICE (screen scraping + gesture injection)")
    if "SYSTEM_ALERT_WINDOW" in have:
        combos.append("SYSTEM_ALERT_WINDOW (overlay / tapjacking)")
    if "BIND_DEVICE_ADMIN" in have:
        combos.append("BIND_DEVICE_ADMIN (lock/wipe, resists uninstall)")
    return combos


def native_abis_from_files(files: Iterable[str]) -> list[str]:
    """Extract the set of native ABIs from `lib/<abi>/...` paths (sorted, de-duplicated)."""
    found: set[str] = set()
    for f in files:
        parts = f.replace("\\", "/").split("/")
        if len(parts) >= 2 and parts[0] == "lib" and parts[1] in VALID_ABIS:
            found.add(parts[1])
    return sorted(found)


def abi_supported_for(native_abis: Iterable[str], sandbox_abi: str = DEFAULT_SANDBOX_ABI) -> bool | None:
    """Pre-flight ABI gate.

    None  -> no native libs (nothing to run natively; not a coverage concern).
    True  -> the sandbox ABI is present, so native code can execute in the emulator.
    False -> native payload ships only for other ABIs (e.g. armeabi-v7a/x86 on an arm64 sandbox) ⇒
             `native_abi_unsupported`: the sample may not fully detonate. Absence of behaviour is
             then a coverage gap, NOT evidence the sample is safe.
    """
    abis = list(native_abis)
    if not abis:
        return None
    return sandbox_abi in abis


def detect_dynamic_load_signals(strings: Iterable[str]) -> list[str]:
    """Scan dex/string material for runtime-code-loading + reflection markers (ordered, de-duplicated)."""
    blob = "\n".join(s for s in strings if s).lower()
    out: list[str] = []
    for marker, label in _DYNLOAD_MARKERS.items():
        if marker in blob and label not in out:
            out.append(label)
    return out


def assess_packer(files: Iterable[str], dynamic_load_signals: Iterable[str]) -> tuple[int, list[str]]:
    """Heuristic obfuscation/packer score (0..100) + recognised packer names.

    Signals: recognised packer native-lib/asset signatures (strong), a secondary executable payload
    staged in `assets/` (a classic packing tell), and corroborating runtime-code-loading capability.
    A high score means "static IOCs are likely encrypted — rely on dynamic recovery", never a verdict.
    """
    file_list = list(files)
    hay = [f.lower() for f in file_list]
    score = 0
    names: list[str] = []
    for sig, packer in PACKER_SIGNATURES.items():
        if any(sig in h for h in hay):
            if packer not in names:
                names.append(packer)
            score += 60
    # secondary dex/jar/apk staged inside assets/ (payload hidden for a runtime loader)
    if any(h.startswith("assets/") and h.endswith((".dex", ".jar", ".apk")) for h in hay):
        score += 25
    # runtime code-loading capability corroborates staging/packing
    score += min(30, 15 * len(list(dynamic_load_signals)))
    return min(100, score), names


def _shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte (0..8). ~8.0 = random/encrypted, low = structured/text."""
    if not data:
        return 0.0
    from math import log2
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * log2(c / n) for c in counts if c)


def _is_obfuscated_path(name: str) -> bool:
    """A deliberately-hidden path: non-ASCII segment (e.g. Arabic-script dirs) or absurdly deep nesting."""
    return any(ord(ch) > 0x7F for ch in name) or name.count("/") > 8


def detect_encrypted_payloads(apk: Any, files: Iterable[str]) -> list[str]:
    """Find large, high-entropy blobs staged in `assets/` or `res/raw/` that are NOT a recognised media/
    archive format — the classic 'encrypted stage-2 for a runtime unpacker' pattern (this is what our
    extension-only check missed on the packed e-Challan dropper: a 4 MB extensionless blob behind an
    obfuscated Unicode path). Each hit is a strong 'must unpack (Ghidra/dynamic memory-dump)' lead,
    never a verdict. Byte-reading is best-effort; any failure is skipped, never raised."""
    out: list[str] = []
    for name in files:
        low = name.lower()
        if not (low.startswith("assets/") or low.startswith("res/raw/")):
            continue
        data = _safe(lambda n=name: apk.get_file(n), b"")
        if not data or len(data) < _ENC_ASSET_MIN_SIZE:
            continue
        if any(data[:8].startswith(m) or m in data[:16] for m in _KNOWN_HIENTROPY_MAGIC):
            continue  # legitimately-compressed/media asset — not a hidden-payload signal
        sample = data[:65536]
        ent = _shannon_entropy(sample)
        if ent >= _ENC_ASSET_ENTROPY:
            tag = "  (obfuscated path)" if _is_obfuscated_path(name) else ""
            disp = name if len(name) <= 80 else f"{name[:48]}…[{name.count('/')} path-segments]…{name[-16:]}"
            out.append(f"{disp}  {len(data)}B  entropy={ent:.2f}{tag}")
    return out


def needs_dynamic(packer_score: int, dynamic_load_signals: Iterable[str],
                  extraction_yield: int, has_code: bool) -> bool:
    """True when the app is packed / loads-at-runtime / statically blind — dynamic run is required."""
    if packer_score >= PACKER_FLAG_THRESHOLD:
        return True
    if list(dynamic_load_signals):
        return True
    return bool(has_code and extraction_yield == 0)


def compute_extraction_yield(iocs: Iterable[IOC]) -> int:
    """Count of usable, actionable static IOCs (a raw undecoded base64 blob is not yet a lead).

    Near-zero ⇒ heavily obfuscated/encrypted: report honestly and rely on dynamic recovery. An empty
    static side must not be allowed to inflate a dynamic-only score (guarded downstream in the scorer).
    """
    return sum(1 for i in iocs if i.type not in _NOISE_IOC_TYPES)


def _extract_cn(name: str) -> str:
    """Pull the Common Name out of an RFC4514 ('CN=..') or asn1crypto human_friendly ('Common Name: ..')."""
    m = re.search(r"(?:^|[,;])\s*(?:cn|common\s*name)\s*[=:]\s*([^,;]+)", name or "", re.IGNORECASE)
    return m.group(1).strip() if m else ""


def build_signing_cert(*, subject: str, issuer: str, serial: str = "", pubkey_der: bytes = b"",
                       scheme: str = "") -> SigningCert:
    """Build a `SigningCert` from already-extracted primitives (pure — no crypto object needed).

    is_debug   := Common Name is exactly "Android Debug" (the AOSP debug key — a repackaged/side-loaded
                  build signal, informational not damning).
    is_self_signed := subject == issuer. Informational ONLY: every Android app is self-signed, so this
                  is never a maliciousness signal (it exists for the family-pivot narrative).
    sha256     := fingerprint of the public-key DER (the family-pivot key), empty if unavailable.
    """
    subject = (subject or "").strip()
    issuer = (issuer or "").strip()
    cn = _extract_cn(subject)
    return SigningCert(
        subject=subject,
        issuer=issuer,
        serial=str(serial or ""),
        sha256=hashlib.sha256(pubkey_der).hexdigest() if pubkey_der else "",
        scheme=scheme,
        is_debug=cn.strip().lower() == "android debug",
        is_self_signed=bool(subject) and subject == issuer,
    )


def component_risk_notes(components: Iterable[Component]) -> list[str]:
    """Human notes for exported receivers wired to auto-start / SMS-interception intent filters."""
    notes: list[str] = []
    for c in components:
        for action in c.intent_filters:
            label = _DANGEROUS_ACTIONS.get(action)
            if not label:
                continue
            reach = "exported" if c.exported else "internal"
            note = f"{c.kind} '{c.name}' listens for {action.rsplit('.', 1)[-1]} — {label} [{reach}]"
            if note not in notes:
                notes.append(note)
    return notes


def summarize_file_tree(files: Iterable[str]) -> str:
    """One-line package-contents summary (StaticResult has no file_tree field, so this rides in notes)."""
    file_list = list(files)
    dex = sum(1 for f in file_list if f.endswith(".dex"))
    assets = sum(1 for f in file_list if f.startswith("assets/"))
    native = sum(1 for f in file_list if f.startswith("lib/") and f.endswith(".so"))
    abis = native_abis_from_files(file_list)
    abi_str = ", ".join(abis) if abis else "none"
    return (f"package contents: {len(file_list)} files ({dex} dex, {assets} assets, "
            f"{native} native .so); native ABIs: {abi_str}")


# ============================================== androguard orchestration (real APK) ===
def analyze_apk(apk_path: str | Path, *, sandbox_abi: str = DEFAULT_SANDBOX_ABI,
                ioc_extractor: Callable[[str, str], list[IOC]] | None = None) -> StaticResult:
    """Parse an APK into a `StaticResult`. Always returns a schema-valid result.

    androguard is imported lazily so importing this module never requires it or an APK. A parse
    crash/hang becomes a `static_parse_failed` degradation ("inconclusive — possibly anti-analysis;
    route to dynamic"), never a silent success. `ioc_extractor(text, provenance) -> list[IOC]` is the
    injectable seam to the separate IOC module; when unavailable, IOC extraction is deferred (reported),
    not faked.
    """
    apk_path = Path(apk_path)
    with stage("static_engine", sample=apk_path.name):
        result = StaticResult()
        try:
            result.md5, result.sha1, result.sha256 = _file_hashes(apk_path)
        except Exception as exc:  # noqa: BLE001 — hashing failure must not wedge the stage
            result.notes.append(f"hash computation failed: {exc!r}")

        try:
            apk = _load_apk(apk_path)
        except Exception as exc:  # noqa: BLE001 — hostile-input parse failure is first-class, not fatal
            result.notes.append(
                "static_parse_failed: androguard could not parse the APK "
                f"({exc!r}) — inconclusive, possibly anti-analysis or corruption; route to dynamic."
            )
            result.must_run_dynamically = True
            log_event("static_engine", "parse_failed", error=repr(exc))
            return result

        _fill_metadata(result, apk)
        _fill_cert(result, apk)
        files = _safe(lambda: list(apk.get_files()), [])
        result.native_abis = native_abis_from_files(files)
        result.abi_supported = abi_supported_for(result.native_abis, sandbox_abi)

        perm_names = _safe(lambda: list(apk.get_permissions()), [])
        guard_perms = _fill_components(result, apk)   # also returns component permission guards
        result.permissions = join_permissions(perm_names)
        result.dangerous_combos = detect_dangerous_combos(list(perm_names) + guard_perms)

        strings, class_names = _gather_dex_strings_and_classes(apk)  # single parse per DEX (sa2.0)
        result.dynamic_load_signals = detect_dynamic_load_signals(strings)

        # --- sa2.0: native-library string harvest (feeds IOCs + evasion + capabilities) ---
        native = _analyze_native_libs(apk, files, ioc_extractor)
        combined = strings + native["strings"]

        # --- sa2.0: deeper DEX+native capability detection (data-driven signatures) ---
        result.suspicious_apis = dex_deep.detect_suspicious_apis(combined)

        # --- IOC extraction: manifest + text assets + dex (existing) + native + binary assets + deobfuscation ---
        iocs = _run_ioc_extraction(apk, files, strings, ioc_extractor)
        iocs += native["iocs"]
        iocs += _scan_binary_assets(apk, files, ioc_extractor)
        iocs += _deobfuscation_pass(strings, native["strings"])
        result.iocs = _dedupe_iocs(iocs)
        result.static_extraction_yield = compute_extraction_yield(result.iocs)

        # --- sa2.0: entropy + YARA + combined obfuscation scoring ---
        entropy_max, entropy_notes = _measure_entropy(apk, files, native["so_bytes"])
        result.entropy = round(entropy_max, 2) if entropy_max else None
        result.yara_hits = _yara_scan(apk, files, native["so_bytes"])
        obf_ratio, obf_notes = dex_deep.obfuscation_notes(class_names)
        base_score, packer_names = assess_packer(files, result.dynamic_load_signals)
        result.packer_score, result.packer_names = _score_obfuscation(
            base_score, packer_names, result.yara_hits, entropy_max, obf_ratio)

        # --- (from the dynamic-engine branch) flag large high-entropy staged blobs — an encrypted
        # stage-2 for a runtime unpacker (e.g. the packed e-Challan dropper's ~4 MB extensionless
        # payload behind an obfuscated Unicode path). If found, the score must reflect "must unpack". ---
        result.encrypted_payloads = detect_encrypted_payloads(apk, files)
        if result.encrypted_payloads:
            result.packer_score = min(100, max(result.packer_score, 60))

        # --- sa2.0: anti-analysis / evasion (dex + native strings + YARA clusters) ---
        result.anti_analysis = _dedupe_str(
            dex_deep.detect_evasion(combined) + native["evasion"] + _yara_evasion(result.yara_hits))

        has_code = any(f.endswith(".dex") for f in files) or _safe(lambda: bool(list(apk.get_all_dex())), False)
        result.must_run_dynamically = needs_dynamic(
            result.packer_score, result.dynamic_load_signals, result.static_extraction_yield, has_code)
        _add_honesty_notes(result, files, sandbox_abi)
        result.notes.extend(entropy_notes + obf_notes + native["notes"])
        if result.anti_analysis:
            more = f" (+{len(result.anti_analysis) - 3} more)" if len(result.anti_analysis) > 3 else ""
            result.notes.append(
                "anti-analysis indicators present: " + "; ".join(result.anti_analysis[:3]) + more +
                " — evasion-consistent (ATT&CK T1633), NOT automatic malice (banking/DRM/anti-cheat "
                "legitimately harden); corroborate at runtime.")

        log_event("static_engine", "analysed", package=result.package,
                  perms=len(result.permissions), iocs=len(result.iocs),
                  yield_=result.static_extraction_yield, packer=result.packer_score,
                  suspicious_apis=len(result.suspicious_apis), anti_analysis=len(result.anti_analysis),
                  yara=len(result.yara_hits), entropy=result.entropy,
                  must_run_dynamically=result.must_run_dynamically)
        return result


def _load_apk(apk_path: Path) -> APK:
    from androguard.core.apk import APK  # lazy — keeps module import androguard-free
    return APK(str(apk_path))


def _safe(fn: Callable[[], Any], default: Any) -> Any:
    """Run an androguard accessor, swallowing hostile-input failures into a default (never wedge)."""
    try:
        return fn()
    except Exception:  # noqa: BLE001
        return default


def _file_hashes(path: Path) -> tuple[str, str, str]:
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()  # noqa: S324 — file identity, not security
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest()


def _to_int(value: object) -> int | None:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None


def _fill_metadata(result: StaticResult, apk: APK) -> None:
    result.package = _safe(apk.get_package, "") or ""
    result.app_label = _safe(apk.get_app_name, None) or None
    result.version_name = _safe(apk.get_androidversion_name, None) or None
    result.version_code = _to_int(_safe(apk.get_androidversion_code, None))
    result.min_sdk = _to_int(_safe(apk.get_min_sdk_version, None))
    result.target_sdk = _to_int(_safe(apk.get_target_sdk_version, None))


def _fill_cert(result: StaticResult, apk: APK) -> None:
    certs = _safe(lambda: list(apk.get_certificates()), [])
    if not certs:
        result.notes.append("no v1/v2/v3 signing certificate recovered")
        return
    cert = certs[0]
    scheme = "v3" if _safe(apk.is_signed_v3, False) else "v2" if _safe(apk.is_signed_v2, False) \
        else "v1" if _safe(apk.is_signed_v1, False) else ""
    subject = _safe(lambda: cert.subject.human_friendly, "") or ""
    issuer = _safe(lambda: cert.issuer.human_friendly, "") or ""
    serial = _safe(lambda: str(cert.serial_number), "") or ""
    pubkey_der = _safe(lambda: cert.public_key.dump(), b"") or b""
    result.cert = build_signing_cert(subject=subject, issuer=issuer, serial=serial,
                                     pubkey_der=pubkey_der, scheme=scheme)


def _fill_components(result: StaticResult, apk: APK) -> list[str]:
    """Populate components (exported/guards/intent-filters) and return the set of permission guards."""
    guard_perms: list[str] = []
    kinds = (("activity", apk.get_activities), ("service", apk.get_services),
             ("receiver", apk.get_receivers), ("provider", apk.get_providers))
    for kind, getter in kinds:
        for name in _safe(lambda getter=getter: list(getter()), []):
            exported = _component_exported(apk, kind, name)
            perm = _safe(lambda kind=kind, name=name: apk.get_attribute_value(kind, "permission", name=name),
                         None) or None
            if perm:
                guard_perms.append(perm)
            actions = _safe(lambda kind=kind, name=name: _intent_actions(apk, kind, name), [])
            result.components.append(Component(kind=kind, name=name, exported=exported,
                                               permission=perm, intent_filters=actions))
    result.notes.extend(component_risk_notes(result.components))
    return guard_perms


def _component_exported(apk: APK, kind: str, name: str) -> bool:
    raw = _safe(lambda: apk.get_attribute_value(kind, "exported", name=name), None)
    if raw is not None and str(raw) != "":
        return str(raw).lower() == "true"
    # No explicit flag: a component with any intent-filter is implicitly exported.
    return bool(_safe(lambda: _intent_actions(apk, kind, name), []))


def _intent_actions(apk: APK, kind: str, name: str) -> list[str]:
    filt = apk.get_intent_filters(kind, name) or {}
    actions = filt.get("action", []) if isinstance(filt, dict) else []
    return list(actions)


# text-ish asset/resource extensions worth scanning for IOCs
_TEXT_EXTS = (".json", ".xml", ".txt", ".js", ".html", ".htm", ".properties", ".csv", ".cfg", ".ini")


def _run_ioc_extraction(apk: APK, files: list[str], strings: list[str],
                        extractor: Callable[[str, str], list[IOC]] | None) -> list[IOC]:
    """Feed manifest + text assets + dex strings to the IOC extractor. Deferred (not faked) if absent."""
    extract = extractor or _default_ioc_extractor()
    if extract is None:
        return []
    iocs: list[IOC] = []

    manifest = _safe(lambda: _manifest_text(apk), "")
    if manifest:
        iocs += _safe(lambda: list(extract(manifest, "manifest")), [])
    for name in files:
        if name.startswith("assets/") or name.startswith("res/raw/") or name.endswith(_TEXT_EXTS):
            data = _safe(lambda name=name: apk.get_file(name), b"")
            if data:
                text = data.decode("utf-8", "ignore") if isinstance(data, bytes) else str(data)
                iocs += _safe(lambda text=text, name=name: list(extract(text, f"asset:{name}")), [])
    if strings:
        iocs += _safe(lambda: list(extract("\n".join(strings), "dex")), [])
    return iocs


def _default_ioc_extractor() -> Callable[[str, str], list[IOC]] | None:
    """Resolve the sibling IOC module lazily; return None (deferred) rather than fail if it is absent."""
    try:
        from app.pipeline.ioc_extractor import extract_from  # (text, provenance) -> list[IOC]
        return extract_from
    except Exception:  # noqa: BLE001 — module not present yet: extraction is deferred, reported honestly
        return None


def _manifest_text(apk: APK) -> str:
    from lxml import etree
    xml = apk.get_android_manifest_xml()
    return etree.tostring(xml, encoding="unicode") if xml is not None else ""


# ================================================= sa2.0 deep-analysis helpers ===
# Code-asset extensions worth entropy-measuring / YARA-scanning (staged payloads, not media).
_CODE_ASSET_EXTS = (".dex", ".jar", ".apk", ".dat", ".bin", ".so", ".zip", ".enc")

# YARA evasion rule -> human anti-analysis note (packer rules carry a `family` meta instead).
_YARA_EVASION_LABELS = {
    "evasion_emulator_checks": "YARA: emulator/sandbox-check cluster",
    "evasion_root_checks": "YARA: root-detection cluster",
    "evasion_anti_instrumentation": "YARA: Frida/Xposed/anti-debug cluster",
}


def _dedupe_str(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def _dedupe_iocs(iocs: list[IOC]) -> list[IOC]:
    seen: set[tuple] = set()
    out: list[IOC] = []
    for i in iocs:
        key = (i.type, i.value, i.provenance, i.decoded_from)
        if key not in seen:
            seen.add(key)
            out.append(i)
    return out


def _gather_dex_strings_and_classes(apk: APK) -> tuple[list[str], list[str]]:
    """Parse each DEX ONCE and return (string pool, defined class names).

    sa2.0 needs both the string pool (IOCs + signature matching) and class names (identifier-
    obfuscation ratio). Parsing each DEX a single time — rather than once per accessor — roughly
    halves androguard's cost on large/packed samples (a real timeout-reduction win). Best-effort
    and guarded: a malformed DEX is skipped, never fatal.
    """
    strings: list[str] = []
    classes: list[str] = []
    try:
        from androguard.core.dex import DEX
        for dex_bytes in _safe(lambda: list(apk.get_all_dex()), []):
            try:
                dex = DEX(dex_bytes)
                strings.extend(dex.get_strings())
                classes.extend(dex.get_classes_names())
            except Exception:  # noqa: BLE001 — one malformed dex must not lose the rest
                continue
    except Exception:  # noqa: BLE001 — DEX parser edge case; degrade gracefully
        pass
    dec = lambda xs: [x if isinstance(x, str) else x.decode("utf-8", "ignore") for x in xs]  # noqa: E731
    return dec(strings), dec(classes)


def _unique_native_libs(apk: APK, files: list[str]) -> list[tuple[str, bytes]]:
    """One (basename, bytes) per unique .so — the same lib shipped for 4 ABIs is identical code."""
    seen: set[str] = set()
    out: list[tuple[str, bytes]] = []
    for name in files:
        if name.startswith("lib/") and name.endswith(".so"):
            base = name.rsplit("/", 1)[-1]
            if base in seen:
                continue
            seen.add(base)
            data = _safe(lambda name=name: apk.get_file(name), b"")
            if data:
                out.append((base, data))
    return out


def _analyze_native_libs(apk: APK, files: list[str],
                         extractor: Callable[[str, str], list[IOC]] | None) -> dict:
    """Harvest strings from native ``.so`` libraries → IOCs + evasion markers + entropy bytes.

    Native libs were previously used ONLY for ABI detection; sa2.0 carves their printable strings
    (the classic ``strings`` scan) and feeds them to the SAME calibrated IOC extractor + evasion
    tables — a real C2 host or emulator probe hidden in native code is now surfaced with ``so:<lib>``
    provenance. Bounded per-lib (dedup by basename, capped string count).
    """
    extract = extractor or _default_ioc_extractor()
    out: dict = {"strings": [], "iocs": [], "evasion": [], "so_bytes": [], "notes": [], "count": 0}
    libs = _unique_native_libs(apk, files)
    for base, data in libs:
        out["count"] += 1
        out["so_bytes"].append(data[:_ENTROPY_SCAN_MAX_BYTES])
        s = binutils.carve_strings(data, min_len=_NATIVE_STRING_MIN_LEN, cap=8000)
        out["strings"].extend(s)
        if extract is not None and s:
            blob = "\n".join(s)
            out["iocs"].extend(_safe(lambda blob=blob, base=base: list(extract(blob, f"so:{base}")), []))
    if out["count"]:
        out["evasion"] = dex_deep.detect_evasion(out["strings"])
        out["notes"].append(
            f"native analysis: {out['count']} unique .so scanned; printable strings harvested for "
            "IOCs + evasion (previously only ABI was read).")
    return out


def _scan_binary_assets(apk: APK, files: list[str],
                        extractor: Callable[[str, str], list[IOC]] | None) -> list[IOC]:
    """Carve strings from BINARY assets/res.raw config blobs (non-text-ext) and extract IOCs.

    Complements the existing utf-8 text-asset pass: a C2 endpoint stored in a packed ``.dat`` /
    ``.bin`` config that utf-8-decoding drops is recovered here. Size-capped; text extensions are
    skipped (already covered)."""
    extract = extractor or _default_ioc_extractor()
    if extract is None:
        return []
    out: list[IOC] = []
    for name in files:
        if not (name.startswith("assets/") or name.startswith("res/raw/")):
            continue
        if name.endswith(_TEXT_EXTS):
            continue  # already scanned as text by _run_ioc_extraction
        data = _safe(lambda name=name: apk.get_file(name), b"")
        if not data or len(data) > _ASSET_STRING_SCAN_MAX_BYTES:
            continue
        s = binutils.carve_strings(data, min_len=6, cap=4000)
        if s:
            blob = "\n".join(s)
            out.extend(_safe(lambda blob=blob, name=name: list(extract(blob, f"asset:{name}")), []))
    return out


def _deobfuscation_pass(dex_strings: list[str], native_strings: list[str]) -> list[IOC]:
    """Recover high-confidence IOCs hidden behind hex / single-byte-XOR (bounded)."""
    out: list[IOC] = []
    if dex_strings:
        out += _safe(lambda: deobfuscate.recover_hidden_iocs("\n".join(dex_strings[:20000]), "dex"), [])
    if native_strings:
        out += _safe(lambda: deobfuscate.recover_hidden_iocs("\n".join(native_strings[:20000]), "native"), [])
    return out


def _measure_entropy(apk: APK, files: list[str], so_bytes: list[bytes]) -> tuple[float, list[str]]:
    """Max byte-entropy across DEX + native + staged code-assets (skips media to avoid noise)."""
    vals: list[tuple[float, str]] = []
    for dex in _safe(lambda: list(apk.get_all_dex()), []):
        if dex:
            vals.append((binutils.shannon_entropy(dex[:_ENTROPY_SCAN_MAX_BYTES]), "classes.dex"))
    for b in so_bytes:
        vals.append((binutils.shannon_entropy(b), "native .so"))
    for name in files:
        if (name.startswith("assets/") or name.startswith("res/raw/")) and name.endswith(_CODE_ASSET_EXTS):
            data = _safe(lambda name=name: apk.get_file(name), b"")
            if data and len(data) >= 4096:
                vals.append((binutils.shannon_entropy(data[:_ENTROPY_SCAN_MAX_BYTES]), f"asset:{name}"))
    if not vals:
        return 0.0, []
    emax, where = max(vals, key=lambda x: x[0])
    notes: list[str] = []
    if emax >= binutils.ENTROPY_HIGH:
        notes.append(
            f"high byte-entropy ({emax:.2f}/8.0 — {binutils.classify_entropy(emax)}) in {where}: a "
            "compression/encryption/packing hint; plaintext static IOCs may be encrypted.")
    return emax, notes


def _yara_scan(apk: APK, files: list[str], so_bytes: list[bytes]) -> list[str]:
    """Run compiled YARA rules over DEX + native + staged code-asset bytes (graceful if unavailable)."""
    if not yara_engine.available():
        return []
    blobs: list[bytes] = [d for d in _safe(lambda: list(apk.get_all_dex()), []) if d]
    blobs += so_bytes
    for name in files:
        if (name.startswith("assets/") or name.startswith("res/raw/")) and name.endswith(_CODE_ASSET_EXTS):
            data = _safe(lambda name=name: apk.get_file(name), b"")
            if data:
                blobs.append(data[:_ENTROPY_SCAN_MAX_BYTES])
    return yara_engine.scan_many(blobs)


def _yara_evasion(yara_hits: list[str]) -> list[str]:
    """Map any YARA evasion-cluster hits into anti-analysis notes."""
    return [label for rule, label in _YARA_EVASION_LABELS.items() if rule in yara_hits]


def _score_obfuscation(base_score: int, packer_names: list[str], yara_hits: list[str],
                       entropy_max: float, obf_ratio: float) -> tuple[int, list[str]]:
    """Combine the signature base score with YARA packer hits + entropy + identifier obfuscation.

    Additive on top of ``assess_packer`` (whose exact math a golden test locks), capped at 100.
    YARA packer families corroborate or ADD when the substring signatures missed the packer; high
    byte-entropy and heavy identifier renaming each contribute a bounded amount. A high score means
    'static IOCs are likely encrypted — rely on dynamic recovery', never a maliciousness verdict.
    """
    score = int(base_score)
    names = list(packer_names)
    # YARA packer rules carry a `family` meta; evasion rules are named `evasion_*` (excluded here).
    for fam in (h for h in yara_hits if not h.startswith("evasion_")):
        if fam not in names:
            names.append(fam)
        score += 40
    if entropy_max >= binutils.ENTROPY_HIGH:
        score += 15
    if obf_ratio >= 0.35:
        score += 15
    return min(100, score), names


def _add_honesty_notes(result: StaticResult, files: list[str], sandbox_abi: str) -> None:
    result.notes.append(summarize_file_tree(files))
    if result.packer_names:
        result.notes.append(
            "packer/obfuscator indicators: " + ", ".join(result.packer_names) +
            " — static IOCs are likely encrypted; dynamic recovery required.")
    if result.encrypted_payloads:
        result.notes.append(
            "encrypted stage-2 staged in the package (" + "; ".join(result.encrypted_payloads[:3]) +
            ") — a high-entropy blob a runtime unpacker decrypts. Static locates it but cannot read it: "
            "recover the payload by native-unpacking the packer lib (Ghidra/IDA) OR by dumping the "
            "decrypted dex from memory during a dynamic run (dexload hook). This is a packed dropper.")
    has_code = any(f.endswith(".dex") for f in files)
    if has_code and result.static_extraction_yield == 0:
        result.notes.append(
            "no actionable static IOCs recovered — could be obfuscation/encryption OR simply no hardcoded "
            "indicators; inconclusive, rely on dynamic recovery (an empty static side does NOT imply safe).")
    if result.abi_supported is False:
        result.notes.append(
            f"native payload ships for {result.native_abis} but the {sandbox_abi} sandbox cannot run it "
            "(native_abi_unsupported): the sample may not fully detonate; absence of behaviour is a "
            "coverage gap, not evidence of safety.")
    if result.cert.is_debug:
        result.notes.append(
            "signed with the Android Debug key (CN=Android Debug) — consistent with a repackaged or "
            "side-loaded build rather than a store-distributed app (informational).")
    if any(i.type == "telegram_token" for i in result.iocs):
        result.notes.append(
            "a Telegram bot token was recovered statically — a demo-app convenience and an investigative "
            "lead only; packers encrypt tokens first, so corroborate it at runtime.")
