"""Regression tests for the two HIGH bugs the adversarial verifiers caught in the P2 wave.

Both passed the modules' own tests yet were real: they were only exposed by (a) a large hostile
input and (b) the real cross-module calling convention — neither of which the unit tests hit.
"""
from __future__ import annotations

import time


def test_firebase_regex_is_not_redos():
    """A dot-poor 200 KB run used to take ~140 s (O(n^2)). Must now be ~linear."""
    from app.pipeline.ioc_extractor import extract_from

    t = time.perf_counter()
    extract_from("A" * 200_000, "asset:hostile.dat")
    dt = time.perf_counter() - t
    assert dt < 2.0, f"FIREBASE_RE ReDoS regressed: {dt:.2f}s on 200 KB"


def test_static_engine_ioc_seam_calling_convention():
    """static_engine must resolve an extractor callable it can invoke as (text, provenance)."""
    from app.pipeline.static_engine import _default_ioc_extractor

    extractor = _default_ioc_extractor()
    assert extractor is not None, "sibling extractor should resolve now that ioc_extractor exists"
    # invoke EXACTLY as _run_ioc_extraction does — two positional args
    iocs = extractor("config at https://acme.firebaseio.com/db.json", "dex")
    assert iocs, "the (text, provenance) call must return IOCs, not raise TypeError -> []"
    assert any(i.type == "firebase" for i in iocs)
