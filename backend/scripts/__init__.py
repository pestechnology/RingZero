"""Marker so `scripts` is importable as a package under pytest (pythonpath=".").

This does NOT change how the scripts run standalone: `python scripts/benchmark.py` still executes
the file as __main__ (sys.path[0] = the script dir), and benchmark's internal per-sample worker
re-invokes the file by absolute path — neither path depends on this package marker.
"""
