"""SQLModel tables (demo-tier: sqlite). Large analysis results are stored as JSON columns.

Hardened-tier (roadmap): SQLCipher at rest, per-case DEK, hash-chained audit signed by a
non-analyst key. The row shapes here are written so that swap is additive, not a rewrite.
"""
from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import JSON, Column
from sqlmodel import Field, SQLModel


def _utcnow() -> str:
    return datetime.now(UTC).isoformat()


class User(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    username: str = Field(index=True, unique=True)
    role: str = "analyst"           # analyst|supervisor|admin|auditor
    display_name: str = ""


class Case(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    case_id: str = Field(index=True, unique=True)
    package: str = ""
    sample_sha256: str = Field(default="", index=True)
    priority: str = "INCONCLUSIVE"
    analyst: str = ""
    created_at: str = Field(default_factory=_utcnow)
    # manual provenance intake (chain-of-custody starts at physical seizure, outside the tool)
    provenance: dict = Field(default_factory=dict, sa_column=Column(JSON))
    result: dict | None = Field(default=None, sa_column=Column(JSON))  # CaseResult snapshot


class Job(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    case_id: str = Field(index=True)
    type: str = "analyze"
    status: str = "queued"          # queued|running|partial|aborted|failed|done|inconclusive
    stage: str = ""
    progress: int = 0
    trace_id: str = ""
    error: str = ""
    created_at: str = Field(default_factory=_utcnow)
    finished_at: str | None = None


class Artifact(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    case_id: str = Field(index=True)
    kind: str = ""                  # apk|pcap|behavior|static|report|dump|screenshot
    path: str = ""
    sha256: str = ""


class Custody(SQLModel, table=True):
    """Tool Processing Log / intra-tool custody — hash-chained (tamper-evident)."""
    id: int | None = Field(default=None, primary_key=True)
    case_id: str = Field(index=True)
    seq: int = 0
    ts: str = Field(default_factory=_utcnow)
    actor: str = ""
    action: str = ""
    detail: str = ""
    prev_hash: str = ""
    event_hash: str = ""
