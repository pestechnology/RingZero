"""AI edge layer (strictly-additive).

The single place an LLM touches the pipeline — and it sits at the *edge*, only
rephrasing already-decided findings. Nothing here feeds a score, an IOC, or the
BSA §63 worksheet. See ``app.ai.gateway`` and ``docs/ai-usage.md``.
"""
from __future__ import annotations

from app.ai.gateway import NARRATION_LABEL, is_enabled, narrate

__all__ = ["NARRATION_LABEL", "is_enabled", "narrate"]
