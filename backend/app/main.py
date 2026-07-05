"""FastAPI application entrypoint.

Demo-tier: single seeded login + deny-by-default is wired at the router layer (Phase 2).
This module boots the app, configures traceable logging, and mounts the API routers.
"""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.config import get_settings
from app.tracing import configure_logging

settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging(settings.log_level)
    # DB init is best-effort at boot; models land in Phase 1.
    try:
        from app.db import init_db

        init_db()
    except Exception:  # pragma: no cover - models may not exist yet during P0
        pass
    yield


app = FastAPI(
    title="APK Threat Analysis Platform — C2 Detection",
    version="0.0.1",
    summary="Investigative triage of Android APKs. Output is leads for a human examiner, not a verdict.",
    lifespan=lifespan,
)


@app.get("/health", tags=["meta"])
def health() -> dict:
    return {
        "status": "ok",
        "dynamic_engine": "enabled" if settings.enable_dynamic else "code-only (not executed)",
        "ai_edge_layer": "enabled" if settings.ai_enabled else "disabled (strictly-additive)",
        "enrichment": {
            "virustotal": settings.has_vt,
            "abusech": settings.has_abusech,
            "maxmind": settings.has_maxmind,
        },
    }


from app.api.routes import router as api_router  # noqa: E402

app.include_router(api_router, prefix="/api")
