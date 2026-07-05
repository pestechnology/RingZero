"""Central configuration. Reads backend/.env (git-ignored). Never hard-codes secrets.

Feature flags default to the *safe* setting:
  - ENABLE_DYNAMIC=False  -> the live emulator engine is code-only, never executed.
  - AI_ENABLED=False      -> the AI edge layer is strictly-additive; core scoring is identical with it off.
  - ENRICH_ONLINE=True    -> enrichment (VT / abuse.ch / MaxMind) is a MANDATORY, always-on layer for
                             this deployment (keys + internet present). The offline-abstain path is kept
                             ONLY as a non-crash fallback so tests / CI / air-gapped demos still run.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent          # .../backend
PROJECT_ROOT = BACKEND_DIR.parent
EVIDENCE_DIR = BACKEND_DIR / "evidence"                        # git-ignored, encrypted store (demo: plain)
DATA_DIR = BACKEND_DIR / "app" / "data"
RULES_DIR = BACKEND_DIR / "rules"
FIXTURES_DIR = BACKEND_DIR / "tests" / "fixtures"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=BACKEND_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # --- external service credentials (supplied via .env; may be absent) ---
    vt_api_key: str | None = None
    abusech_auth_key: str | None = None
    maxmind_account_id: str | None = None
    maxmind_license_key: str | None = None
    telegram_bot_token: str | None = None
    telegram_bot_path: str | None = None
    ngrok_authtoken: str | None = None
    openai_api_key: str | None = None
    androzoo_api_key: str | None = None                       # pending — calibration only

    # --- AI edge layer: called DIRECTLY with OPENAI_API_KEY (no gateway).
    # Use a real chat+vision model (e.g. gpt-4o or gpt-4o-mini). "gpt-5.5-pro" is not a valid model.
    ai_base_url: str | None = None                            # optional OpenAI-compatible override; None => api.openai.com
    ai_model: str = "gpt-4o"

    # --- feature flags (safe defaults) ---
    ai_enabled: bool = False                                  # strictly-additive; never feeds the score
    enrich_online: bool = True                                # MANDATORY here (keys+internet); abstains only as a non-crash fallback
    enable_dynamic: bool = False                              # live emulator engine NEVER auto-runs
    dynamic_backend: str = "native_hvf"                       # native_hvf (AVD dev) | linux_kvm
    dynamic_egress_policy: str = "OFFLINE_SINKHOLE"           # detonation containment; DEV_OBSERVE = benign only
    dynamic_avd_name: str = "c2dev"                           # AVD the proven capture boots (capture_behavior)
    dynamic_window_sec: int = 45                              # live-detonation dwell under Frida (seconds)

    # --- infra ---
    db_url: str = f"sqlite:///{BACKEND_DIR / 'cidecode.db'}"
    redis_url: str = "redis://localhost:6379"
    log_level: str = "INFO"
    evidence_dir: Path = EVIDENCE_DIR

    # convenience predicates -------------------------------------------------
    @property
    def has_vt(self) -> bool:
        return bool(self.vt_api_key)

    @property
    def has_abusech(self) -> bool:
        return bool(self.abusech_auth_key)

    @property
    def has_maxmind(self) -> bool:
        return bool(self.maxmind_license_key)


@lru_cache
def get_settings() -> Settings:
    return Settings()
