"""Runtime settings. Everything is read lazily from the environment so tests can override it."""
from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BACKEND = ROOT / "backend"
FRONTEND = ROOT / "frontend"
SAMPLE_DATA = ROOT / "sample_data"

OFFLINE_PROVIDER_NAMES = ("offline", "fake", "local", "builtin")
# Shortcut names for OpenAI-compatible endpoints: (default base URL, default model). LLM_BASE_URL / LLM_MODEL override.
OPENAI_COMPAT_PRESETS: dict[str, tuple[str, str]] = {
    "gemini": ("https://generativelanguage.googleapis.com/v1beta/openai", "gemini-2.5-flash"),
    "nvidia": ("https://integrate.api.nvidia.com/v1", "meta/llama-3.3-70b-instruct"),
}
OPENAI_COMPAT_NAMES = ("openai_compat", "openai", *OPENAI_COMPAT_PRESETS)


def load_dotenv() -> None:
    """Tiny .env loader (no python-dotenv dependency). Never overrides real env vars."""
    for candidate in (ROOT / ".env", BACKEND / ".env"):
        if not candidate.is_file():
            continue
        for line in candidate.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def env(name: str, default: str | None = None) -> str | None:
    value = os.environ.get(name)
    return value if value not in (None, "") else default


class Settings:
    @property
    def db_path(self) -> str:
        return env("INCIDENTREPLAY_DB", str(BACKEND / "data" / "incidentreplay.db"))  # type: ignore[return-value]

    @property
    def storage_dir(self) -> Path:
        return Path(env("INCIDENTREPLAY_STORAGE", str(BACKEND / "storage")))  # type: ignore[arg-type]

    @property
    def max_upload_bytes(self) -> int:
        return int(float(env("MAX_UPLOAD_MB", "200")) * 1024 * 1024)  # type: ignore[arg-type]

    # ZIP safety limits
    @property
    def zip_max_files(self) -> int:
        return int(env("ZIP_MAX_FILES", "500"))  # type: ignore[arg-type]

    @property
    def zip_max_total_bytes(self) -> int:
        return int(float(env("ZIP_MAX_TOTAL_MB", "500")) * 1024 * 1024)  # type: ignore[arg-type]

    @property
    def zip_max_ratio(self) -> float:
        return float(env("ZIP_MAX_RATIO", "200"))  # type: ignore[arg-type]

    # AI layer
    @property
    def anthropic_api_key(self) -> str | None:
        return env("ANTHROPIC_API_KEY")

    @property
    def llm_api_key(self) -> str | None:
        """Key for the OpenAI-compatible provider (Gemini, NVIDIA, OpenRouter, Ollama, ...)."""
        return env("LLM_API_KEY")

    @property
    def llm_provider(self) -> str:
        """Defaults to the built-in offline engine. Remote LLMs are opt-in only (set LLM_PROVIDER explicitly)."""
        return (env("LLM_PROVIDER") or "offline").lower()

    @property
    def llm_base_url(self) -> str | None:
        preset = OPENAI_COMPAT_PRESETS.get(self.llm_provider)
        return env("LLM_BASE_URL", preset[0] if preset else None)

    @property
    def llm_model(self) -> str:
        explicit = env("LLM_MODEL")
        if explicit:
            return explicit
        preset = OPENAI_COMPAT_PRESETS.get(self.llm_provider)
        return preset[1] if preset else "claude-sonnet-5-5"

    @property
    def llm_key_configured(self) -> bool:
        """True when the active remote provider has the key it needs (always False for the offline provider)."""
        if self.llm_provider == "claude":
            return bool(self.anthropic_api_key)
        if self.llm_provider in OPENAI_COMPAT_NAMES:
            return bool(self.llm_api_key)
        return False

    @property
    def sends_data_off_machine(self) -> bool:
        return self.llm_provider not in OFFLINE_PROVIDER_NAMES

    @property
    def ai_rate_limit_per_minute(self) -> int:
        return int(env("AI_RATE_LIMIT_PER_MIN", "20"))  # type: ignore[arg-type]

    @property
    def ai_timeout_seconds(self) -> int:
        return int(env("AI_TIMEOUT_SECONDS", "120"))  # type: ignore[arg-type]


settings = Settings()
