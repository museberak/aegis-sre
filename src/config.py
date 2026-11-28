"""Minimal .env parser (stdlib only) + Config."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def load_dotenv(path: str | Path = ".env") -> dict[str, str]:
    """Parse KEY=VALUE lines into a dict. Does NOT touch os.environ:
    callers merge the result with the real environment themselves
    (real env wins). An earlier version did os.environ.setdefault here,
    which leaked file values into the caller's process — in the test
    suite that broke the shadow env probe (28 Nov 2026 audit:
    LLM_MODEL/LLM_PROVIDER/LLM_TIMEOUT_S leaked from the config tests
    and from main() via test_external_service)."""
    p = Path(path)
    out: dict[str, str] = {}
    if not p.exists():
        return out
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        out[key] = val
    return out


@dataclass
class Config:
    llm_provider: str = "openai"
    llm_base_url: str = "https://api.openai.com/v1"
    llm_api_key: str = ""
    llm_model: str = "gpt-4o-mini"
    llm_timeout_s: float = 20.0
    llm_max_retries: int = 3
    database_url: str = ""
    target_url: str = "http://127.0.0.1:8000"
    poll_seconds: float = 2.0
    traces_dir: str = "traces"
    kill_switch_file: str = "kill.switch"

    @classmethod
    def from_env(cls, env_path: str | Path = ".env") -> "Config":
        # Real environment wins over the file; the file never mutates
        # os.environ (see load_dotenv). Empty real-env values fall
        # through to the file, then to the default.
        file_vals = load_dotenv(env_path)

        def val(key: str, default: str) -> str:
            v = os.environ.get(key)
            if v is None or v == "":
                v = file_vals.get(key, default)
            return v

        provider = val("LLM_PROVIDER", "openai").lower()
        defaults = {
            "openai": "https://api.openai.com/v1",
            "openrouter": "https://openrouter.ai/api/v1",
            "ollama": "http://localhost:11434/v1",
        }
        base = val("LLM_BASE_URL", "") or defaults.get(provider, "https://api.openai.com/v1")
        # Timeout default is provider-aware: a local Ollama model needs
        # ~30 s for a cold load, which exceeds the 20 s default that is
        # right for remote APIs — with 20 s the first advisory call
        # would time out and fall back on every fresh Ollama run.
        # Override with LLM_TIMEOUT_S.
        timeout_default = "120" if provider == "ollama" else "20"
        return cls(
            llm_provider=provider,
            llm_base_url=base,
            llm_api_key=val("LLM_API_KEY", ""),
            llm_model=val("LLM_MODEL", "gpt-4o-mini"),
            llm_timeout_s=float(val("LLM_TIMEOUT_S", timeout_default)),
            llm_max_retries=int(val("LLM_MAX_RETRIES", "3")),
            database_url=val("DATABASE_URL", ""),
            target_url=val("TARGET_URL", "http://127.0.0.1:8000"),
            poll_seconds=float(val("POLL_SECONDS", "2")),
            traces_dir=val("TRACES_DIR", "traces"),
            kill_switch_file=val("KILL_SWITCH_FILE", "kill.switch"),
        )
