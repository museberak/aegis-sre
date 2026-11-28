"""Minimal .env parser (stdlib only) + Config."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def load_dotenv(path: str | Path = ".env") -> dict[str, str]:
    """Parse KEY=VALUE lines; never overwrite already-set env vars."""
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
        os.environ.setdefault(key, val)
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
        load_dotenv(env_path)
        provider = os.environ.get("LLM_PROVIDER", "openai").lower()
        defaults = {
            "openai": "https://api.openai.com/v1",
            "openrouter": "https://openrouter.ai/api/v1",
            "ollama": "http://localhost:11434/v1",
        }
        base = os.environ.get("LLM_BASE_URL") or defaults.get(provider, "https://api.openai.com/v1")
        # Timeout default is provider-aware: a local Ollama model needs
        # ~30 s for a cold load, which exceeds the 20 s default that is
        # right for remote APIs — with 20 s the first advisory call
        # would time out and fall back on every fresh Ollama run.
        # Override with LLM_TIMEOUT_S.
        timeout_default = "120" if provider == "ollama" else "20"
        return cls(
            llm_provider=provider,
            llm_base_url=base,
            llm_api_key=os.environ.get("LLM_API_KEY", ""),
            llm_model=os.environ.get("LLM_MODEL", "gpt-4o-mini"),
            llm_timeout_s=float(os.environ.get("LLM_TIMEOUT_S", timeout_default)),
            llm_max_retries=int(os.environ.get("LLM_MAX_RETRIES", "3")),
            database_url=os.environ.get("DATABASE_URL", ""),
            target_url=os.environ.get("TARGET_URL", "http://127.0.0.1:8000"),
            poll_seconds=float(os.environ.get("POLL_SECONDS", "2")),
            traces_dir=os.environ.get("TRACES_DIR", "traces"),
            kill_switch_file=os.environ.get("KILL_SWITCH_FILE", "kill.switch"),
        )
