"""LLM client tests: retry + accounting via a local stub HTTP server."""
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from src.config import Config
from src.llm import LLMClient, LLMError, LLMNotConfigured


def make_server(handler_cls):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def client_for(srv, **cfg):
    config = Config(
        llm_provider="openai",
        llm_base_url=f"http://127.0.0.1:{srv.server_address[1]}/v1",
        llm_api_key="test-key",
        llm_model="gpt-4o-mini",
        llm_timeout_s=cfg.get("timeout", 5),
        llm_max_retries=cfg.get("retries", 3),
    )
    return LLMClient(config)


class FlakyHandler(BaseHTTPRequestHandler):
    calls = 0

    def log_message(self, *a):
        pass

    def do_POST(self):
        FlakyHandler.calls += 1
        if FlakyHandler.calls <= 2:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"boom")
            return
        body = json.dumps({
            "choices": [{"message": {"content": "hello"}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_retry_then_success_with_accounting():
    FlakyHandler.calls = 0
    srv = make_server(FlakyHandler)
    try:
        res = client_for(srv).chat([{"role": "user", "content": "hi"}])
    finally:
        srv.shutdown()
    assert res.text == "hello"
    assert res.attempts == 3
    assert res.usage == {"prompt_tokens": 10, "completion_tokens": 5}
    # gpt-4o-mini: (10*0.15 + 5*0.60)/1e6 = 4.5e-06
    assert res.cost_usd == pytest.approx(4.5e-06)
    assert res.cost_unknown is False
    assert res.latency_ms > 0


class HangHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        time.sleep(30)  # hang; client must time out
        self.send_response(200)
        self.end_headers()


def test_timeout_raises_after_retries():
    srv = make_server(HangHandler)
    try:
        client = client_for(srv, timeout=0.5, retries=1)
        with pytest.raises(LLMError):
            client.chat([{"role": "user", "content": "hi"}])
    finally:
        srv.shutdown()


def test_missing_key_raises():
    config = Config(llm_provider="openai", llm_api_key="")
    with pytest.raises(LLMNotConfigured):
        LLMClient(config).chat([{"role": "user", "content": "hi"}])


def test_unknown_model_cost_zero_and_flagged():
    class OkHandler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = json.dumps({"choices": [{"message": {"content": "x"}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = make_server(OkHandler)
    try:
        config = Config(llm_provider="ollama", llm_base_url=f"http://127.0.0.1:{srv.server_address[1]}/v1",
                        llm_api_key="", llm_model="some-unknown-model")
        res = LLMClient(config).chat([{"role": "user", "content": "hi"}])
    finally:
        srv.shutdown()
    assert res.cost_usd == 0.0 and res.cost_unknown is True


def test_malformed_json_raises():
    class GarbageHandler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = b"{not json"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = make_server(GarbageHandler)
    try:
        with pytest.raises(LLMError):
            client_for(srv).chat([{"role": "user", "content": "hi"}])
    finally:
        srv.shutdown()


def _config_from_env_text(monkeypatch, tmp_path, text: str) -> Config:
    """Config.from_env reading only the given env file (no leaked vars)."""
    for var in ("LLM_PROVIDER", "LLM_BASE_URL", "LLM_API_KEY", "LLM_MODEL",
                "LLM_TIMEOUT_S", "LLM_MAX_RETRIES"):
        monkeypatch.delenv(var, raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text(text, encoding="utf-8")
    return Config.from_env(env_file)


# Keys present when this module was imported — the config tests must
# not add LLM_* vars to the process env beyond these.
_ENV_AT_IMPORT = frozenset(os.environ)


def test_ollama_timeout_default_is_120(monkeypatch, tmp_path):
    """A cold local Ollama model needs ~30-50 s to answer; the 20 s
    default made the first advisory call time out and fall back on
    every fresh Ollama run (observed 28 Nov 2026: demo trace showed
    deterministic-fallback with Ollama up and working)."""
    cfg = _config_from_env_text(
        monkeypatch, tmp_path, "LLM_PROVIDER=ollama\nLLM_MODEL=qwen2.5:1.5b\n")
    assert cfg.llm_provider == "ollama"
    assert cfg.llm_base_url == "http://localhost:11434/v1"
    assert cfg.llm_timeout_s == 120.0


def test_remote_timeout_default_stays_20(monkeypatch, tmp_path):
    cfg = _config_from_env_text(
        monkeypatch, tmp_path, "LLM_PROVIDER=openai\n")
    assert cfg.llm_provider == "openai"
    assert cfg.llm_timeout_s == 20.0


def test_explicit_timeout_overrides_default(monkeypatch, tmp_path):
    cfg = _config_from_env_text(
        monkeypatch, tmp_path,
        "LLM_PROVIDER=ollama\nLLM_TIMEOUT_S=5\n")
    assert cfg.llm_timeout_s == 5.0


def test_from_env_does_not_mutate_os_environ(monkeypatch, tmp_path):
    """load_dotenv used to os.environ.setdefault file values into the
    caller's process; that leaked LLM_* vars and broke the shadow env
    probe (28 Nov 2026 audit). from_env must read the file without
    touching os.environ."""
    for var in ("LLM_PROVIDER", "LLM_BASE_URL", "LLM_MODEL",
                "LLM_API_KEY", "LLM_TIMEOUT_S", "LLM_MAX_RETRIES"):
        monkeypatch.delenv(var, raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text(
        "LLM_PROVIDER=ollama\nLLM_MODEL=qwen2.5:1.5b\nLLM_TIMEOUT_S=5\n",
        encoding="utf-8")
    before = dict(os.environ)
    cfg = Config.from_env(env_file)
    assert cfg.llm_provider == "ollama"
    assert cfg.llm_model == "qwen2.5:1.5b"
    assert cfg.llm_timeout_s == 5.0
    assert dict(os.environ) == before, "from_env mutated os.environ"


def test_config_from_env_leaves_no_env_behind():
    leaked = {k for k in os.environ if k.startswith("LLM_")} - \
        {k for k in _ENV_AT_IMPORT if k.startswith("LLM_")}
    assert not leaked, f"Config.from_env leaked env vars: {sorted(leaked)}"


