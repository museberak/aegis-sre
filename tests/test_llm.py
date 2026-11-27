"""LLM client tests: retry + accounting via a local stub HTTP server."""
import json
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
