"""Live Monitoring dashboard: FastAPI + SSE, single inline HTML page.

Shows run state, step timeline, Q-LLM vs P-LLM boundary, taint blocks,
live tool calls, cumulative token cost, and a big red KILL SWITCH button.
Event feed via /api/events (SSE); KILL wired to POST /api/kill.
"""
from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, StreamingResponse

from ..control import killswitch
from ..security.engine import CapabilityEngine

app = FastAPI(title="AegisSRE Mission Control")

_events: list[dict] = []
_subscribers: list[asyncio.Queue] = []
_engine: CapabilityEngine | None = None
_llm_cost_usd: float = 0.0


def publish(event: str, data: dict | None = None) -> None:
    entry = {"ts": time.time(), "event": event, "data": data or {}}
    _events.append(entry)
    for q in list(_subscribers):
        q.put_nowait(entry)


def set_engine(engine: CapabilityEngine) -> None:
    global _engine
    _engine = engine
    killswitch.register_engine(engine)


HTML_PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>AegisSRE Mission Control</title>
<style>
body{background:#0d1117;color:#e6edf3;font-family:system-ui,sans-serif;margin:0;padding:20px}
h1{font-size:22px}.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:14px;margin:10px 0}
#kill{background:#d1242f;color:#fff;font-size:22px;font-weight:700;border:none;border-radius:10px;padding:18px 40px;cursor:pointer;width:100%}
#kill:hover{background:#f85149}
.badge{display:inline-block;padding:2px 8px;border-radius:12px;font-size:12px}
.q{background:#1f6feb}.p{background:#8957e5}.block{background:#d1242f}
#feed{font-family:monospace;font-size:13px;white-space:pre-wrap;max-height:300px;overflow:auto}
</style></head><body>
<h1>AegisSRE Mission Control</h1>
<div class="card"><span class="badge q">Q-LLM (quarantined)</span> parses untrusted input only &rarr;
<span class="badge p">P-LLM (privileged)</span> plans from trusted telemetry only.
Tainted data never reaches the planner or any tool call.</div>
<button id="kill" onclick="killSwitch()">&#9632; KILL SWITCH</button>
<div class="card">State: <b id="state">monitoring</b> &nbsp;|&nbsp; LLM cost: $<span id="cost">0.00</span>
&nbsp;|&nbsp; Tokens revoked: <span id="revoked">0</span></div>
<div class="card"><h3>Live event feed</h3><div id="feed"></div></div>
<script>
const feed=document.getElementById('feed');
const es=new EventSource('/api/events');
es.onmessage=e=>{const d=JSON.parse(e.data);const line=document.createElement('div');line.textContent=new Date(d.ts*1000).toISOString()+' '+d.event+' '+JSON.stringify(d.data);feed.prepend(line);};
async function killSwitch(){const r=await fetch('/api/kill',{method:'POST'});const j=await r.json();document.getElementById('state').textContent='KILLED';document.getElementById('revoked').textContent=j.tokens_revoked;alert('KILL SWITCH ACTIVATED: '+JSON.stringify(j));}
</script></body></html>"""


@app.get("/", response_class=HTMLResponse)
def index():
    return HTML_PAGE


@app.get("/api/events")
async def events(request: Request):
    q: asyncio.Queue = asyncio.Queue()
    _subscribers.append(q)
    for e in _events[-20:]:
        await q.put(e)

    async def gen():
        try:
            while True:
                if await request.is_disconnected():
                    break
                try:
                    entry = await asyncio.wait_for(q.get(), timeout=15)
                    yield f"data: {json.dumps(entry)}\n\n"
                except asyncio.TimeoutError:
                    yield ": heartbeat\n\n"
        finally:
            _subscribers.remove(q)

    return StreamingResponse(gen(), media_type="text/event-stream")


@app.post("/api/kill")
def kill():
    result = killswitch.trigger_kill(source="dashboard")
    publish("killed", result)
    return result


@app.get("/api/status")
def status():
    return {"killed": killswitch.is_killed(),
            "active_tokens": len(_engine.active_tokens()) if _engine else 0,
            "llm_cost_usd": _llm_cost_usd,
            "events": len(_events)}


def run_dashboard(host: str = "127.0.0.1", port: int = 8001) -> None:
    import uvicorn
    uvicorn.run(app, host=host, port=port, log_level="warning")
