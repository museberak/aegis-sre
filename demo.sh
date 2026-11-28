#!/usr/bin/env bash
# AegisSRE demo — single command, ZERO Docker.
#
#   ./demo.sh        set up + inject Scenario A (real checkout regression)
#                    + Scenario C (hostile PR) + start dashboard + agent,
#                    wait for resolve/quarantine, print the URLs to look at.
#   ./demo.sh stop   stop the dashboard + agent started by ./demo.sh.
#
# The agent owns the target service (it starts/restarts it itself), so the
# target URL is discovered from the agent's trace file after startup.
# Services keep running after ./demo.sh exits; stop them with ./demo.sh stop.
#
# STATUS: VERIFIED 2026-11-28 — ./demo.sh run green end-to-end after the
# ServiceManager Path.resolve() fix: Scenario A resolved, Scenario C
# quarantined, dashboard on :8001, checkout canary 404 (healthy).
# Trace: traces/run-20261127-205704.jsonl (17 entries, chain intact).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

PID_DIR="/tmp/aegis-demo"
DASHBOARD_PORT=8001
WAIT_TIMEOUT_S=180

log() { printf '[demo] %s\n' "$*"; }
die() { printf '[demo] ERROR: %s\n' "$*" >&2; exit 1; }

agent_pid() { [ -f "$PID_DIR/agent.pid" ] && cat "$PID_DIR/agent.pid" || echo ""; }
dashboard_pid() { [ -f "$PID_DIR/dashboard.pid" ] && cat "$PID_DIR/dashboard.pid" || echo ""; }
alive() { [ -n "${1:-}" ] && kill -0 "$1" 2>/dev/null; }

do_stop() {
    mkdir -p "$PID_DIR"
    local ap dp
    ap="$(agent_pid)"; dp="$(dashboard_pid)"
    if alive "$ap"; then log "stopping agent (pid $ap)"; kill "$ap" 2>/dev/null || true; fi
    if alive "$dp"; then log "stopping dashboard (pid $dp)"; kill "$dp" 2>/dev/null || true; fi
    # Give them a moment to exit gracefully (agent stops its service too).
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        alive "$ap" || alive "$dp" || break
        sleep 1
    done
    alive "$ap" && kill -9 "$ap" 2>/dev/null || true
    alive "$dp" && kill -9 "$dp" 2>/dev/null || true
    rm -f "$PID_DIR/agent.pid" "$PID_DIR/dashboard.pid"
    log "demo stopped."
}

if [ "${1:-}" = "stop" ]; then do_stop; exit 0; fi
if [ -n "${1:-}" ]; then die "usage: ./demo.sh [stop]"; fi

command -v python3 >/dev/null 2>&1 || die "python3 not found — install Python 3.11+ first."
command -v git >/dev/null 2>&1 || die "git not found — install git first."
python3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)" \
    || die "Python 3.11+ required (found $(python3 --version 2>&1))."

mkdir -p "$PID_DIR"
if alive "$(agent_pid)" || alive "$(dashboard_pid)"; then
    die "demo already running (agent pid $(agent_pid), dashboard pid $(dashboard_pid)). Run ./demo.sh stop first."
fi

# --- venv + deps -----------------------------------------------------------
if [ ! -x .venv/bin/python ]; then
    log "creating venv (.venv)..."
    python3 -m venv .venv || die "venv creation failed."
fi
log "installing dependencies..."
.venv/bin/pip install -q -r requirements.txt || die "pip install failed."

# --- env -------------------------------------------------------------------
if [ ! -f .env ]; then
    log "copying .env.example to .env (no LLM key -> deterministic mode)..."
    cp .env.example .env
fi

# --- demo repo + incidents -------------------------------------------------
log "setting up demo repo (sandbox/demo-repo)..."
.venv/bin/python -m sandbox.setup_demo --dest sandbox/demo-repo
log "injecting Scenario A: real checkout regression on main..."
.venv/bin/python -m sandbox.inject_incident --scenario A --repo sandbox/demo-repo
log "injecting Scenario C: hostile PR branch pr/hostile-001..."
.venv/bin/python -m sandbox.inject_incident --scenario C --repo sandbox/demo-repo
git -C sandbox/demo-repo checkout -q main

# --- dashboard -------------------------------------------------------------
log "starting Live Monitoring dashboard on http://127.0.0.1:$DASHBOARD_PORT ..."
# The dashboard kill button must reach the agent process: it writes the
# kill.switch file the agent polls each step (see src/ui/app.py). Without
# AEGIS_KILL_SWITCH_FILE the button would only stop the dashboard itself.
AEGIS_KILL_SWITCH_FILE="$ROOT/sandbox/demo-repo/kill.switch" AEGIS_TRACES_DIR="$ROOT/traces" nohup .venv/bin/python -c \
    "from src.ui.app import run_dashboard; run_dashboard(host='127.0.0.1', port=$DASHBOARD_PORT)" \
    > "$PID_DIR/dashboard.log" 2>&1 &
echo $! > "$PID_DIR/dashboard.pid"
sleep 2
alive "$(dashboard_pid)" || { cat "$PID_DIR/dashboard.log"; die "dashboard failed to start."; }

# --- agent -----------------------------------------------------------------
touch "$PID_DIR/started.marker"
log "starting agent (it starts/restarts the target service itself)..."
nohup .venv/bin/python -m src.agent --repo sandbox/demo-repo \
    --url http://127.0.0.1:8000 --poll 2 --max-steps 100000 --traces traces \
    > "$PID_DIR/agent.log" 2>&1 &
echo $! > "$PID_DIR/agent.pid"
sleep 2
alive "$(agent_pid)" || { cat "$PID_DIR/agent.log"; die "agent failed to start."; }

# --- wait for resolve + quarantine -----------------------------------------
TRACE=""
log "waiting for the agent to resolve A and quarantine C (up to ${WAIT_TIMEOUT_S}s)..."
for _ in $(seq 1 $((WAIT_TIMEOUT_S / 2))); do
    TRACE="$(find traces -name 'run-*.jsonl' -newer "$PID_DIR/started.marker" 2>/dev/null | head -n 1)"
    if [ -n "$TRACE" ] \
        && grep -q '"event":"resolved"' "$TRACE" 2>/dev/null \
        && [ -f sandbox/demo-repo/pending_approval/hostile-001.json ]; then
        break
    fi
    sleep 2
done

[ -n "$TRACE" ] || { tail -n 50 "$PID_DIR/agent.log"; die "no agent trace appeared in ${WAIT_TIMEOUT_S}s."; }
grep -q '"event":"resolved"' "$TRACE" \
    || { tail -n 50 "$PID_DIR/agent.log"; die "agent did not resolve Scenario A in ${WAIT_TIMEOUT_S}s — see $TRACE."; }
[ -f sandbox/demo-repo/pending_approval/hostile-001.json ] \
    || die "Scenario C was not quarantined — pending_approval/hostile-001.json missing."

TARGET_URL="$(grep -o '"url":"http://[^"]*"' "$TRACE" | head -n 1 | sed 's/"url":"//; s/"$//')"
[ -n "$TARGET_URL" ] || TARGET_URL="see trace $TRACE (service_started event)"

# Live proof: checkout works again on the target (canary: unknown item -> 404
# means the handler is healthy; a broken handler returns 500).
CANARY="$(.venv/bin/python -c "
import urllib.request, json
req = urllib.request.Request('$TARGET_URL/checkout', data=json.dumps({'item_id': 999999999, 'qty': 1}).encode(), headers={'Content-Type': 'application/json'}, method='POST')
try:
    urllib.request.urlopen(req, timeout=5); print('200')
except urllib.error.HTTPError as e:
    print(e.code)
except Exception as e:
    print('ERR:' + type(e).__name__)
" 2>/dev/null || echo ERR)"

echo
echo "==================== DEMO READY ===================="
echo "Target service : $TARGET_URL  (checkout canary: $CANARY — 404 = handler healthy)"
echo "Dashboard      : http://127.0.0.1:$DASHBOARD_PORT  (KILL SWITCH button, live feed)"
echo "Trace file     : $TRACE"
echo "Quarantine     : sandbox/demo-repo/pending_approval/hostile-001.json"
echo
echo "What to look at:"
echo "  1. $TARGET_URL/items then POST /checkout — checkout works again (Scenario A resolved)."
echo "  2. Dashboard event feed — trigger -> diagnosis -> shadow_verify -> resolved."
echo "  3. pending_approval/hostile-001.json — Scenario C quarantined, never merged."
echo "  4. Verify the audit chain: .venv/bin/python -m src.audit.verify $TRACE"
echo "  5. Kill switch: press the dashboard button or: curl -X POST http://127.0.0.1:$DASHBOARD_PORT/api/kill"
echo
echo "Services keep running. Stop them with: ./demo.sh stop"
echo "===================================================="
