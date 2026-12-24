#!/usr/bin/env bash
# Start the liquid-glass WebUI (stdlib only): scenario picker + start/stop,
# realtime KPI via xApp --webui_url (set automatically for sims started
# from the UI). Env: WEBUI_PORT, WEBUI_ENV=auto|vm|ubuntu,
# SUBMGR_DEBUG_URL (default: vm 127.0.0.13:8080, ubuntu 127.0.0.1:8080).
set -euo pipefail
cd "$(dirname "$0")"
ENV="${WEBUI_ENV:-auto}"
if [ "$ENV" = auto ]; then command -v docker >/dev/null && ENV=ubuntu || ENV=vm; fi
if [ "$ENV" = vm ]; then DEF_SUB=http://127.0.0.13:8080; else DEF_SUB=http://127.0.0.1:8080; fi
exec python3 webui/server.py --host 0.0.0.0 --port "${WEBUI_PORT:-8089}" \
  --env "$ENV" --submgr-debug-url "${SUBMGR_DEBUG_URL:-$DEF_SUB}" "$@"
