#!/usr/bin/env bash
# Start the liquid-glass WebUI (stdlib only). Then run the xApp with
#   --webui_url http://<this-host>:8089
# (from the xApp container on the Docker bridge, use the host bridge IP,
#  e.g. http://172.17.0.1:8089 or the host LAN/Tailscale IP).
set -euo pipefail
cd "$(dirname "$0")"
exec python3 webui/server.py --host 0.0.0.0 --port "${WEBUI_PORT:-8089}" \
  --submgr-debug-url "${SUBMGR_DEBUG_URL:-http://127.0.0.1:8080}" "$@"
