#!/usr/bin/env bash
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# Serve the ABISA Dual-Scope web app locally on 127.0.0.1 for macOS and Linux.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT="${PORT:-8765}"
OPEN_BROWSER=1

usage() {
  cat <<'EOF'
Usage: start_scope.sh [--port <port>] [--no-open]

Serves the ABISA Dual-Scope web app over http://127.0.0.1:<port>/ so Chrome/Edge
Web Serial and Web Audio run in a Secure Context.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --port)
      if [[ $# -lt 2 ]]; then
        echo "Error: --port requires a numeric port argument (1..65535)." >&2
        usage >&2
        exit 2
      fi
      PORT="$2"
      shift 2
      ;;
    --no-open)
      OPEN_BROWSER=0
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if ! [[ "${PORT}" =~ ^[0-9]+$ ]] || (( 10#${PORT} < 1 || 10#${PORT} > 65535 )); then
  echo "Error: invalid --port '${PORT}' (expected integer 1..65535)." >&2
  exit 2
fi
PORT=$((10#${PORT}))

PY_BIN="$(command -v python3 || true)"
if [[ -z "${PY_BIN}" ]]; then
  echo "Error: python3 (3.7+) is required by start_scope.sh (or serve ${SCRIPT_DIR} with any static HTTP server)." >&2
  exit 1
fi

BASE_PORT="${PORT}"
if ! PORT="$("${PY_BIN}" - "${BASE_PORT}" <<'PY'
import socket
import sys

base = int(sys.argv[1])
for cand in range(base, min(base + 20, 65536)):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", cand))
            print(cand)
            sys.exit(0)
        except OSError:
            continue
sys.exit(1)
PY
)"; then
  echo "Error: Could not bind any local loopback port starting at ${BASE_PORT} (tried 20 ports)." >&2
  exit 1
fi

URL="http://127.0.0.1:${PORT}/"
echo ""
echo "  ABISA Dual-Scope serving ${SCRIPT_DIR}"
echo "  Open in Chrome or Edge: ${URL}"
echo "  Press Ctrl+C to stop."
echo ""

if [[ "${OPEN_BROWSER}" -eq 1 ]]; then
  (
    sleep 0.4
    if [[ "$(uname -s)" == "Darwin" ]]; then
      open -a "Google Chrome" "${URL}" 2>/dev/null || open "${URL}" 2>/dev/null || true
    elif command -v google-chrome >/dev/null 2>&1; then
      google-chrome "${URL}" >/dev/null 2>&1 &
    elif command -v chromium >/dev/null 2>&1; then
      chromium "${URL}" >/dev/null 2>&1 &
    elif command -v chromium-browser >/dev/null 2>&1; then
      chromium-browser "${URL}" >/dev/null 2>&1 &
    elif command -v microsoft-edge >/dev/null 2>&1; then
      microsoft-edge "${URL}" >/dev/null 2>&1 &
    elif command -v xdg-open >/dev/null 2>&1; then
      xdg-open "${URL}" >/dev/null 2>&1 &
    fi
  ) &
fi

exec "${PY_BIN}" -m http.server "${PORT}" --bind 127.0.0.1 --directory "${SCRIPT_DIR}"
