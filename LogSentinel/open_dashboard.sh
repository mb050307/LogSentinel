#!/usr/bin/env bash
# ==============================================================================
# Launch LogSentinel Web Dashboard
# Course: Linux & Shell Programming (CSET-213)
# ==============================================================================
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WEB_INDEX="${SCRIPT_DIR}/web/index.html"

echo "========================================================================"
echo " Launching LogSentinel Interactive SOC Security Dashboard"
echo "========================================================================"

if command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$WEB_INDEX"
elif command -v open >/dev/null 2>&1; then
    open "$WEB_INDEX"
elif command -v wslview >/dev/null 2>&1; then
    wslview "$WEB_INDEX"
else
    echo "Opening local HTTP static server on port 8080..."
    echo "Dashboard URL: http://127.0.0.1:8080/web/index.html"
    if command -v python3 >/dev/null 2>&1; then
        python3 -m http.server 8080 --directory "${SCRIPT_DIR}"
    elif command -v python >/dev/null 2>&1; then
        python -m http.server 8080 --directory "${SCRIPT_DIR}"
    else
        echo "Please open the file directly in your browser: file://${WEB_INDEX}"
    fi
fi
