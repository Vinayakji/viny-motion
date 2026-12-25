#!/usr/bin/env bash
# Register the bundled viny-motion MCP server with opencode and Cline.
# Usage: extras/viny-motion-mcp/install.sh [--no-install-deps]
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
SERVER="$SCRIPT_DIR/mcp_server.py"
PYTHON="${PYTHON_BIN:-$(command -v python3)}"
INSTALL_DEPS=1
[ "${1:-}" = "--no-install-deps" ] && INSTALL_DEPS=0

ok()   { echo "[OK]   $*"; }
warn() { echo "[WARN] $*"; }
info() { echo "[..]   $*"; }

[ -n "$PYTHON" ] || { echo "[FAIL] python3 not found" >&2; exit 1; }
chmod +x "$SERVER" "$SCRIPT_DIR/mcp_call.py" 2>/dev/null || true

if [ "$INSTALL_DEPS" -eq 1 ] && ! "$PYTHON" -c "import mcp" >/dev/null 2>&1; then
  info "Installing MCP Python SDK (mcp)..."
  "$PYTHON" -m pip install --user --quiet "mcp>=1.2" && ok "mcp SDK installed" || warn "pip install mcp failed; install it manually (pip install mcp)"
fi
if "$PYTHON" -c "import mcp" >/dev/null 2>&1; then
  ok "MCP Python SDK importable"
else
  warn "MCP Python SDK not importable yet (pip install 'mcp>=1.2')"
fi

register() {
  "$PYTHON" - "$PYTHON" "$SERVER" "$REPO_ROOT" "$@" <<'PY'
import json
import sys
from pathlib import Path

python_bin, server, repo = sys.argv[1], sys.argv[2], sys.argv[3]
targets = sys.argv[4:]

entry_opencode = {
    "type": "local",
    "command": [python_bin, server],
    "enabled": True,
    "timeout": 300000,
    "environment": {"TARGET_CONFIG": str(Path(repo) / "config" / "target.yaml")},
}
entry_cline = {
    "command": python_bin,
    "args": [server],
    "env": {"TARGET_CONFIG": str(Path(repo) / "config" / "target.yaml")},
    "disabled": False,
    "autoApprove": [],
}


def load_jsonc(path: Path):
    text = path.read_text(errors="ignore")
    try:
        return json.loads(text), True
    except Exception:
        return None, False


def merge(path: Path, key: str, entry: dict, label: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        data, ok = load_jsonc(path)
        if not ok:
            print(f"[WARN] {label}: {path} is not plain JSON (comments?); add the snippet manually")
            print(json.dumps({key: {"genymotion": entry}}, indent=2))
            return
    else:
        data = {}
    servers = data.setdefault(key, {})
    if not isinstance(servers, dict):
        servers = {}
        data[key] = servers
    servers["genymotion"] = entry
    path.write_text(json.dumps(data, indent=2) + "\n")
    print(f"[OK]   registered 'genymotion' in {label}: {path}")


home = Path.home()
opencode_targets = [
    home / ".config" / "opencode" / "opencode.json",
    home / ".config" / "opencode" / "opencode.jsonc",
]
cline_targets = [home / ".cline" / "data" / "settings" / "cline_mcp_settings.json"]

for target in targets:
    if target == "opencode":
        existing = [p for p in opencode_targets if p.is_file()]
        for path in existing or [opencode_targets[0]]:
            merge(path, "mcp", entry_opencode, "opencode")
    elif target == "cline":
        for path in cline_targets:
            merge(path, "mcpServers", entry_cline, "Cline")
PY
}

register opencode cline

echo
ok "viny-motion MCP server: $SERVER"
echo "Quick check:"
echo "  $PYTHON \"$SCRIPT_DIR/mcp_call.py\" --list"
echo "  $PYTHON \"$SCRIPT_DIR/mcp_call.py\" check_authorization"
