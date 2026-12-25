#!/usr/bin/env bash
PIPELINE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# 03b_dynamic_drozer_mcp.sh - Drozer via the bundled viny-motion MCP server
# Invokes the MCP tools (extras/viny-motion-mcp/mcp_server.py) through mcp_call.py.
# Falls back to the shell phase (03_dynamic_drozer.sh) / reference docs if the
# MCP SDK or drozer agent is unavailable.
PROFILE_PHASE="03b_dynamic_drozer_mcp"
source "$PIPELINE_ROOT/lib/common.sh"
source "$PIPELINE_ROOT/lib/findings.sh"

PKG="$(tget apk package_name)"
[ -z "$PKG" ] && { err "No package_name in config"; exit 1; }

cd "$RUN_DIR" || exit 1
info "Drozer MCP testing on $PKG"

DROZER_DIR="$RUN_DIR/drozer_mcp"
MCP_DIR="$PIPELINE_ROOT/extras/viny-motion-mcp"
MCP_CALL="$MCP_DIR/mcp_call.py"
MCP_SERVER="$MCP_DIR/mcp_server.py"
mkdir -p "$DROZER_DIR"

info "[step-1/4] Writing MCP command reference document"
cat > "$DROZER_DIR/MCP_COMMANDS.md" <<'EOF'
# Drozer MCP Commands for viny-motion Pipeline

Server: `genymotion` (bundled at extras/viny-motion-mcp/mcp_server.py, stdio)

## Setup
drozer_server_start
drozer_server_status

## Enumeration
drozer_enumerate_app package=com.example.app
drozer_console_command command="run app.package.manifest com.example.app"
drozer_console_command command="run app.activity.info -a com.example.app"
drozer_console_command command="run app.service.info -a com.example.app"
drozer_console_command command="run app.provider.info -a com.example.app"
drozer_console_command command="run app.broadcast.info -a com.example.app"
drozer_console_command command="run app.provider.find -a com.example.app"

## Scanners
drozer_console_command command="run scanner.provider.injection -a com.example.app"
drozer_console_command command="run scanner.provider.traversal -a com.example.app"
drozer_console_command command="run scanner.provider.file -a com.example.app"
drozer_console_command command="run scanner.provider.blob -a com.example.app"

## Exploitation
drozer_console_command command="run app.provider.query content://com.example.app/"
drozer_console_command command="run app.provider.query content://com.example.app/ --where '1=1'"
drozer_console_command command="run app.broadcast.send --component com.example.app --action android.intent.action.BOOT_COMPLETED"
drozer_console_command command="run app.service.send --component com.example.app/.MainService --extra string password test"

## Payloads & Exploits
drozer_exploit_list
drozer_exploit_info exploit_name="exploit.remote.browser.addjavascriptinterface"
drozer_exploit_build exploit_name="exploit.remote.browser.addjavascriptinterface"
drozer_payload_generate payload_type="drozer" server="10.0.0.1" port="31415"

## SSL & Certs
drozer_ssl_create ssl_type="ca"
drozer_ssl_show

## Full Scan
drozer_full_scan package="com.example.app" run_modules=true export_results=true
drozer_run_all_modules package="com.example.app"

## Module Management
drozer_module_search query="provider"
drozer_module_list_categories
drozer_module_install module_name="scanner.provider.injection"
EOF
ok "  MCP command reference written to $DROZER_DIR/MCP_COMMANDS.md"

info "[step-2/4] Checking MCP server runtime (mcp SDK + bundled server)"
MCP_PY="${PYTHON_BIN:-python3}"
if ! "$MCP_PY" -c "import mcp" >/dev/null 2>&1; then
  warn "  Python MCP SDK not installed (pip install 'mcp>=1.2')"
  warn "  Run: ./extras/viny-motion-mcp/install.sh  (or pip install mcp)"
  warn "  Falling back to reference-only mode; shell drozer phase is 03_dynamic_drozer"
  ok "  Reference docs at $DROZER_DIR/MCP_COMMANDS.md"
  exit 0
fi
if [ ! -f "$MCP_CALL" ] || [ ! -f "$MCP_SERVER" ]; then
  warn "  Bundled viny-motion MCP server not found at $MCP_DIR"
  exit 0
fi
ok "  MCP server found: $MCP_SERVER"

export TARGET_CONFIG="${CONFIG:-$PIPELINE_ROOT/config/target.yaml}"
export VINY_MCP_RUN_DIR="$RUN_DIR"

info "[step-3/4] Starting drozer agent via MCP (drozer_server_start)"
if "$MCP_PY" "$MCP_CALL" drozer_server_start > "$DROZER_DIR/mcp_server_start.json" 2>&1; then
  ok "  drozer server ready (MCP)"
else
  warn "  MCP drozer_server_start failed (agent/device not ready?) — see $DROZER_DIR/mcp_server_start.json"
  warn "  Ensure drozer-agent is installed on the device; shell fallback: ./run.sh 03_dynamic_drozer"
  exit 0
fi

info "[step-4/4] Running drozer full scan via MCP (drozer_full_scan)"
SCAN_ARGS=$(jq -cn --arg pkg "$PKG" '{package: $pkg, run_modules: true, export_results: true}')
if "$MCP_PY" "$MCP_CALL" drozer_full_scan --args-json "$SCAN_ARGS" > "$DROZER_DIR/mcp_full_scan.json" 2>&1; then
  SIGNALS="$(jq -r '.signal_counts // {} | to_entries | map("\(.key)=\(.value)") | join(" ")' "$DROZER_DIR/mcp_full_scan.json" 2>/dev/null || echo "")"
  FCOUNT="$(jq -r '(.findings_added // []) | length' "$DROZER_DIR/mcp_full_scan.json" 2>/dev/null || echo 0)"
  ok "  MCP drozer full scan complete — signals: ${SIGNALS:-none} | findings added: ${FCOUNT:-0}"
  [ -f "$DROZER_DIR/scan.json" ] && ok "  Scan detail: $DROZER_DIR/scan.json"
else
  warn "  MCP drozer_full_scan failed — see $DROZER_DIR/mcp_full_scan.json"
  warn "  Shell fallback: ./run.sh 03_dynamic_drozer"
fi

ok "Drozer MCP phase complete -> $DROZER_DIR"
fsnapshot
