# viny-motion MCP Server — Android APK testing tools

Bundled MCP (Model Context Protocol) server that exposes the viny-motion Android
APK pentesting capabilities over **stdio** so AI clients (opencode, Cline,
Claude Code, any MCP client) can drive Android testing interactively.

**74 tools** covering emulator/adb control (including the two bundled AVD profiles —
auto-rooted `viny-motion` and Play Store `viny-motion-play`), static analysis
(jadx/aapt/secrets/native libs), dynamic instrumentation (Frida/objection), storage and
traffic capture, drozer IPC testing, findings/reporting, and pipeline phases.

> **Authorized engagements only.** Every target/device tool enforces the same
> authorization gate as the shell pipeline: `target.authorization_ref` must be
> set in `config/target.yaml` (placeholder values are refused).

## Files

| File | Role |
|------|------|
| `mcp_server.py` | MCP server entrypoint (stdio). Works with MCP Python SDK 1.x (`FastMCP`) and 2.x (`MCPServer`). |
| `pipeline_tools.py` | Public backend facade imported by `mcp_server.py`. |
| `pt_core.py` | Config/auth gate, run dirs, process helpers, adb + emulator driver wrappers. |
| `pt_static.py` | APK metadata, decompile, manifest/component analysis, secrets scan, native libs, code search, Semgrep, full static flow. |
| `pt_dynamic.py` | App lifecycle, proxy, logcat, objection, Frida, storage dump, traffic capture, full dynamic flow. |
| `pt_drozer.py` | Drozer agent/console/scanners/exploits/modules, SSL helpers, pipeline phases, DAST, reports, full pentest. |
| `pt_findings.py` | Findings DB (`findings/findings.json` via `lib/findings.sh fadd`) and summary/status tools. |
| `mcp_call.py` | CLI to list/call MCP tools from bash or pipeline phases (used by phase 03b). |
| `install.sh` | Install MCP SDK check and register server `genymotion` in opencode and Cline configs. |

## Requirements

- Python 3.11+ and MCP Python SDK: `pip install 'mcp>=1.2'`
- Android side: `adb` (Android SDK platform-tools) and optionally the custom emulator
  (`./extras/setup-custom-emulator.sh`), `jadx`/`apktool`, `frida`, `objection`, `drozer`,
  `openssl`, `jq`
- `config/target.yaml` with `target.authorization_ref` set (required; target tools refuse without it)

## Quick start

```bash
pip install 'mcp>=1.2'          # or ./setup.sh (checks everything)
./extras/viny-motion-mcp/install.sh   # register 'genymotion' in opencode + Cline

python3 extras/viny-motion-mcp/mcp_call.py --list
python3 extras/viny-motion-mcp/mcp_call.py check_authorization
python3 extras/viny-motion-mcp/mcp_call.py emulators_list
python3 extras/viny-motion-mcp/mcp_call.py emulator_start profile=root   # boots + adb roots viny-motion
python3 extras/viny-motion-mcp/mcp_call.py full_static_analysis apk_path=/path/to/app.apk
```

The repo also ships `opencode.json` so opencode launched from the repo root picks
up server `genymotion` automatically.

## Client configuration

### opencode (project — already included at repo root `opencode.json`)

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "genymotion": {
      "type": "local",
      "command": ["python3", "extras/viny-motion-mcp/mcp_server.py"],
      "enabled": true,
      "timeout": 300000
    }
  }
}
```

For the global config (`~/.config/opencode/opencode.json`) use the absolute path:

```jsonc
"genymotion": {
  "type": "local",
  "command": ["/usr/bin/python3", "/path/to/viny-motion/extras/viny-motion-mcp/mcp_server.py"],
  "enabled": true,
  "timeout": 300000,
  "environment": { "TARGET_CONFIG": "/path/to/viny-motion/config/target.yaml" }
}
```

### Cline (`~/.cline/data/settings/cline_mcp_settings.json`)

```jsonc
"genymotion": {
  "command": "/usr/bin/python3",
  "args": ["/path/to/viny-motion/extras/viny-motion-mcp/mcp_server.py"],
  "env": { "TARGET_CONFIG": "/path/to/viny-motion/config/target.yaml" },
  "disabled": false,
  "autoApprove": []
}
```

The server name is `genymotion`; clients prefix tool names as `genymotion_<tool>`
(e.g. `genymotion_full_static_analysis`, `genymotion_drozer_full_scan`), matching
the identifiers used in `phases/03b_dynamic_drozer_mcp.sh`.

## Environment variables

| Variable | Default | Purpose |
|----------|---------|---------|
| `TARGET_CONFIG` (or `VINY_MCP_TARGET_CONFIG`) | `<repo>/config/target.yaml` | Target config path (authorization + target values) |
| `VINY_MCP_RUN_DIR` / `REUSE_RUN_DIR` | `<repo>/reports/mcp_<timestamp>` | Artifact/run directory for the MCP session |
| `ADB_BIN` | SDK platform-tools / PATH | Explicit adb binary |
| `ANDROID_HOME` / `ANDROID_SDK_ROOT` | `~/android-sdk` | Android SDK location (emulator driver + adb) |
| `ANDROID_SERIAL` | from config `viny-motion.device_name` | Target adb serial |
| `VINY_AVD` / `VINY_SERIAL` | `viny-motion` / `emulator-5554` | Root-profile AVD and serial (default, auto-rooted) |
| `VINY_PLAY_AVD` / `VINY_PLAY_SERIAL` | `viny-motion-play` / `emulator-5556` | Play Store profile AVD and serial |
| `VINY_RAMDISK` / `VINY_PLAY_RAMDISK` | unset | Optional custom/Magisk-patched ramdisk for root/play profile |
| `JADX_BIN` | PATH | Explicit jadx binary |

## Emulator profiles (two AVDs)

The repo provisions two AVDs (`extras/setup-custom-emulator.sh`): `viny-motion`
(`google_apis` userdebug, rootable) and `viny-motion-play` (Play Store user build).
MCP `emulator_start` defaults to `profile="root"` and auto-runs `adb root` (verified
uid=0). `profile="play"` boots the Play Store AVD (no native adb root; boot with a
Magisk-patched ramdisk via `VINY_PLAY_RAMDISK` to root it). `profile="all"` starts both.
Use `emulators_list` to see AVDs/serials/running/root state, and `device_status profile=all`
or `device_status profile=play` for per-profile state. Dynamic flows (`full_dynamic_analysis`)
auto-start and root the root profile when no device is online.

## Tool groups (74 tools)

| Group | Tools |
|-------|-------|
| Target/emulator/adb (13) | `check_authorization`, `get_target_config`, `device_list`, `device_status`, `emulators_list`, `emulator_start`, `emulator_stop`, `emulator_root`, `emulator_info`, `emulator_fix_keyboard`, `emulator_screenshot`, `emulator_snapshot_save`, `emulator_snapshot_load` |
| App/device control (9) | `install_apk`, `uninstall_app`, `launch_app`, `stop_app`, `clear_app_data`, `set_proxy`, `clear_proxy`, `adb_shell`, `logcat` |
| Static analysis (12) | `apk_metadata`, `decompile_apk`, `analyze_manifest`, `list_exported_components`, `extract_secrets`, `sast_secrets_scan`, `sast_credential_keywords`, `analyze_native_libs`, `search_code`, `run_semgrep`, `deep_code_analysis`, `full_static_analysis` |
| Dynamic instrumentation (8) | `objection_command`, `objection_ssl_pinning_bypass`, `objection_root_bypass`, `ssl_pinning_bypass`, `root_bypass`, `frida_ps`, `frida_list_scripts`, `frida_run_script` |
| Storage/traffic/dynamic (8) | `dump_storage`, `read_shared_prefs`, `list_databases`, `list_app_files`, `query_database`, `capture_traffic`, `get_api_endpoints`, `full_dynamic_analysis` |
| Drozer (15) | `drozer_server_start`, `drozer_server_status`, `drozer_console_command`, `drozer_enumerate_app`, `drozer_full_scan`, `drozer_run_all_modules`, `drozer_exploit_list`, `drozer_exploit_info`, `drozer_exploit_build`, `drozer_payload_generate`, `drozer_ssl_create`, `drozer_ssl_show`, `drozer_module_search`, `drozer_module_list_categories`, `drozer_module_install` |
| Findings/report (5) | `add_finding`, `list_findings`, `get_findings_summary`, `update_finding_status`, `generate_report` |
| Pipeline/DAST (4) | `list_pipeline_phases`, `run_pipeline_phase`, `run_dast`, `full_pentest` |

Full parameter reference: [`docs/mcp-server.md`](../../docs/mcp-server.md).

## Behaviour notes

- **Run directory:** artifacts go to `reports/mcp_<timestamp>/` (or `VINY_MCP_RUN_DIR`).
  When invoked from a pipeline phase, `REUSE_RUN_DIR` is inherited so artifacts land
  in that phase's run directory.
- **Findings:** `add_finding` and automatic findings from static/dynamic/storage/traffic/
  drozer tools write to `findings/findings.json` via `lib/findings.sh fadd`, so the
  same reporting and retest logic applies. `generate_report` invokes phase 08 and
  writes `REPORT.md`, `ASSESS_REPORT.md` and `summary.json`.
- **Errors:** tools never crash the server; failures return `{"ok": false, "error": "..."}`.
- **Missing tools:** commands return actionable errors (e.g. install hints) instead of raising.
- **Phase 03b:** `phases/03b_dynamic_drozer_mcp.sh` calls `mcp_call.py` (`drozer_server_start`
  then `drozer_full_scan`) and falls back to the reference/phase 03 shell flow when the
  MCP SDK or drozer agent is unavailable.
- **CLI smoke test:** `python3 extras/viny-motion-mcp/mcp_call.py --list` lists all 74 tools.
