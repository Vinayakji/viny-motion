# viny-motion MCP Server — Android Testing Integration

The repository bundles a Model Context Protocol server so AI clients can drive
Android APK security testing through structured tools instead of ad-hoc shell
commands. The server is implemented in `extras/viny-motion-mcp/` and speaks MCP
over **stdio**; it supports both the MCP Python SDK 1.x (`FastMCP`) and 2.x
(`MCPServer`).

```mermaid
flowchart LR
    C[MCP client<br/>opencode / Cline / Claude] -->|stdio JSON-RPC| S[mcp_server.py<br/>74 tools]
    S --> T[pipeline_tools.py]
    T --> CORE[pt_core.py<br/>auth gate · adb · emulator]
    T --> ST[pt_static.py<br/>aapt/jadx/secrets/native]
    T --> DY[pt_dynamic.py<br/>Frida/objection/storage/traffic]
    T --> DZ[pt_drozer.py<br/>drozer · phases · reports]
    T --> FD[pt_findings.py<br/>findings/findings.json]
    CORE --> E[extras/viny-motion-emu.sh<br/>AOSP/QEMU emulator]
    CORE --> A[adb → device/emulator]
    ST --> TC[jadx · aapt · apktool · semgrep]
    DY --> FT[objection · frida · sqlite3]
    DZ --> DR[drozer console · openssl]
    FD --> FB[lib/findings.sh fadd]
    DZ --> PH[phases/*.sh]
```

## Layout

```
extras/viny-motion-mcp/
├── mcp_server.py      # MCP stdio server (74 tool wrappers + error envelope)
├── pipeline_tools.py  # public backend facade
├── pt_core.py         # config/auth, run dir, command/adb/emulator helpers
├── pt_static.py       # static analysis, secrets, native libs, code scan, Semgrep
├── pt_dynamic.py      # app lifecycle, proxy, logcat, objection/Frida, storage, traffic
├── pt_drozer.py       # drozer, SSL helpers, pipeline phases, DAST, reports, full pentest
├── pt_findings.py     # findings DB add/list/summary/status
├── mcp_call.py        # shell CLI to list/call MCP tools
├── install.sh         # register 'genymotion' in opencode + Cline
└── README.md          # client configuration + quick start
```

## Authorization gate

Every target- or device-touching tool calls the same gate as `lib/scope_gate.sh`:
`target.authorization_ref` in `config/target.yaml` must be non-empty and not start
with a placeholder (`TODO`, `change me`, `REPLACE`, `FILL`). Read-only meta tools
(`check_authorization`, `get_target_config`, `device_list`, `device_status`,
`emulator_info`, `frida_list_scripts`, `list_pipeline_phases`, `list_findings`,
`get_findings_summary`, `get_api_endpoints`, `drozer_server_status`,
`drozer_ssl_show`) remain available for inspection.

Refusals and tool failures are returned as `{"ok": false, "error": "..."}`; the
first tool call to inspect is always `check_authorization`.

## Run directory and artifacts

- Default: `<repo>/reports/mcp_<YYYYmmdd_HHMMSS>/` per server process.
- Override with `VINY_MCP_RUN_DIR` (or `REUSE_RUN_DIR` when launched from a phase).
- Artifacts keep the pipeline-compatible layout: `static/`, `decompile/`,
  `code_analysis/`, `semgrep/`, `storage/`, `traffic/`, `drozer_mcp/`, `objection/`,
  `frida/`, `screenshots/`, `REPORT.md`, `ASSESS_REPORT.md`, `summary.json`.
- Findings go to `findings/findings.json` through `fadd`, matching the shell pipeline.

## Configuration resolution

| Setting | Source |
|---------|--------|
| Target config | `TARGET_CONFIG` / `VINY_MCP_TARGET_CONFIG` → `<repo>/config/target.yaml` |
| Emulator root profile | `VINY_AVD` (default `viny-motion`), `VINY_SERIAL` (default `emulator-5554`), `ANDROID_HOME`/`ANDROID_SDK_ROOT`/`~/android-sdk`; `viny-motion.device_name` used as default adb serial |
| Emulator play profile | `VINY_PLAY_AVD` (default `viny-motion-play`), `VINY_PLAY_SERIAL` (default `emulator-5556`) |
| Ramdisk overrides | `VINY_RAMDISK` (root profile), `VINY_PLAY_RAMDISK` (play profile, for Magisk-patched ramdisk) |
| APK / package | tool arguments override `apk.path` / `apk.package_name` in config |
| Proxy | tool arguments override `proxy.host` / `proxy.port` in config |
| ADB / jadx | `ADB_BIN`, `JADX_BIN`, then SDK/PATH |

## Two emulator profiles (rooted + Play Store)

`extras/setup-custom-emulator.sh` provisions **two** AVDs. The MCP server and emulator
driver manage both by profile:

| Profile | AVD | Serial | Image | Root |
|---------|-----|--------|-------|------|
| `root` (default) | `viny-motion` | `emulator-5554` | `google_apis` (userdebug) | ✅ auto `adb root` on start (uid=0 verified) |
| `play` | `viny-motion-play` | `emulator-5556` | `google_apis_playstore` (user build) | ❌ native `adb root` refused; use Magisk-patched ramdisk (`VINY_PLAY_RAMDISK`) if root is required |
| `all` | both | both | both | root profile rooted; play profile user build (unless Magisk ramdisk) |

- `emulator_start(profile="root")` (default) boots `viny-motion` and **auto-roots it** —
  Frida/objection/drozer/Burp CA work immediately. `emulator_start(profile="play")` boots
  the Play Store AVD. `emulator_start(profile="all")` boots both.
- `device_status(profile=None|"root"|"play"|"all")` reports online/rooted/model/Android info
  per profile. `emulators_list` shows both AVDs, serials, presence, running and root state.
- `emulator_root(profile="root"|"play"|"all")` retries `adb root` and verifies uid=0; on
  `play` it returns `ok:false` + the Magisk hint when the AVD is unrooted.
- `full_dynamic_analysis` starts the **root** profile (with auto-root) when no device is
  online, and attempts to root an online unrooted root-profile emulator before testing.
- Shell driver equivalents: `./extras/viny-motion-emu.sh start [root|play|all]`,
  `status [root|play|all]`, `profiles`, `stop [root|play|all]`, `root [root|play]`.
  `VINY_AVD`/`VINY_SERIAL` still override the root profile for custom images (e.g. API 35).

## Tool catalog

Names below are the MCP tool names. Clients that prefix by server name expose them
as `genymotion_<name>` (Cline/opencode).

### Target, emulator and adb (13)

| Tool | Parameters | Description |
|------|------------|-------------|
| `check_authorization` | — | Authorization gate status + `authorization_ref` |
| `get_target_config` | — | Sanitized config (target, apk, emulator, proxy, auth header names) |
| `device_list` | — | `adb devices -l` parsed |
| `device_status` | `profile: str?` | Per-profile (or default) online/rooted state, model, Android version/SDK, ABI, shell id, driver output |
| `emulators_list` | — | List both profiles (`root`/`play`), AVD presence, serial, running and root state |
| `emulator_start` | `profile: str="root"`, `auto_root: bool=true` | Boot root (default, auto adb root), play, or both (`all`) AVDs |
| `emulator_stop` | `profile: str="root"` | Stop root, play, or all emulators |
| `emulator_root` | `profile: str="root"` | `adb root` + uid=0 verification for root, play, or all (play needs Magisk ramdisk) |
| `emulator_info` | — | Driver info + device properties |
| `emulator_fix_keyboard` | `reset: bool=false` | Fix soft keyboard not opening (`--reset` clears Gboard state) |
| `emulator_screenshot` | `path: str?` | Capture PNG into the run directory (or given path) |
| `emulator_snapshot_save` | `name: str` | Save AVD snapshot |
| `emulator_snapshot_load` | `name: str` | Restore AVD snapshot |

### App and device control (9)

| Tool | Parameters | Description |
|------|------------|-------------|
| `install_apk` | `apk_path: str?` | `adb install -r` (defaults to config APK) |
| `uninstall_app` | `package: str?` | `adb uninstall` |
| `launch_app` | `package: str?` | Resolve launcher activity and `am start` (monkey fallback) |
| `stop_app` | `package: str?` | `am force-stop` |
| `clear_app_data` | `package: str?` | `pm clear` |
| `set_proxy` | `host: str?`, `port: int?` | Set device global `http_proxy` (defaults: config proxy) |
| `clear_proxy` | — | Clear device global `http_proxy` |
| `adb_shell` | `command: str`, `timeout: int=60` | Execute shell command on the device |
| `logcat` | `package: str?`, `lines: int=200`, `level: str?`, `clear: bool=false`, `duration: int?` | Dump or timed capture of logcat |

### Static analysis (12)

| Tool | Parameters | Description |
|------|------------|-------------|
| `apk_metadata` | `apk_path: str?` | aapt/aapt2 metadata (package, version, SDKs, permissions, ABIs) + zip structure |
| `decompile_apk` | `apk_path: str?`, `output_dir: str?`, `use_apktool: bool=false`, `force: bool=false` | jadx decompile (+ optional apktool) |
| `analyze_manifest` | `apk_path: str?` | Parsed manifest: app flags, permissions, components, exported items, deep links |
| `list_exported_components` | `apk_path: str?` | Exported activities/services/receivers/providers + deep links |
| `extract_secrets` | `target: str?`, `apk_path: str?`, `min_severity: str="INFO"`, `max_findings: int=100` | Master secrets scanner over decompiled sources/dir/APK |
| `sast_secrets_scan` | `target: str?`, `apk_path: str?`, `min_severity: str="INFO"`, `max_findings: int=200` | Same scanner with JSON summary |
| `sast_credential_keywords` | `target: str?`, `apk_path: str?`, `max_results: int=200` | gitleaks-style credential keyword regex scan |
| `analyze_native_libs` | `apk_path: str?`, `max_strings: int=200` | Extract `.so` files and filter sensitive strings |
| `search_code` | `query: str`, `target: str?`, `apk_path: str?`, `use_regex: bool=false`, `max_results: int=100` | Search decompiled sources/resources |
| `run_semgrep` | `target: str?`, `apk_path: str?` | Run MASTG-aligned `extras/semgrep/semgrep-scan.py` |
| `deep_code_analysis` | `target: str?`, `apk_path: str?` | 10-category deep code scan (sinks, HTTP clients, secrets, logging, crypto, WebView, IPC, SQL) |
| `full_static_analysis` | `apk_path: str?`, `record_findings: bool=true`, `include_deep_code: bool=true` | Orchestrates metadata → decompile → manifest → secrets → credentials → URLs/hosts → native → deep code, adds findings |

When `target` is omitted, static tools use the latest decompiled jadx output in the
run directory or decompile the APK (explicit `target` or config `apk.path`).

### Dynamic instrumentation (8)

| Tool | Parameters | Description |
|------|------------|-------------|
| `objection_command` | `package: str?`, `command: str`, `timeout: int=60` | `objection -g pkg explore --startup-command` |
| `objection_ssl_pinning_bypass` | `package: str?`, `timeout: int=60` | `android sslpinning disable` |
| `objection_root_bypass` | `package: str?`, `timeout: int=60` | `android root disable` |
| `ssl_pinning_bypass` | `package: str?`, `method: str="objection"`, `duration: int=10` | objection or Frida (`method="frida"`, `ssl-pinning-bypass.js`) |
| `root_bypass` | `package: str?`, `method: str="objection"`, `duration: int=10` | objection or Frida (`root-detection-bypass.js`) |
| `frida_ps` | — | `frida-ps -U` |
| `frida_list_scripts` | — | List bundled `extras/frida-scripts/*.js` |
| `frida_run_script` | `package: str?`, `script: str="ssl-pinning-bypass.js"`, `spawn: bool=true`, `duration: int=10`, `extra_args: str=""` | Inject a built-in/path script, capture output for `duration` seconds |

### Storage, traffic and dynamic flow (8)

| Tool | Parameters | Description |
|------|------------|-------------|
| `dump_storage` | `package: str?`, `record_findings: bool=true` | Pull shared_prefs/databases/files, parse prefs, flag sensitive keys, check permissions/external data, add findings |
| `read_shared_prefs` | `package: str?` | Pull + parse SharedPreferences XML |
| `list_databases` | `package: str?` | Pull SQLite files and list tables |
| `list_app_files` | `package: str?`, `subdir: str=""` | List app-private files |
| `query_database` | `package: str?`, `database: str?`, `query: str`, `limit: int=100` | Read-only SQL query on a pulled DB |
| `capture_traffic` | `package: str?`, `duration: int=15`, `proxy_host: str?`, `proxy_port: int?`, `use_proxy: bool=true`, `clear_proxy_after: bool=true`, `record_findings: bool=true` | Set proxy, launch app, capture logcat, extract endpoints/hosts/methods/sensitive lines, clear proxy |
| `get_api_endpoints` | `path: str?`, `max_results: int=500` | Read endpoints from this or the latest traffic capture |
| `full_dynamic_analysis` | `package: str?`, `apk_path: str?`, `capture_seconds: int=15`, `dump_storage_data: bool=true`, `bypass: bool=true`, `use_proxy: bool=true`, `record_findings: bool=true` | Boot device if needed → install → launch → SSL/root bypass → traffic capture → storage dump |

### Drozer (15)

| Tool | Parameters | Description |
|------|------------|-------------|
| `drozer_server_start` | — | Launch drozer agent, `adb forward tcp:31415`, verify listening |
| `drozer_server_status` | — | Agent package, forward entry, port 31415 listening state |
| `drozer_console_command` | `command: str`, `timeout: int=90` | Run any console command (module name alone gets `run ` prefix) |
| `drozer_enumerate_app` | `package: str?` | Package info, attack surface, manifest, activities, services, providers, receivers, URIs |
| `drozer_full_scan` | `package: str?`, `run_modules: bool=true`, `export_results: bool=true` | Enumeration + provider scanners (injection/traversal/file/blob) + findings |
| `drozer_run_all_modules` | `package: str?` | Same full module set with findings enabled |
| `drozer_exploit_list` | — | List `exploit.*` modules from `list` |
| `drozer_exploit_info` | `exploit_name: str` | `module info` (fallback `help`) for a module |
| `drozer_exploit_build` | `exploit_name: str`, `arguments: str=""` | Execute a drozer module/exploit via `run <name> ...` |
| `drozer_payload_generate` | `payload_type: str="drozer"`, `server: str="127.0.0.1"`, `port: int=31415` | Generate drozer connection/payload profile (forward/reverse + console command) |
| `drozer_ssl_create` | `ssl_type: str="ca"`, `common_name: str`, `days: int=365` | Create CA/server/client test certs with openssl |
| `drozer_ssl_show` | — | Show generated certs (subject/issuer/dates) |
| `drozer_module_search` | `query: str` | Search drozer module repository |
| `drozer_module_list_categories` | — | Group installed/listed modules by category |
| `drozer_module_install` | `module_name: str` | Install a drozer module |

Drozer console sessions are run through `script`/pty (same mechanism as phase 03),
with command echo lines and ANSI sequences cleaned before signal detection.

### Findings, reporting and pipeline (9)

| Tool | Parameters | Description |
|------|------------|-------------|
| `add_finding` | `title`, `severity`, `confidence="PROBABLE"`, `cwe`, `owasp`, `cvss?`, `remediation?`, `component?`, `tags?`, `refs?`, `screenshot?`, `evidence?` | Add finding via `fadd` into `findings/findings.json` |
| `list_findings` | `severity?`, `status?`, `confidence?`, `limit=200` | Filter findings |
| `get_findings_summary` | — | Counts by severity/status/confidence, average CVSS |
| `update_finding_status` | `finding_id`, `status` | Set `open/confirmed/false-positive/fixed/deferred/accepted` |
| `generate_report` | `run_dir_override?` | Run phase 08 → `REPORT.md`, `ASSESS_REPORT.md`, `summary.json` |
| `list_pipeline_phases` | — | List `phases/*.sh` |
| `run_pipeline_phase` | `phase`, `run_dir_override?`, `timeout=1200` | Run a phase script with `REUSE_RUN_DIR` + staged `app.apk` |
| `run_dast` | `endpoints_file?`, `deep: bool=false`, `timeout: int=900` | Run phase 18 smart DAST (SQLi/XSS/SSRF/CMDi/IDOR/SSTI/LFI/Open Redirect/NoSQLi/JWT/Mass Assignment + chaining) |
| `full_pentest` | `apk_path?`, `package?`, `dynamic: bool=true`, `record_findings: bool=true` | Static → dynamic → report orchestration with per-step summaries |

## CLI bridge (`mcp_call.py`)

Used by `phases/03b_dynamic_drozer_mcp.sh` and handy for shell work:

```bash
python3 extras/viny-motion-mcp/mcp_call.py --list
python3 extras/viny-motion-mcp/mcp_call.py check_authorization
python3 extras/viny-motion-mcp/mcp_call.py drozer_full_scan --args-json '{"package":"com.example.app"}'
python3 extras/viny-motion-mcp/mcp_call.py emulator_screenshot path=shot.png
```

It spawns the server over stdio, calls the named tool, prints the result text and
exits non-zero on protocol errors or `{"ok": false}` results.

## Pipeline integration

- **Phase 03b** (`phases/03b_dynamic_drozer_mcp.sh`) now executes real MCP tool calls:
  `drozer_server_start` then `drozer_full_scan` with the configured package. It writes
  `reports/run_<ts>/drozer_mcp/mcp_full_scan.json` (plus `drozer` scan artifacts) and
  records SUSPECTED findings. If the MCP SDK or drozer agent is missing it prints the
  install hint and exits cleanly with the reference document, leaving phase 03 as the
  shell fallback.
- **Phase 08 / report tools** read the shared `findings/findings.json`, so MCP-recorded
  findings appear in pipeline reports and retest flows.
- **`full_pentest`** mirrors the common `all` flow for interactive use without invoking
  the strict `run.sh check` preflight; `run_pipeline_phase` is available when you want
  exact shell-phase behavior.

## Security notes

- The gate refuses to run without an explicit written-scope statement; do not bypass
  it or store real scope credentials in git-tracked files (`config/target.yaml` is
  gitignored in deployments; the committed template contains placeholders).
- `get_target_config` redacts auth JWT/header values (only header names are returned).
- `adb_shell`, Frida scripts, objection commands, and drozer exploits are powerful:
  use only on authorized targets and your own test accounts.
- Findings from scanner heuristics (drozer/SAST/DAST) are marked `SUSPECTED`/`PROBABLE`;
  confirm manually before reporting.

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| `APK not found: /path/to/app.apk` | Set `apk.path` in `config/target.yaml` or pass `apk_path=` |
| `APK not found` / config missing errors | Pass explicit `apk_path` / `package` args or edit `config/target.yaml` |
| `No Android device/emulator online` | `./extras/viny-motion-emu.sh start` (root profile, auto-roots) or MCP `emulator_start` |
| Play Store AVD not rooted | Expected for production image: use `emulator_start profile=root`, or boot play with `VINY_PLAY_RAMDISK=/path/ramdisk-magisk.img` |
| `AVD 'viny-motion' not found` | Provision both AVDs: `./extras/setup-custom-emulator.sh` |
| `jadx`/`apktool` errors | `sudo apt install jadx apktool`; manifest analysis needs one of them |
| `drozer not found` / agent missing | `pip install drozer`; install `drozer-agent.apk` (`com.withsecure.dz`) |
| `objection not found` / `frida` missing | `pip install objection frida-tools` |
| `mcp` import error in phase 03b | `pip install 'mcp>=1.2'` or `./extras/viny-motion-mcp/install.sh` |
| Tool response `MCP error -32602` | Check tool arguments against `python3 extras/viny-motion-mcp/mcp_call.py --list` / this table |
