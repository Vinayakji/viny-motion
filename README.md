# viny-motion APK Pentesting Pipeline

Automated mobile application security testing pipeline using viny-motion emulator. Covers APK acquisition → static analysis → dynamic instrumentation → traffic capture → findings reporting.

> **Authorized engagements only.** Always obtain written scope before testing any application.

---

## Pipeline Overview

```mermaid
flowchart TD
    APK[Target APK] --> RUN[./run.sh all]
    RUN --> GATE{Authorization Gate<br/>lib/scope_gate.sh}
    GATE -- "no written scope" --> REFUSE[REFUSED — will not run]
    GATE -- "authorized" --> CHECK{Pre-flight Check<br/>required tools + config/target.yaml}
    CHECK -- "missing" --> FIX[Install missing tools / fix config]
    CHECK -- "ready" --> S0

    S0["00 — ACQUIRE<br/>APK from Play Store / APKPure / APKMirror"]

    subgraph S1["01 — STATIC ANALYSIS (SAST)"]
        direction TB
        S1a[aapt metadata + jadx decompile]
        S1b[Manifest audit — permissions / exported components / deep links]
        S1c[Secrets scan — Firebase / AWS / Stripe / tokens]
        S1d[Native lib analysis — strings / symbols]
        S1a --> S1b --> S1c
        S1a --> S1d
    end

    S0 --> S1

    subgraph S2["02 — ENVIRONMENT"]
        S2a[viny-motion emulator]
        S2b[Install APK]
        S2a --> S2b
    end
    S1 --> S2

    subgraph S3["03–05 — DYNAMIC / RUNTIME"]
        S3a[03 / 03b Drozer — IPC / exploit modules]
        S3b[04 Objection — runtime hooking / SSL & root bypass]
        S3c[05 Frida — method tracing / memory / bypass]
        S3a --> S3b --> S3c
    end
    S2 --> S3

    subgraph S4["06 — BURP TRAFFIC CAPTURE + API TESTING"]
        S4a[Burp proxy + CA cert on device]
        S4b[Launch app — live capture → api_endpoints.txt]
        S4c[Repeater replay / tamper params & headers]
        S4d[Auth & JWT testing]
        S4e[IDOR / BOLA — object IDs]
        S4f[Intruder fuzz / rate limit]
        S4a --> S4b
        S4b --> S4c --> S4d --> S4e --> S4f
    end
    S3 --> S4

    subgraph S5["07–14 — COMPONENTS & HARDENING"]
        S5a[07 Deep links / intent injection]
        S5b[07 Storage dump — SQLite / prefs / keychain]
        S5c[10 Backup extract]
        S5d[11 WebView exploit]
        S5e[12 PendingIntent abuse]
        S5f[13 Resilience — anti-debug / root / emulator]
        S5g[14 Crypto audit]
        S5h[09 MobSF + DAST]
        S5a --> S5b
        S5d --> S5e
        S5f --> S5g
    end
    S4 --> S5

    subgraph S6["16–19 — DEEP CODE, WEB VULN & RASP BYPASS"]
        S6a[16 Code analysis — RCE sinks / crypto / storage / logs / semgrep]
        S6b[17 Input validation across discovered APIs]
        S6c[18 SQLi + XSS / SSRF / CMDi / IDOR testing → vulnerability chaining]
        S6d[19 RASP bypass — fingerprint SDK, inventory vectors, Frida/Magisk bypass]
        S6a --> S6b
        S6b --> S6c
        S6c --> S6d
    end
    S5 --> S6

    subgraph S7["08 — OUTPUT"]
        S7a[findings.json — severity + CVSS → Security Assessment report]
    end
    S6 --> S7

    S8["15 — CLEANUP<br/>uninstall app / clear proxy / remove temp"]
    S7 --> S8
```

> **What each stage really does** (phase numbers = actual scripts in `phases/`):
> - **00** downloads the APK; **01** runs SAST (aapt/jadx manifest, secrets, native libs);
>   **16** deep code scan (RCE sinks, crypto, storage, logs) + Semgrep MASTG rules.
> - **02** boots viny-motion and installs the APK; **03/03b/04/05** drive it dynamically with
>   drozer, objection and Frida.
> - **06** sets the Burp proxy + CA cert, runs the app on screen and captures traffic into
>   `api_endpoints.txt`, then those endpoints are attacked in Burp (Repeater, auth/JWT,
>   IDOR/BOLA, Intruder).
> - **07–14** cover deep links, storage dump, backup, WebView, PendingIntent, resilience
>   (anti-debug/root/emulator), crypto audit, and MobSF+DAST.
> - **17** runs input-validation probes across the discovered APIs; **18** tests them for
>   SQLi, XSS, SSRF, command injection and IDOR, then builds vulnerability chains from
>   co-occurring findings (e.g. SQLi → auth bypass → IDOR, XSS → ATO, SSRF → cloud metadata).
> - **08** aggregates findings (severity + CVSS) and **15** cleans up the device.

---

## Pipeline Phases

| Phase | Script | Description |
|-------|--------|-------------|
| 00 | `acquire.sh` | Download APK from Play Store / APKPure / APKMirror |
| 01 | `static.sh` | jadx decompile, manifest audit, secrets, native libs |
| 02 | `setup_viny_motion.sh` | Create/start viny-motion device, install APK |
| 03 | `dynamic_drozer.sh` | Drozer enumeration + exploitation modules |
| 03b | `dynamic_drozer_mcp.sh` | Drozer via bundled viny-motion MCP server (`drozer_server_start` → `drozer_full_scan`) |
| 04 | `dynamic_objection.sh` | Frida-based runtime hooking (SSL pinning, root bypass, keychain) |
| 05 | `frida_hooks.sh` | Custom Frida scripts (method tracing, memory search, SSL bypass) |
| 06 | `traffic_capture.sh` | Burp proxy setup, traffic logging, API endpoint extraction |
| 07 | `deep_links.sh` | Deep link + intent injection testing |
| 07 | `storage_dump.sh` | Extract SharedPreferences, SQLite, files, keychain |
| 08 | `findings_report.sh` | Aggregate findings, generate report |
| 09 | `mobsf_dast.sh` | MobSF scan + DAST endpoint discovery |
| 10 | `backup_extract.sh` | ADB backup extraction + analysis |
| 11 | `webview_exploit.sh` | WebView vulnerability exploitation |
| 12 | `pending_intent.sh` | PendingIntent abuse + intent redirection |
| 13 | `resilience.sh` | Anti-debug, root/emulator detection, integrity checks |
| 14 | `crypto_audit.sh` | Cryptographic implementation audit |
| 15 | `cleanup.sh` | Uninstall app, clear proxy, remove temp files |
| 16 | `code_analysis.sh` | Deep decompiled code analysis |
| 17 | `input_validation.sh` | Input validation testing across discovered APIs |
| 18 | `dastforge.sh` | Context-aware DAST (smart): 11 vuln classes — SQLi, XSS, SSRF, CMDi, IDOR, SSTI, LFI, Open Redirect, NoSQLi, JWT, Mass Assignment — param-classified with pre-probe gating + 2-signal confirmation; `--deep` for brute-force |
| 19 | `rasp_bypass.sh` | Comprehensive RASP bypass — fingerprint, inventory vectors, deploy Frida/Magisk bypass, verify |

---

## Custom Emulator (viny-motion-emu)

The pipeline runs on a **custom Android emulator driver** (`extras/viny-motion-emu.sh`) built on
the open-source AOSP/QEMU emulator — no Genymotion software, images, or subscriptions.
See [`docs/emulator-rooting.md`](docs/emulator-rooting.md) for rooting the Play Store image
and Burp CA/proxy setup, [`docs/arm-apk-support.md`](docs/arm-apk-support.md) for running
ARM-only APKs (libndk_translation) and fixing the soft keyboard, and
[`docs/skills-map.md`](docs/skills-map.md) for the skill catalog mapped to every phase.

```bash
./extras/viny-motion-emu.sh start              # boot ROOT AVD (viny-motion) + auto adb root (uid=0)
./extras/viny-motion-emu.sh start play         # boot Play Store AVD (viny-motion-play, emulator-5556)
./extras/viny-motion-emu.sh start all          # boot both AVDs (root profile auto-rooted)
./extras/viny-motion-emu.sh profiles           # list both AVDs: present/running/rootable/rooted
./extras/viny-motion-emu.sh status [root|play|all]  # device + boot + root state
./extras/viny-motion-emu.sh root [root|play]   # adb root + uid=0 verification (play needs Magisk)
./extras/viny-motion-emu.sh screenshot out.png # capture screen
./extras/viny-motion-emu.sh snap save <name>   # snapshot
./extras/viny-motion-emu.sh install app.apk    # install APK
./extras/viny-motion-emu.sh proxy 10.0.2.2:8080   # route via Burp
./extras/viny-motion-emu.sh fix-keyboard       # reset soft keyboard if it won't open
./extras/install-arm-apk.sh app.apk            # install an ARM-only APK (+ lib injection)
```

Two AVDs are provisioned by `extras/setup-custom-emulator.sh`:

| Profile | AVD | Serial | Image | Root |
|---------|-----|--------|-------|------|
| `root` (default) | `viny-motion` | `emulator-5554` | `google_apis` (userdebug) | Auto `adb root` on start (uid=0) |
| `play` | `viny-motion-play` | `emulator-5556` | `google_apis_playstore` (user) | Native `adb root` refused; optional Magisk-patched ramdisk (`VINY_PLAY_RAMDISK`) |

`start` defaults to the **rooted** `root` profile and roots it automatically. For Play
Store-only apps use `start play` (unrooted unless booted with `VINY_PLAY_RAMDISK=/path/ramdisk-magisk.img`).
MCP `emulator_start` defaults the same way and verifies uid=0; `emulators_list` and
`device_status profile=all` report both profiles.

For ARM-only APKs use the **Android 15 `google_apis` x86_64** image
(`VINY_API=35`), which bundles `libndk_translation`. See
[`docs/arm-apk-support.md`](docs/arm-apk-support.md) for the full procedure.

Setup once (Android SDK cmdline-tools + emulator + Android 11 x86_64 image), then the
pipeline's `02_setup_viny_motion` phase boots the device and every operation goes through
the driver. Verified: KVM boot ~10s, Android 11 rooted, Frida/objection reachable.

---

## MCP Server (Android testing)

The repo bundles a **viny-motion MCP server** (`extras/viny-motion-mcp/`) so AI clients
(opencode, Cline, Claude Code, any MCP client) can drive Android testing interactively
over stdio. It exposes **74 tools** across emulator/adb control (both AVD profiles,
auto-root), static analysis, Frida/objection instrumentation, storage/traffic capture,
drozer IPC testing, DAST, findings and reporting.

```bash
pip install 'mcp>=1.2'                         # MCP Python SDK
./extras/viny-motion-mcp/install.sh            # register server 'genymotion' in opencode + Cline
python3 extras/viny-motion-mcp/mcp_call.py --list
python3 extras/viny-motion-mcp/mcp_call.py check_authorization
python3 extras/viny-motion-mcp/mcp_call.py emulators_list
python3 extras/viny-motion-mcp/mcp_call.py emulator_start profile=root
python3 extras/viny-motion-mcp/mcp_call.py full_static_analysis apk_path=/path/to/app.apk
```

- **Project config:** `opencode.json` at the repo root registers server `genymotion`
  automatically; Cline snippet and env vars are in
  [`extras/viny-motion-mcp/README.md`](extras/viny-motion-mcp/README.md).
- **Tool names:** clients expose them as `genymotion_<tool>` (e.g.
  `genymotion_full_static_analysis`, `genymotion_drozer_full_scan`), matching phase 03b.
- **Authorization:** every target/device tool enforces the same gate as the shell
  pipeline (`target.authorization_ref` in `config/target.yaml`); refusals and errors
  return `{"ok": false, "error": "..."}`.
- **Artifacts/findings:** MCP runs write to `reports/mcp_<ts>/` and share
  `findings/findings.json` (so `generate_report` / phase 08 include MCP findings).
- **Main tools:** `full_static_analysis`, `full_dynamic_analysis`, `full_pentest`,
  `emulators_list`, `emulator_start` (`profile="root"|"play"|"all"`, auto-root),
  `emulator_root`, `device_status`, `apk_metadata`, `analyze_manifest`, `decompile_apk`,
  `extract_secrets`, `sast_secrets_scan`, `sast_credential_keywords`,
  `analyze_native_libs`, `search_code`, `run_semgrep`, `deep_code_analysis`,
  `objection_*`, `frida_*`, `dump_storage`, `read_shared_prefs`, `query_database`,
  `capture_traffic`, `get_api_endpoints`, `drozer_*`, `add_finding`, `list_findings`,
  `get_findings_summary`, `run_pipeline_phase`, `run_dast`, `generate_report`.
- **Phase 03b** runs `drozer_server_start` then `drozer_full_scan` through
  `mcp_call.py`; it falls back cleanly to reference docs + phase 03 when MCP/drozer
  runtime is unavailable.

Full architecture + 74-tool reference: [`docs/mcp-server.md`](docs/mcp-server.md).

---

## Quick Start

> **⚡ STANDALONE MACHINE — INSTALL BOTH EMULATORS IN 3 STEPS** ⚡
>
> 1. **`git clone https://github.com/Vinayakji/viny-motion && cd viny-motion`**
> 2. **`./setup.sh`** — installs pipeline dependencies
> 3. **`./extras/setup-custom-emulator.sh`** — installs the Android SDK, **BOTH** system images (`google_apis` rooted + `google_apis_playstore` Play Store), and creates **BOTH** AVDs (`viny-motion` + `viny-motion-play`)
>
> **Then start testing:**
> - **`./extras/viny-motion-emu.sh start`** — boot the rooted `viny-motion` AVD (KVM, ~10s, auto `adb root`)
> - **`./extras/viny-motion-emu.sh root`** — adb root (userdebug image)
> - **`./extras/viny-motion-emu.sh install app.apk`** — push an APK
> - **`./extras/viny-motion-emu.sh proxy 10.0.2.2:8080`** — route through Burp
> - **`./run.sh all`** — run the full 21-phase pipeline
>
> **Requirements on the machine:** Java 17+, KVM (hardware acceleration), ~6GB free disk.
> **Genymotion-independent** — 100% open-source AOSP/QEMU, no subscriptions.

```bash
# Manual reference:
./setup.sh
./extras/setup-custom-emulator.sh

# Edit config
vi config/target.yaml

# Boot the custom emulator + run the full pipeline
./extras/viny-motion-emu.sh start
./run.sh all

# Run specific phase
./run.sh 01_static
./run.sh 04_dynamic_objection
```

---

## Prerequisites

The pipeline **validates prerequisites before running anything**. `./run.sh check`
is enforced automatically before `all` and before any individual phase — if a
required tool or config value is missing, the run aborts with a list of what to fix.

> Run `./run.sh check` any time to see exactly what is missing before starting.

### Required (enforced — run aborts if missing)

| Tool | Purpose | Install |
|------|---------|---------|
| AOSP/QEMU emulator | Android emulator — custom `viny-motion-emu` driver (Genymotion-independent) | Android SDK cmdline-tools: `sdkmanager "emulator" "platform-tools" "system-images;android-30;google_apis;x86_64"` |
| adb | Android Debug Bridge | `apt install android-tools-adb` |
| drozer | Android security testing | `pip install drozer` |
| objection | Frida-based runtime pentesting | `pip install objection` |
| Frida / frida-ps / frida-trace | Dynamic instrumentation | `pip install frida-tools` |
| jadx | APK decompilation | `apt install jadx` |
| apktool | APK resource/smali decode | `apt install apktool` |
| aapt | APK metadata | `apt install aapt` |
| jq | JSON processing | `apt install jq` |
| python3 / curl | Runtime + HTTP | system |
| mcp (Python SDK) | viny-motion MCP server (interactive Android testing + phase 03b) | `pip install 'mcp>=1.2'` |

Config keys required in `config/target.yaml`: `apk.path`, `apk.package_name`,
`viny-motion.device_name`, `proxy.host`, `proxy.port`, `target.authorization_ref`.

### Optional (phases degrade gracefully — warned, not fatal)

| Tool | Purpose |
|------|---------|
| nmap, whatweb, ffuf, gobuster, dirb, nuclei, httpx, subfinder, amass, sqlmap | network / recon phases |
| MobSF | `09_mobsf_dast` (Docker: `docker run -p 8000:8000 opensecurity/mobsf`) |
| Burp Suite | traffic interception (`~/BurpSuitePro/BurpSuite`) |

---

## Directory Structure

```
viny-motion/
├── run.sh                    # Master runner
├── setup.sh                  # Dependency installer
├── opencode.json             # Registers genymotion MCP server for opencode
├── config/
│   └── target.yaml           # APK path, device config, proxy, auth
├── phases/
│   ├── 00_acquire.sh         # APK download
│   ├── 01_static.sh          # Static analysis (jadx, secrets, manifest)
│   ├── 02_setup_viny_motion.sh # Emulator setup + APK install
│   ├── 03_dynamic_drozer.sh  # Drozer modules
│   ├── 03b_dynamic_drozer_mcp.sh # Drozer via bundled viny-motion MCP server
│   ├── 04_dynamic_objection.sh # Objection/Frida hooks
│   ├── 05_frida_hooks.sh     # Custom Frida scripts
│   ├── 06_traffic_capture.sh # Burp proxy + traffic logging
│   ├── 07_deep_links.sh      # Deep link / intent injection
│   ├── 07_storage_dump.sh    # Local storage extraction
│   ├── 08_findings_report.sh # Report generation
│   ├── 09_mobsf_dast.sh      # MobSF + DAST
│   ├── 10_backup_extract.sh  # ADB backup analysis
│   ├── 11_webview_exploit.sh # WebView exploitation
│   ├── 12_pending_intent.sh  # PendingIntent abuse
│   ├── 13_resilience.sh      # Anti-debug / root / emulator
│   ├── 14_crypto_audit.sh    # Crypto audit
│   ├── 15_cleanup.sh         # Device cleanup
│   ├── 16_code_analysis.sh   # Deep code analysis
│   ├── 17_input_validation.sh # Input validation
│   ├── 18_dastforge.sh       # SQLi/XSS/SSRF/CMDi/IDOR + chaining
│   └── 19_rasp_bypass.sh     # RASP fingerprint + bypass
├── lib/
│   ├── common.sh             # Shared helpers
│   └── findings.sh           # Findings DB
├── extras/
│   ├── viny-motion-mcp/      # viny-motion MCP server (74 Android testing tools)
│   │   ├── mcp_server.py     #   MCP stdio server (FastMCP/MCPServer compatible)
│   │   ├── pipeline_tools.py #   backend facade
│   │   ├── pt_core/static/dynamic/drozer/findings.py  # tool backends
│   │   ├── mcp_call.py       #   CLI bridge used by phase 03b
│   │   └── install.sh        #   register 'genymotion' in opencode + Cline
│   ├── burp-mcp/             # Burp Suite MCP server (proxy, Repeater, Scanner)
│   ├── viny-motion-emu.sh    # Custom AOSP/QEMU emulator driver
│   ├── secrets_scanner.py    # Master SAST secrets scanner (38 patterns)
│   ├── frida-scripts/        # Reusable Frida hooks
│   ├── objection-scripts/    # Reusable objection commands
│   ├── semgrep/              # MASTG-aligned SAST rules
│   └── reference/            # Manifest / attack-pattern / frida cheatsheets
├── reports/                  # Per-run output
└── findings/                 # findings.json
```

---

## Configuration

### `config/target.yaml`

```yaml
apk:
  path: "/path/to/app.apk"           # Local APK path
  package_name: "com.example.app"     # Android package name
  download_url: ""                    # Or provide download URL

api_hosts: ""                        # optional: restrict API testing to these hosts (comma-separated)

viny-motion:
  device_name: "emulator-5554"        # viny-motion AVD adb serial
  android_version: "11.0"            # Android version
  resolution: "1080x1920"            # Screen resolution
  memory: 4096                        # RAM in MB

proxy:
  host: "127.0.0.1"
  port: 8080                          # Burp proxy port

frida:
  ssl_bypass: true
  root_bypass: true
  hook_classes: []                    # Additional classes to hook

auth:
  jwt: ""
  headers: {}
```

---

## Features

- **APK Acquisition** — download from Play Store (via adb), APKPure, APKMirror
- **Static Analysis** — jadx decompilation, AndroidManifest audit, hardcoded secrets, API endpoints, native library analysis
- **viny-motion Management** — device creation, start/stop, APK installation
- **Drozer Testing** — content provider enumeration, service exploitation, activity injection
- **Objection/Frida** — SSL pinning bypass, root detection bypass, keychain dump, method hooking
- **Custom Frida Scripts** — method tracing, memory search, SSL bypass, certificate pinning removal
- **Traffic Capture** — Burp proxy chain, API endpoint extraction, request/response logging
- **Storage Dump** — SharedPreferences, SQLite databases, files, keychain entries
- **MCP Server (Android testing)** — bundled `genymotion` MCP server (74 tools: emulator/adb, both AVD profiles with auto-root, static, dynamic, storage, traffic, drozer, DAST, findings/reporting) for opencode/Cline/any MCP client
- **Findings Report** — aggregated findings with severity, evidence, and remediation

---

## Usage Examples

### Full Pipeline

```bash
./run.sh all                    # Run all phases
```

### Individual Phases

```bash
./run.sh 00_acquire             # Download APK
./run.sh 01_static              # Static analysis
./run.sh 02_setup_viny_motion    # Setup emulator
./run.sh 06_traffic_capture     # Capture traffic
./run.sh 18_dastforge           # SQLi / XSS / SSRF / CMDi / IDOR + chaining
```

### RAG-Enhanced (if configured)

```bash
./run.sh --rag 01_static        # Query RAG for relevant skills
```

### MCP-Driven (opencode / Cline / CLI bridge)

```bash
./extras/viny-motion-mcp/install.sh                       # register 'genymotion' MCP server
python3 extras/viny-motion-mcp/mcp_call.py --list          # 74 tools
python3 extras/viny-motion-mcp/mcp_call.py drozer_full_scan package=com.example.app
python3 extras/viny-motion-mcp/mcp_call.py run_dast endpoints_file=/path/endpoints.txt
```

In an MCP client, ask the `genymotion` server to run e.g. `full_static_analysis`,
`full_dynamic_analysis`, `drozer_full_scan`, or `full_pentest`; results land in
`reports/mcp_<ts>/` and `findings/findings.json`.

---

## Frida Scripts

### SSL Pinning Bypass

```bash
# Using objection
objection -g com.example.app explore
android sslpinning disable

# Using custom Frida script
frida -U -f com.example.app -l extras/frida-scripts/ssl-bypass.js --no-pause
```

### Root Detection Bypass

```bash
objection -g com.example.app explore
android root disable
```

### Method Hooking

```bash
# Trace all calls to a class
frida-trace -U -i "*.login*" com.example.app

# Custom hook
frida -U -f com.example.app -l extras/frida-scripts/method-tracer.js --no-pause
```

## Disclaimer

This tool is for **authorized security testing only**. Always obtain written permission before testing any application. The authors are not responsible for misuse or damage caused by this tool.

---

## License

MIT
