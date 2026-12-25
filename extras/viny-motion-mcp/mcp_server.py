#!/usr/bin/env python3
"""viny-motion MCP server — Android APK pentesting tools (MCP stdio).

Run directly for stdio transport:
    python3 extras/viny-motion-mcp/mcp_server.py

Works with the MCP Python SDK 1.x (FastMCP) and 2.x (MCPServer).
All target/device tools enforce the same authorization gate as the pipeline:
target.authorization_ref must be set in config/target.yaml.
"""

from __future__ import annotations

import functools
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import pipeline_tools as pt

try:
    from mcp.server.fastmcp import FastMCP as _MCPServer
except ImportError:
    from mcp.server.mcpserver import MCPServer as _MCPServer

mcp = _MCPServer(
    "viny-motion",
    instructions=(
        "Android APK security testing toolkit for authorized engagements: emulator/ADB control, "
        "static analysis (jadx/aapt/secrets/native libs), dynamic instrumentation (Frida/objection), "
        "storage and traffic capture, drozer IPC testing, DAST, and findings/reporting. "
        "target.authorization_ref must be set in config/target.yaml before target tools run."
    ),
)


def tool(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except (pt.ToolError, pt.AuthorizationError) as exc:
            return {"ok": False, "error": str(exc)}
        except Exception as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    return mcp.tool(name=fn.__name__, description=(fn.__doc__ or "").strip())(wrapper)


@tool
def check_authorization() -> Dict[str, Any]:
    """Check whether target.authorization_ref is set in config/target.yaml (authorization gate status)."""
    return pt.check_authorization()


@tool
def get_target_config() -> Dict[str, Any]:
    """Return sanitized target config (APK path/package, emulator, proxy, auth header names; secrets redacted)."""
    return pt.get_target_config()


@tool
def device_list() -> Dict[str, Any]:
    """List devices visible to adb (adb devices -l)."""
    return pt.device_list()


@tool
def device_status(profile: Optional[str] = None) -> Dict[str, Any]:
    """Return device state: online, rooted, model, Android version/SDK, ABI, shell id. Optional profile: root (default), play, or all."""
    return pt.device_status(profile=profile)


@tool
def emulators_list() -> Dict[str, Any]:
    """List the two bundled emulator profiles (root: viny-motion google_apis; play: viny-motion-play Play Store), AVD presence, running and root state."""
    return pt.emulators_list()


@tool
def emulator_start(profile: str = "root", auto_root: bool = True) -> Dict[str, Any]:
    """Start the rooted viny-motion emulator (profile='root', auto adb root by default), the Play Store AVD (profile='play'), or both (profile='all')."""
    return pt.emulator_start(profile=profile, auto_root=auto_root)


@tool
def emulator_stop(profile: str = "root") -> Dict[str, Any]:
    """Stop the selected emulator profile: root (default, viny-motion), play (viny-motion-play), or all."""
    return pt.emulator_stop(profile=profile)


@tool
def emulator_root(profile: str = "root") -> Dict[str, Any]:
    """Run adb root on the selected profile (root default: viny-motion userdebug; play needs Magisk, 'all' roots both) and verify uid=0."""
    return pt.emulator_root(profile=profile)


@tool
def emulator_info() -> Dict[str, Any]:
    """Show emulator device info (model, Android/API, ABI, root shell id)."""
    return pt.emulator_info()


@tool
def emulator_fix_keyboard(reset: bool = False) -> Dict[str, Any]:
    """Fix the soft keyboard not opening (show_ime_with_hard_keyboard=1, IME reselect)."""
    return pt.emulator_fix_keyboard(reset=reset)


@tool
def emulator_screenshot(path: Optional[str] = None) -> Dict[str, Any]:
    """Capture the emulator screen to a PNG file (default: run_dir/screenshots/screen_<ts>.png)."""
    return pt.emulator_screenshot(path=path)


@tool
def emulator_snapshot_save(name: str) -> Dict[str, Any]:
    """Save an emulator snapshot with the given name."""
    return pt.emulator_snapshot_save(name=name)


@tool
def emulator_snapshot_load(name: str) -> Dict[str, Any]:
    """Restore a previously saved emulator snapshot by name."""
    return pt.emulator_snapshot_load(name=name)


@tool
def install_apk(apk_path: Optional[str] = None) -> Dict[str, Any]:
    """Install an APK on the connected device (default: apk.path from config/target.yaml)."""
    return pt.install_apk(apk_path=apk_path)


@tool
def uninstall_app(package: Optional[str] = None) -> Dict[str, Any]:
    """Uninstall the target package (default: apk.package_name from config)."""
    return pt.uninstall_app(package=package)


@tool
def launch_app(package: Optional[str] = None) -> Dict[str, Any]:
    """Launch the target app's launcher activity on the device."""
    return pt.launch_app(package=package)


@tool
def stop_app(package: Optional[str] = None) -> Dict[str, Any]:
    """Force-stop the target app."""
    return pt.stop_app(package=package)


@tool
def clear_app_data(package: Optional[str] = None) -> Dict[str, Any]:
    """Clear the target app's data (pm clear)."""
    return pt.clear_app_data(package=package)


@tool
def set_proxy(host: Optional[str] = None, port: Optional[int] = None) -> Dict[str, Any]:
    """Set the device global HTTP proxy (default: proxy.host/proxy.port from config)."""
    return pt.set_proxy(host=host, port=port)


@tool
def clear_proxy() -> Dict[str, Any]:
    """Clear the device global HTTP proxy."""
    return pt.clear_proxy()


@tool
def adb_shell(command: str, timeout: int = 60) -> Dict[str, Any]:
    """Run a shell command on the connected Android device via adb shell (authorized targets only)."""
    return pt.adb_shell(command=command, timeout=timeout)


@tool
def logcat(
    package: Optional[str] = None,
    lines: int = 200,
    level: Optional[str] = None,
    clear: bool = False,
    duration: Optional[int] = None,
) -> Dict[str, Any]:
    """Read logcat (optionally filtered by package PID and level); use clear/duration for live capture."""
    return pt.logcat(package=package, lines=lines, level=level, clear=clear, duration=duration)


@tool
def apk_metadata(apk_path: Optional[str] = None) -> Dict[str, Any]:
    """Extract APK metadata with aapt/aapt2 (package, version, SDKs, permissions, native ABIs) plus zip structure."""
    return pt.apk_metadata(apk_path=apk_path)


@tool
def decompile_apk(
    apk_path: Optional[str] = None,
    output_dir: Optional[str] = None,
    use_apktool: bool = False,
    force: bool = False,
) -> Dict[str, Any]:
    """Decompile an APK with jadx (Java source/resources) and optionally apktool (smali/resources)."""
    return pt.decompile_apk(apk_path=apk_path, output_dir=output_dir, use_apktool=use_apktool, force=force)


@tool
def analyze_manifest(apk_path: Optional[str] = None) -> Dict[str, Any]:
    """Parse AndroidManifest.xml: permissions, debuggable/backup/cleartext flags, components, deep links."""
    return pt.analyze_manifest(apk_path=apk_path)


@tool
def list_exported_components(apk_path: Optional[str] = None) -> Dict[str, Any]:
    """List exported activities, services, receivers, providers and deep links from the manifest."""
    return pt.list_exported_components(apk_path=apk_path)


@tool
def extract_secrets(
    target: Optional[str] = None,
    apk_path: Optional[str] = None,
    min_severity: str = "INFO",
    max_findings: int = 100,
) -> Dict[str, Any]:
    """Scan decompiled sources/APK with the master secrets scanner (38 patterns + primary regex)."""
    return pt.extract_secrets(target=target, apk_path=apk_path, min_severity=min_severity, max_findings=max_findings)


@tool
def sast_secrets_scan(
    target: Optional[str] = None,
    apk_path: Optional[str] = None,
    min_severity: str = "INFO",
    max_findings: int = 200,
) -> Dict[str, Any]:
    """SAST secrets scan across an APK/decompiled directory with severity filtering and JSON summary."""
    return pt.sast_secrets_scan(target=target, apk_path=apk_path, min_severity=min_severity, max_findings=max_findings)


@tool
def sast_credential_keywords(
    target: Optional[str] = None,
    apk_path: Optional[str] = None,
    max_results: int = 200,
) -> Dict[str, Any]:
    """Scan source for gitleaks-style hardcoded credential keyword assignments (config/secret-keyword-regex.txt)."""
    return pt.sast_credential_keywords(target=target, apk_path=apk_path, max_results=max_results)


@tool
def analyze_native_libs(apk_path: Optional[str] = None, max_strings: int = 200) -> Dict[str, Any]:
    """Extract native .so libraries from the APK and scan strings for sensitive data."""
    return pt.analyze_native_libs(apk_path=apk_path, max_strings=max_strings)


@tool
def search_code(
    query: str,
    target: Optional[str] = None,
    apk_path: Optional[str] = None,
    use_regex: bool = False,
    max_results: int = 100,
) -> Dict[str, Any]:
    """Search decompiled source/resources for a string or regex (file, line, matching text)."""
    return pt.search_code(query=query, target=target, apk_path=apk_path, use_regex=use_regex, max_results=max_results)


@tool
def run_semgrep(target: Optional[str] = None, apk_path: Optional[str] = None) -> Dict[str, Any]:
    """Run the MASTG-aligned Semgrep scan (extras/semgrep/semgrep-scan.py) on decompiled sources."""
    return pt.run_semgrep(target=target, apk_path=apk_path)


@tool
def deep_code_analysis(target: Optional[str] = None, apk_path: Optional[str] = None) -> Dict[str, Any]:
    """Deep code scan: dangerous functions, HTTP clients, hardcoded secrets, logging, crypto, WebView, IPC, SQL."""
    return pt.deep_code_analysis(target=target, apk_path=apk_path)


@tool
def full_static_analysis(
    apk_path: Optional[str] = None,
    record_findings: bool = True,
    include_deep_code: bool = True,
) -> Dict[str, Any]:
    """Run full static analysis on an APK: metadata, decompile, manifest, secrets, native libs, code scan."""
    return pt.full_static_analysis(
        apk_path=apk_path,
        record_findings=record_findings,
        include_deep_code=include_deep_code,
    )


@tool
def objection_command(package: Optional[str] = None, command: str = "", timeout: int = 60) -> Dict[str, Any]:
    """Run an objection explore --startup-command against the target app (e.g. 'android sslpinning disable')."""
    return pt.objection_command(package=package, command=command, timeout=timeout)


@tool
def objection_ssl_pinning_bypass(package: Optional[str] = None, timeout: int = 60) -> Dict[str, Any]:
    """Disable SSL certificate pinning at runtime with objection (android sslpinning disable)."""
    return pt.objection_ssl_pinning_bypass(package=package, timeout=timeout)


@tool
def objection_root_bypass(package: Optional[str] = None, timeout: int = 60) -> Dict[str, Any]:
    """Disable root detection at runtime with objection (android root disable)."""
    return pt.objection_root_bypass(package=package, timeout=timeout)


@tool
def ssl_pinning_bypass(package: Optional[str] = None, method: str = "objection", duration: int = 10) -> Dict[str, Any]:
    """Bypass SSL pinning using objection (default) or a Frida script (method='frida')."""
    return pt.ssl_pinning_bypass(package=package, method=method, duration=duration)


@tool
def root_bypass(package: Optional[str] = None, method: str = "objection", duration: int = 10) -> Dict[str, Any]:
    """Bypass root detection using objection (default) or a Frida script (method='frida')."""
    return pt.root_bypass(package=package, method=method, duration=duration)


@tool
def frida_ps() -> Dict[str, Any]:
    """List processes on the connected device with frida-ps -U."""
    return pt.frida_ps()


@tool
def frida_list_scripts() -> Dict[str, Any]:
    """List the built-in Frida scripts bundled in extras/frida-scripts/."""
    return pt.frida_list_scripts()


@tool
def frida_run_script(
    package: Optional[str] = None,
    script: str = "ssl-pinning-bypass.js",
    spawn: bool = True,
    duration: int = 10,
    extra_args: str = "",
) -> Dict[str, Any]:
    """Run a Frida script (built-in name or path) against the target app for the given duration and capture output."""
    return pt.frida_run_script(
        package=package,
        script=script,
        spawn=spawn,
        duration=duration,
        extra_args=extra_args,
    )


@tool
def dump_storage(package: Optional[str] = None, record_findings: bool = True) -> Dict[str, Any]:
    """Dump shared_prefs, SQLite databases and app files; flag sensitive prefs, unencrypted DBs, weak permissions."""
    return pt.dump_storage(package=package, record_findings=record_findings)


@tool
def read_shared_prefs(package: Optional[str] = None) -> Dict[str, Any]:
    """Read and parse all SharedPreferences XML files for the target package."""
    return pt.read_shared_prefs(package=package)


@tool
def list_databases(package: Optional[str] = None) -> Dict[str, Any]:
    """Pull SQLite database files for the target package and list their tables."""
    return pt.list_databases(package=package)


@tool
def list_app_files(package: Optional[str] = None, subdir: str = "") -> Dict[str, Any]:
    """List files inside the app's private data directory (optionally a relative subdir)."""
    return pt.list_app_files(package=package, subdir=subdir)


@tool
def query_database(
    package: Optional[str] = None,
    database: Optional[str] = None,
    query: str = "SELECT name, sql FROM sqlite_master WHERE type='table'",
    limit: int = 100,
) -> Dict[str, Any]:
    """Run a read-only SQL query against a pulled app SQLite database."""
    return pt.query_database(package=package, database=database, query=query, limit=limit)


@tool
def capture_traffic(
    package: Optional[str] = None,
    duration: int = 15,
    proxy_host: Optional[str] = None,
    proxy_port: Optional[int] = None,
    use_proxy: bool = True,
    clear_proxy_after: bool = True,
    record_findings: bool = True,
) -> Dict[str, Any]:
    """Launch the app, capture logcat for N seconds (routing via Burp proxy when configured), extract endpoints."""
    return pt.capture_traffic(
        package=package,
        duration=duration,
        proxy_host=proxy_host,
        proxy_port=proxy_port,
        use_proxy=use_proxy,
        clear_proxy_after=clear_proxy_after,
        record_findings=record_findings,
    )


@tool
def get_api_endpoints(path: Optional[str] = None, max_results: int = 500) -> Dict[str, Any]:
    """Read API endpoints from a prior traffic capture (api_endpoints.txt)."""
    return pt.get_api_endpoints(path=path, max_results=max_results)


@tool
def full_dynamic_analysis(
    package: Optional[str] = None,
    apk_path: Optional[str] = None,
    capture_seconds: int = 15,
    dump_storage_data: bool = True,
    bypass: bool = True,
    use_proxy: bool = True,
    record_findings: bool = True,
) -> Dict[str, Any]:
    """Full dynamic run: boot device, install APK, launch, SSL/root bypass, traffic capture, storage dump."""
    return pt.full_dynamic_analysis(
        package=package,
        apk_path=apk_path,
        capture_seconds=capture_seconds,
        dump_storage_data=dump_storage_data,
        bypass=bypass,
        use_proxy=use_proxy,
        record_findings=record_findings,
    )


@tool
def drozer_server_start() -> Dict[str, Any]:
    """Start the drozer agent server on the device, set adb forward tcp:31415 and verify it is listening."""
    return pt.drozer_server_start()


@tool
def drozer_server_status() -> Dict[str, Any]:
    """Check drozer agent install, adb forward, and whether the agent port 31415 is listening."""
    return pt.drozer_server_status()


@tool
def drozer_console_command(command: str, timeout: int = 90) -> Dict[str, Any]:
    """Run a drozer console command (e.g. 'run app.package.manifest com.example.app'); 'run ' is added for module names."""
    return pt.drozer_console_command(command=command, timeout=timeout)


@tool
def drozer_enumerate_app(package: Optional[str] = None) -> Dict[str, Any]:
    """Enumerate drozer attack surface: package info, activities, services, providers, receivers, manifest, URIs."""
    return pt.drozer_enumerate_app(package=package)


@tool
def drozer_full_scan(
    package: Optional[str] = None,
    run_modules: bool = True,
    export_results: bool = True,
) -> Dict[str, Any]:
    """Run drozer enumeration + provider scanners (injection, traversal, file, blob) and record SUSPECTED findings."""
    return pt.drozer_full_scan(package=package, run_modules=run_modules, export_results=export_results)


@tool
def drozer_run_all_modules(package: Optional[str] = None) -> Dict[str, Any]:
    """Run the full set of drozer app enumeration and scanner modules against the package."""
    return pt.drozer_run_all_modules(package=package)


@tool
def drozer_exploit_list() -> Dict[str, Any]:
    """List exploit.* modules available in the drozer console."""
    return pt.drozer_exploit_list()


@tool
def drozer_exploit_info(exploit_name: str) -> Dict[str, Any]:
    """Show drozer module info/help for an exploit or module name."""
    return pt.drozer_exploit_info(exploit_name=exploit_name)


@tool
def drozer_exploit_build(exploit_name: str, arguments: str = "") -> Dict[str, Any]:
    """Execute/build a drozer exploit module against the target (runs the module via drozer console)."""
    return pt.drozer_exploit_build(exploit_name=exploit_name, arguments=arguments)


@tool
def drozer_payload_generate(
    payload_type: str = "drozer",
    server: str = "127.0.0.1",
    port: int = 31415,
) -> Dict[str, Any]:
    """Generate a drozer connection/payload profile (adb forward/reverse + console command) for the given server/port."""
    return pt.drozer_payload_generate(payload_type=payload_type, server=server, port=port)


@tool
def drozer_ssl_create(ssl_type: str = "ca", common_name: str = "viny-motion-test", days: int = 365) -> Dict[str, Any]:
    """Create TLS test certificates with openssl: ca (CA key+cert), server or client (signed by the CA)."""
    return pt.drozer_ssl_create(ssl_type=ssl_type, common_name=common_name, days=days)


@tool
def drozer_ssl_show() -> Dict[str, Any]:
    """List generated TLS certificates with subject, issuer and validity dates."""
    return pt.drozer_ssl_show()


@tool
def drozer_module_search(query: str) -> Dict[str, Any]:
    """Search the drozer module repository for modules matching the query."""
    return pt.drozer_module_search(query=query)


@tool
def drozer_module_list_categories() -> Dict[str, Any]:
    """List drozer modules grouped by category."""
    return pt.drozer_module_list_categories()


@tool
def drozer_module_install(module_name: str) -> Dict[str, Any]:
    """Install a drozer module by name (module install <name>)."""
    return pt.drozer_module_install(module_name=module_name)


@tool
def add_finding(
    title: str,
    severity: str,
    confidence: str = "PROBABLE",
    cwe: str = "",
    owasp: str = "",
    cvss: Optional[float] = None,
    remediation: Optional[str] = None,
    component: Optional[str] = None,
    tags: Optional[List[str]] = None,
    refs: Optional[List[str]] = None,
    screenshot: Optional[str] = None,
    evidence: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Add a finding to findings/findings.json via the pipeline fadd (severity + CVSS + evidence)."""
    return pt.add_finding(
        title=title,
        severity=severity,
        confidence=confidence,
        cwe=cwe,
        owasp=owasp,
        cvss=cvss,
        remediation=remediation,
        component=component,
        tags=tags,
        refs=refs,
        screenshot=screenshot,
        evidence=evidence,
    )


@tool
def list_findings(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    confidence: Optional[str] = None,
    limit: int = 200,
) -> Dict[str, Any]:
    """List findings from findings/findings.json, filtered by severity/status/confidence."""
    return pt.list_findings(severity=severity, status=status, confidence=confidence, limit=limit)


@tool
def get_findings_summary() -> Dict[str, Any]:
    """Summarize findings counts by severity/status/confidence and average CVSS."""
    return pt.get_findings_summary()


@tool
def update_finding_status(finding_id: str, status: str) -> Dict[str, Any]:
    """Update a finding's status (open, confirmed, false-positive, fixed, deferred, accepted)."""
    return pt.update_finding_status(finding_id=finding_id, status=status)


@tool
def generate_report(run_dir_override: Optional[str] = None) -> Dict[str, Any]:
    """Generate REPORT.md, ASSESS_REPORT.md and summary.json from the findings DB (pipeline phase 08)."""
    return pt.generate_report(run_dir_override=run_dir_override)


@tool
def list_pipeline_phases() -> Dict[str, Any]:
    """List all pipeline phase scripts available in phases/."""
    return pt.list_pipeline_phases()


@tool
def run_pipeline_phase(
    phase: str,
    run_dir_override: Optional[str] = None,
    timeout: int = 1200,
) -> Dict[str, Any]:
    """Run one pipeline phase script (e.g. 01_static, 03_dynamic_drozer, 16_code_analysis) in a run directory."""
    return pt.run_pipeline_phase(phase=phase, run_dir_override=run_dir_override, timeout=timeout)


@tool
def run_dast(endpoints_file: Optional[str] = None, deep: bool = False, timeout: int = 900) -> Dict[str, Any]:
    """Run pipeline phase 18 context-aware DAST (SQLi/XSS/SSRF/CMDi/IDOR/etc.) on discovered endpoints, with chaining."""
    return pt.run_dast(endpoints_file=endpoints_file, deep=deep, timeout=timeout)


@tool
def full_pentest(
    apk_path: Optional[str] = None,
    package: Optional[str] = None,
    dynamic: bool = True,
    record_findings: bool = True,
) -> Dict[str, Any]:
    """Run the full pentest flow: static analysis, dynamic analysis (device/emulator required), then report."""
    return pt.full_pentest(
        apk_path=apk_path,
        package=package,
        dynamic=dynamic,
        record_findings=record_findings,
    )


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
