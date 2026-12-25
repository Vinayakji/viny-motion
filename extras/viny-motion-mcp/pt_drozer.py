#!/usr/bin/env python3
"""Drozer, pipeline, reporting and orchestration tools for the viny-motion MCP server."""

from __future__ import annotations

import json
import re
import shlex
import socket
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from pt_core import (
    PIPELINE_ROOT,
    ToolError,
    adb,
    config_path,
    env_with,
    maybe_config_apk,
    require_authorization,
    require_device,
    resolve_package,
    run_cmd,
    run_dir,
    safe_name,
    truncate,
    which_cmd,
)
from pt_findings import fadd

PHASES_DIR = PIPELINE_ROOT / "phases"
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07")
DROZER_PORT = 31415


def _clean_terminal(text: str) -> str:
    text = ANSI_RE.sub("", text or "")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [re.sub(r"^(?:dz|drozer)\s*>\s?", "", ln.rstrip()) for ln in text.splitlines()]
    return "\n".join(lines).strip()


def _port_open(host: str = "127.0.0.1", port: int = DROZER_PORT, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _drozer_agent_package() -> Optional[str]:
    res = adb("shell", "pm", "list", "packages", timeout=20)
    if not res.ok:
        return None
    packages = []
    for line in res.out.splitlines():
        line = line.strip()
        if line.startswith("package:"):
            packages.append(line.split(":", 1)[1].strip())
    for candidate in ("com.withsecure.dz", "com.mwr.dz"):
        if candidate in packages:
            return candidate
    for pkg in packages:
        if "drozer" in pkg.lower() or pkg.endswith(".dz"):
            return pkg
    return None


def _drozer_binary() -> str:
    binary = which_cmd("drozer")
    if not binary:
        raise ToolError(
            "drozer not found. Install with: pip install drozer (requires Java runtime) "
            "and install the drozer agent APK on the emulator."
        )
    return binary


def _drozer_console(commands: List[str], timeout: int = 90) -> str:
    binary = _drozer_binary()
    script_bin = which_cmd("script")
    payload = "\n".join(commands + ["exit"]) + "\n"
    if script_bin:
        argv = [script_bin, "-qec", f"timeout {int(timeout)} {shlex.quote(binary)} console connect", "/dev/null"]
        res = run_cmd(argv, timeout=timeout + 20, input_text=payload)
    else:
        res = run_cmd([binary, "console", "connect"], timeout=timeout + 20, input_text=payload)
    output = _clean_terminal(res.out + ("\n" + res.err if res.err.strip() else ""))
    if res.rc == 124 or res.timed_out:
        raise ToolError(f"drozer console timed out after {timeout}s\n{truncate(output, 2000)}")
    return output


def drozer_server_status() -> Dict[str, Any]:
    info: Dict[str, Any] = {"port": DROZER_PORT, "host": "127.0.0.1"}
    try:
        agent = _drozer_agent_package()
        info["agent_package"] = agent
        info["agent_installed"] = bool(agent)
    except ToolError as exc:
        info["agent_installed"] = False
        info["error"] = str(exc)
    forward_line = None
    try:
        res = adb("forward", "--list", timeout=10)
        for line in res.out.splitlines():
            if str(DROZER_PORT) in line:
                forward_line = line.strip()
                break
    except ToolError as exc:
        info.setdefault("error", str(exc))
    info["forward"] = forward_line
    info["forwarded"] = bool(forward_line)
    info["listening"] = _port_open()
    info["running"] = info["forwarded"] and info["listening"]
    return info


def drozer_server_start() -> Dict[str, Any]:
    require_authorization()
    require_device()
    status = drozer_server_status()
    if status.get("running"):
        return {"ok": True, "already_running": True, "status": status}
    agent = status.get("agent_package")
    if not agent:
        raise ToolError(
            "Drozer agent APK not installed on the device (expected com.withsecure.dz or com.mwr.dz). "
            "Install drozer-agent.apk on the emulator before starting the server."
        )
    output: List[str] = []
    if agent == "com.withsecure.dz":
        cls_prefix = "com.WithSecure.dz"
        first = adb("shell", "am", "start", "-n", f"{agent}/{cls_prefix}.activities.MainActivity", timeout=20)
        output.append(first.text(1000))
        time.sleep(2)
        second = adb(
            "shell", "am", "startservice", "-n",
            f"{agent}/{cls_prefix}.services.ServerService", "-c", f"{cls_prefix}.START_EMBEDDED",
            timeout=20,
        )
        output.append(second.text(1000))
    else:
        first = adb("shell", "am", "start", "-n", f"{agent}/.activities.MainActivity", timeout=20)
        output.append(first.text(1000))
        time.sleep(1)
        second = adb("shell", "am", "startservice", "-n", f"{agent}/.services.ServerService", timeout=20)
        output.append(second.text(1000))
    forward = adb("forward", "tcp:31415", "tcp:31415", timeout=20)
    output.append(forward.text(1000))
    listening = False
    for _ in range(10):
        if _port_open():
            listening = True
            break
        time.sleep(1)
    status = drozer_server_status()
    return {
        "ok": bool(listening),
        "already_running": False,
        "agent_package": agent,
        "listening": listening,
        "output": "\n".join(x for x in output if x),
        "status": status,
    }


def _ensure_drozer_running() -> Dict[str, Any]:
    status = drozer_server_status()
    if status.get("running"):
        return status
    return drozer_server_start()


def _normalize_drozer_command(command: str) -> str:
    cmd = (command or "").strip()
    if not cmd:
        raise ToolError("command is required")
    verbs = (
        "run", "list", "module", "shell", "tools", "information", "post",
        "clean", "help", "cd", "echo", "set", "unset", "load", "exit",
        "permissions", "contributors",
    )
    first = cmd.split()[0]
    if first in verbs:
        return cmd
    if "." in first:
        return "run " + cmd
    return cmd


def drozer_console_command(command: str, timeout: int = 90) -> Dict[str, Any]:
    require_authorization()
    require_device()
    _ensure_drozer_running()
    cmd = _normalize_drozer_command(command)
    timeout = max(10, min(int(timeout), 900))
    output = _drozer_console([cmd], timeout=timeout)
    artifact = run_dir() / "drozer_mcp" / f"console_{safe_name(cmd)}.txt"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text(output, errors="ignore")
    return {"ok": True, "command": cmd, "output": truncate(output, 12000), "artifact": str(artifact)}


_DROZER_ENUM_COMMANDS = {
    "package_info": "run app.package.info -a {pkg}",
    "attack_surface": "run app.package.attacksurface {pkg}",
    "manifest": "run app.package.manifest {pkg}",
    "activities": "run app.activity.info -a {pkg}",
    "services": "run app.service.info -a {pkg}",
    "providers": "run app.provider.info -a {pkg}",
    "receivers": "run app.broadcast.info -a {pkg}",
    "provider_uris": "run app.provider.find -a {pkg}",
}


def _drozer_enumerate_impl(pkg: str) -> Dict[str, Any]:
    out_dir = run_dir() / "drozer_mcp"
    out_dir.mkdir(parents=True, exist_ok=True)
    results: Dict[str, Any] = {}
    artifacts: List[str] = []
    for name, template in _DROZER_ENUM_COMMANDS.items():
        command = template.format(pkg=pkg)
        try:
            output = _drozer_console([command])
        except Exception as exc:
            results[name] = {"command": command, "error": str(exc)}
            continue
        artifact = out_dir / f"enum_{name}.txt"
        artifact.write_text(output, errors="ignore")
        artifacts.append(str(artifact))
        results[name] = {"command": command, "output": truncate(output, 6000), "artifact": str(artifact)}
    return {"package": pkg, "results": results, "artifacts": artifacts}


def drozer_enumerate_app(package: Optional[str] = None) -> Dict[str, Any]:
    require_authorization()
    require_device()
    pkg = resolve_package(package)
    _ensure_drozer_running()
    result = _drozer_enumerate_impl(pkg)
    result["ok"] = True
    return result


_DROZER_SCANNER_COMMANDS = {
    "injection": "run scanner.provider.injection -a {pkg}",
    "traversal": "run scanner.provider.traversal -a {pkg}",
    "file": "run scanner.provider.file -a {pkg}",
    "blob": "run scanner.provider.blob -a {pkg}",
}

_DROZER_SIGNAL_PATTERNS = {
    "injection": r"inject(?:ion|able|ed|ions)?|sqli|sql\s+inject",
    "traversal": r"travers(?:al|able|e)|path\s+traversal|\.\./",
    "file": r"file\s+(?:read|write|access)|arbitrary\s+file|file\s+leak",
    "blob": r"\bblob\b",
}


def _positive_signal_lines(output: str, keywords: str) -> List[str]:
    keyword_rx = re.compile(keywords, re.IGNORECASE)
    negative_rx = re.compile(r"(?i)\b(no|not|none|without|negative|clean|safe)\b|\b0\s+(result|finding|vulnerab|inject|traversal|issue)")
    console_echo_rx = re.compile(
        r"^(?:run|module|list|exit|help|shell|tools|information|post|clean|echo|set|unset|load|permissions|contributors|cd)\b"
    )
    hits: List[str] = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped or not keyword_rx.search(stripped):
            continue
        if console_echo_rx.match(stripped) or negative_rx.search(stripped):
            continue
        if "scanning" in stripped.lower() or stripped.lower().startswith("[*]"):
            continue
        if re.search(r"(content://|/|vulnerab|inject|traversal|blob|file\s+(read|write)|expos)", stripped, re.IGNORECASE):
            hits.append(stripped[:400])
    return hits


def _drozer_scan_impl(pkg: str, record_findings: bool = True) -> Dict[str, Any]:
    out_dir = run_dir() / "drozer_mcp"
    out_dir.mkdir(parents=True, exist_ok=True)
    enum = _drozer_enumerate_impl(pkg)
    scanners: Dict[str, Any] = {}
    signals: Dict[str, List[str]] = {}
    artifacts = list(enum.get("artifacts", []))
    for name, template in _DROZER_SCANNER_COMMANDS.items():
        command = template.format(pkg=pkg)
        try:
            output = _drozer_console([command])
        except Exception as exc:
            scanners[name] = {"command": command, "error": str(exc)}
            continue
        artifact = out_dir / f"scanner_{name}.txt"
        artifact.write_text(output, errors="ignore")
        artifacts.append(str(artifact))
        hits = _positive_signal_lines(output, _DROZER_SIGNAL_PATTERNS[name])
        signals[name] = hits
        scanners[name] = {
            "command": command,
            "output": truncate(output, 6000),
            "artifact": str(artifact),
            "signal_count": len(hits),
            "signals": hits[:20],
        }
    findings_added: List[str] = []
    if record_findings:
        specs = (
            ("injection", "Content provider SQL injection (drozer scanner)", "HIGH", "CWE-89", "A03:2021"),
            ("traversal", "Content provider path traversal (drozer scanner)", "HIGH", "CWE-22", "A01:2021"),
            ("file", "Content provider file access (drozer scanner)", "HIGH", "CWE-22", "A01:2021"),
            ("blob", "Content provider blob access (drozer scanner)", "MEDIUM", "CWE-200", "A01:2021"),
        )
        for name, title, sev, cwe, owasp in specs:
            hits = signals.get(name) or []
            if not hits:
                continue
            evidence = [scanners.get(name, {}).get("artifact")]
            try:
                fid = fadd(
                    title,
                    sev,
                    "SUSPECTED",
                    cwe,
                    owasp,
                    evidence=[e for e in evidence if e],
                    component=pkg,
                    tags=["drozer", "provider", name],
                    remediation="Require caller permission; validate/parameterise provider queries; deny path/file/blob access by default",
                    phase="mcp-drozer",
                )
                if fid:
                    findings_added.append(fid)
            except Exception:
                pass
    result = {
        "ok": True,
        "package": pkg,
        "enumeration": enum.get("results"),
        "scanners": scanners,
        "signals": signals,
        "findings_added": findings_added,
        "artifacts": artifacts,
    }
    scan_file = out_dir / "scan.json"
    scan_file.write_text(json.dumps(result, indent=2, default=str), errors="ignore")
    artifact = str(scan_file)
    return {
        "ok": True,
        "package": pkg,
        "signals": {k: v for k, v in signals.items()},
        "signal_counts": {k: len(v) for k, v in signals.items()},
        "enumeration_artifacts": enum.get("artifacts"),
        "scanner_artifacts": {k: v.get("artifact") for k, v in scanners.items()},
        "findings_added": findings_added,
        "scan_artifact": artifact,
    }


def drozer_full_scan(
    package: Optional[str] = None,
    run_modules: bool = True,
    export_results: bool = True,
) -> Dict[str, Any]:
    require_authorization()
    require_device()
    pkg = resolve_package(package)
    _ensure_drozer_running()
    return _drozer_scan_impl(pkg, record_findings=bool(export_results))


def drozer_run_all_modules(package: Optional[str] = None) -> Dict[str, Any]:
    require_authorization()
    require_device()
    pkg = resolve_package(package)
    _ensure_drozer_running()
    return _drozer_scan_impl(pkg, record_findings=True)


def _drozer_module_names() -> List[str]:
    output = _drozer_console(["list"], timeout=120)
    names: List[str] = []
    seen = set()
    for line in output.splitlines():
        stripped = line.strip()
        match = re.search(r"\b([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+)\b", stripped)
        if match:
            name = match.group(1)
            if name not in seen:
                seen.add(name)
                names.append(name)
    return names


def drozer_exploit_list() -> Dict[str, Any]:
    require_authorization()
    require_device()
    _ensure_drozer_running()
    names = _drozer_module_names()
    exploits = [n for n in names if n.startswith("exploit.") or ".exploit." in n]
    artifact = run_dir() / "drozer_mcp" / "module_list.txt"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text("\n".join(names), errors="ignore")
    return {
        "ok": True,
        "exploits": exploits,
        "exploit_count": len(exploits),
        "modules_count": len(names),
        "artifact": str(artifact),
        "hint": None if exploits else "No exploit.* modules installed/listed in this drozer console",
    }


def _validate_module_name(name: str) -> str:
    value = (name or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)*", value):
        raise ToolError("exploit/module name must match dotted module syntax (e.g. exploit.remote.browser.addjavascriptinterface)")
    return value


def drozer_exploit_info(exploit_name: str) -> Dict[str, Any]:
    require_authorization()
    require_device()
    _ensure_drozer_running()
    name = _validate_module_name(exploit_name)
    output = _drozer_console([f"module info {name}"], timeout=120)
    if re.search(r"(?i)(unknown|not found|no such|invalid module|error)", output):
        fallback = _drozer_console([f"help {name}"], timeout=120)
        if not re.search(r"(?i)(unknown|not found|no such|invalid module)", fallback):
            output = fallback
    artifact = run_dir() / "drozer_mcp" / f"exploit_info_{safe_name(name)}.txt"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text(output, errors="ignore")
    return {"ok": True, "exploit": name, "output": truncate(output, 12000), "artifact": str(artifact)}


def drozer_exploit_build(exploit_name: str, arguments: str = "") -> Dict[str, Any]:
    require_authorization()
    require_device()
    _ensure_drozer_running()
    name = _validate_module_name(exploit_name)
    command = f"run {name}" + (f" {arguments.strip()}" if arguments and arguments.strip() else "")
    output = _drozer_console([command], timeout=300)
    artifact = run_dir() / "drozer_mcp" / f"exploit_build_{safe_name(name)}.txt"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text(output, errors="ignore")
    return {"ok": True, "exploit": name, "command": command, "output": truncate(output, 12000), "artifact": str(artifact)}


def drozer_payload_generate(
    payload_type: str = "drozer",
    server: str = "127.0.0.1",
    port: int = DROZER_PORT,
) -> Dict[str, Any]:
    require_authorization()
    ptype = (payload_type or "drozer").strip()
    srv = (server or "127.0.0.1").strip()
    try:
        p = int(port)
    except (TypeError, ValueError):
        raise ToolError("port must be an integer")
    if not (1 <= p <= 65535):
        raise ToolError("port must be between 1 and 65535")
    local = srv in ("", "127.0.0.1", "localhost", "0.0.0.0")
    console_cmd = "drozer console connect" if local else f"drozer console connect --server {srv}:{p}"
    spec = {
        "type": ptype,
        "server": srv,
        "port": p,
        "drozer_agent_component": "com.withsecure.dz/com.WithSecure.dz.services.ServerService",
        "adb_forward": f"adb forward tcp:{DROZER_PORT} tcp:{DROZER_PORT}",
        "reverse_forward": f"adb reverse tcp:{p} tcp:{DROZER_PORT}",
        "drozer_console_command": console_cmd,
        "notes": (
            "Connection/payload profile for drozer IPC testing. For a local agent use the default "
            "console connect; for a remote agent expose the agent port over adb reverse/forward "
            "or network reachability, then run the console command on the testing host."
        ),
    }
    out_dir = run_dir() / "drozer_mcp"
    out_dir.mkdir(parents=True, exist_ok=True)
    artifact = out_dir / f"payload_{safe_name(ptype)}_{p}.json"
    artifact.write_text(json.dumps(spec, indent=2), errors="ignore")
    spec_result = dict(spec)
    spec_result["ok"] = True
    spec_result["artifact"] = str(artifact)
    return spec_result


def drozer_ssl_create(ssl_type: str = "ca", common_name: str = "viny-motion-test", days: int = 365) -> Dict[str, Any]:
    require_authorization()
    openssl = which_cmd("openssl")
    if not openssl:
        raise ToolError("openssl not found on PATH")
    kind = (ssl_type or "ca").strip().lower()
    if kind not in ("ca", "server", "client"):
        raise ToolError("ssl_type must be one of: ca, server, client")
    try:
        days_i = max(1, min(int(days), 3650))
    except (TypeError, ValueError):
        raise ToolError("days must be an integer")
    cn = (common_name or "viny-motion-test").strip()[:120]
    ssl_dir = run_dir() / "drozer_mcp" / "ssl"
    ssl_dir.mkdir(parents=True, exist_ok=True)
    created: List[str] = []
    outputs: List[str] = []
    ca_key, ca_crt = ssl_dir / "ca.key", ssl_dir / "ca.crt"
    if kind == "ca" or not (ca_crt.is_file() and ca_key.is_file()):
        res = run_cmd(
            [
                openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(ca_key), "-out", str(ca_crt),
                "-days", str(days_i), "-subj", f"/CN={cn}-CA",
            ],
            timeout=120,
        )
        outputs.append(res.text(1000))
        if res.rc != 0:
            raise ToolError(f"openssl CA generation failed: {res.text(1000)}")
        created += [str(ca_key), str(ca_crt)]
    if kind in ("server", "client"):
        key_path = ssl_dir / f"{kind}.key"
        csr_path = ssl_dir / f"{kind}.csr"
        crt_path = ssl_dir / f"{kind}.crt"
        ext_args = ["-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"] if kind == "server" else []
        res = run_cmd(
            [
                openssl, "req", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key_path), "-out", str(csr_path),
                "-subj", f"/CN={cn}",
            ] + ext_args,
            timeout=120,
        )
        outputs.append(res.text(1000))
        if res.rc != 0:
            raise ToolError(f"openssl CSR generation failed: {res.text(1000)}")
        ext_file = ssl_dir / f"{kind}.ext"
        if kind == "server":
            ext_file.write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n", errors="ignore")
        else:
            ext_file.write_text("extendedKeyUsage=clientAuth\n", errors="ignore")
        res = run_cmd(
            [
                openssl, "x509", "-req", "-in", str(csr_path), "-CA", str(ca_crt),
                "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(crt_path),
                "-days", str(days_i), "-extfile", str(ext_file),
            ],
            timeout=120,
        )
        outputs.append(res.text(1000))
        if res.rc != 0:
            raise ToolError(f"openssl signing failed: {res.text(1000)}")
        created += [str(key_path), str(csr_path), str(crt_path)]
    return {"ok": True, "type": kind, "common_name": cn, "days": days_i, "created": created, "output": "\n".join(outputs)[-4000:]}


def drozer_ssl_show() -> Dict[str, Any]:
    openssl = which_cmd("openssl")
    roots = [run_dir() / "drozer_mcp" / "ssl"]
    ssl_dir = roots[0]
    certs: List[Dict[str, Any]] = []
    if ssl_dir.is_dir():
        for path in sorted(ssl_dir.glob("*")):
            if path.suffix.lower() not in (".crt", ".pem", ".cer") or not path.is_file():
                continue
            entry: Dict[str, Any] = {"file": str(path), "size_bytes": path.stat().st_size}
            if openssl:
                res = run_cmd([openssl, "x509", "-in", str(path), "-noout", "-subject", "-issuer", "-dates"], timeout=20)
                entry["details"] = res.out.strip() if res.ok else res.text(500)
            certs.append(entry)
    return {"ok": True, "ssl_dir": str(ssl_dir), "count": len(certs), "certs": certs}


def drozer_module_search(query: str) -> Dict[str, Any]:
    require_authorization()
    require_device()
    _ensure_drozer_running()
    q = (query or "").strip()
    if not q:
        raise ToolError("query is required")
    output = _drozer_console([f"module search {q}"], timeout=120)
    artifact = run_dir() / "drozer_mcp" / f"module_search_{safe_name(q)}.txt"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text(output, errors="ignore")
    return {"ok": True, "query": q, "output": truncate(output, 12000), "artifact": str(artifact)}


def drozer_module_list_categories() -> Dict[str, Any]:
    require_authorization()
    require_device()
    _ensure_drozer_running()
    names = _drozer_module_names()
    categories: Dict[str, int] = {}
    for name in names:
        prefix = ".".join(name.split(".")[:2]) if name.startswith(("app.", "scanner.", "exploit.", "tools.", "information.", "shell.")) else name.split(".")[0]
        categories[prefix] = categories.get(prefix, 0) + 1
    artifact = run_dir() / "drozer_mcp" / "module_categories.json"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text(json.dumps({"total": len(names), "categories": categories, "modules": names}, indent=2), errors="ignore")
    return {"ok": True, "total_modules": len(names), "categories": categories, "artifact": str(artifact)}


def drozer_module_install(module_name: str) -> Dict[str, Any]:
    require_authorization()
    require_device()
    _ensure_drozer_running()
    name = _validate_module_name(module_name)
    output = _drozer_console([f"module install {name}"], timeout=180)
    artifact = run_dir() / "drozer_mcp" / f"module_install_{safe_name(name)}.txt"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text(output, errors="ignore")
    return {"ok": True, "module": name, "output": truncate(output, 12000), "artifact": str(artifact)}


def list_pipeline_phases() -> Dict[str, Any]:
    if not PHASES_DIR.is_dir():
        return {"ok": True, "phases": [], "count": 0}
    phases = sorted(p.stem for p in PHASES_DIR.glob("*.sh"))
    return {"ok": True, "phases": phases, "count": len(phases), "phases_dir": str(PHASES_DIR)}


def _stage_apk(rd: Path) -> Optional[str]:
    target = rd / "app.apk"
    if target.exists():
        return str(target)
    apk = maybe_config_apk(None)
    if not apk:
        return None
    try:
        if not target.exists():
            try:
                target.symlink_to(apk)
            except OSError:
                import shutil
                shutil.copy2(apk, target)
    except OSError:
        return None
    return str(target) if target.exists() else None


def _run_phase_script(
    phase: str,
    rd: Path,
    extra_args: Optional[List[str]] = None,
    timeout: int = 1200,
) -> "object":
    phase_name = (phase or "").strip()
    if phase_name.endswith(".sh"):
        phase_name = phase_name[:-3]
    if "/" in phase_name or "\\" in phase_name or ".." in phase_name:
        raise ToolError("Invalid phase name")
    script = PHASES_DIR / f"{phase_name}.sh"
    if not script.is_file():
        available = ", ".join(sorted(p.stem for p in PHASES_DIR.glob("*.sh")))
        raise ToolError(f"Unknown phase: {phase}. Available: {available}")
    rd.mkdir(parents=True, exist_ok=True)
    staged = _stage_apk(rd)
    env = env_with({
        "REUSE_RUN_DIR": str(rd),
        "TARGET_CONFIG": str(config_path()),
        "PROFILE_PHASE": phase_name,
    })
    res = run_cmd(["bash", str(script)] + list(extra_args or []), timeout=timeout, cwd=PIPELINE_ROOT, env=env)
    res.staged_apk = staged  # type: ignore[attr-defined]
    return res


def run_pipeline_phase(
    phase: str,
    run_dir_override: Optional[str] = None,
    timeout: int = 1200,
) -> Dict[str, Any]:
    require_authorization()
    rd = Path(run_dir_override).expanduser() if run_dir_override else run_dir()
    res = _run_phase_script(phase, rd, timeout=max(10, min(int(timeout), 7200)))
    phase_name = phase[:-3] if phase.endswith(".sh") else phase
    return {
        "ok": res.rc == 0,  # type: ignore[attr-defined]
        "phase": phase_name,
        "returncode": res.rc,  # type: ignore[attr-defined]
        "timed_out": res.timed_out,  # type: ignore[attr-defined]
        "run_dir": str(rd),
        "output": res.text(10000),  # type: ignore[attr-defined]
    }


def generate_report(run_dir_override: Optional[str] = None) -> Dict[str, Any]:
    require_authorization()
    rd = Path(run_dir_override).expanduser() if run_dir_override else run_dir()
    res = _run_phase_script("08_findings_report", rd, timeout=300)
    summary: Optional[Dict[str, Any]] = None
    summary_path = rd / "summary.json"
    if summary_path.is_file():
        try:
            summary = json.loads(summary_path.read_text(errors="ignore"))
        except Exception:
            summary = None
    report = rd / "REPORT.md"
    assess = rd / "ASSESS_REPORT.md"
    return {
        "ok": res.rc == 0,  # type: ignore[attr-defined]
        "run_dir": str(rd),
        "returncode": res.rc,  # type: ignore[attr-defined]
        "report": str(report) if report.is_file() else None,
        "assess_report": str(assess) if assess.is_file() else None,
        "summary_json": str(summary_path) if summary_path.is_file() else None,
        "summary": summary,
        "output": res.text(4000),  # type: ignore[attr-defined]
    }


def run_dast(endpoints_file: Optional[str] = None, deep: bool = False, timeout: int = 900) -> Dict[str, Any]:
    require_authorization()
    rd = run_dir()
    if endpoints_file:
        src = Path(endpoints_file).expanduser()
        if not src.is_file():
            raise ToolError(f"Endpoints file not found: {src}")
        traffic_dir = rd / "traffic"
        traffic_dir.mkdir(parents=True, exist_ok=True)
        lines = [ln.strip() for ln in src.read_text(errors="ignore").splitlines() if ln.strip()]
        (traffic_dir / "api_endpoints.txt").write_text("\n".join(lines) + "\n", errors="ignore")
    res = _run_phase_script("18_dastforge", rd, extra_args=["--deep"] if deep else [], timeout=max(30, min(int(timeout), 3600)))
    chain_dir = rd / "vuln_chaining"
    artifacts = [str(p) for p in sorted(chain_dir.glob("*")) if p.is_file()] if chain_dir.is_dir() else []
    return {
        "ok": res.rc == 0,  # type: ignore[attr-defined]
        "phase": "18_dastforge",
        "deep": bool(deep),
        "run_dir": str(rd),
        "returncode": res.rc,  # type: ignore[attr-defined]
        "output": res.text(12000),  # type: ignore[attr-defined]
        "artifacts": artifacts,
    }


def full_pentest(
    apk_path: Optional[str] = None,
    package: Optional[str] = None,
    dynamic: bool = True,
    record_findings: bool = True,
) -> Dict[str, Any]:
    require_authorization()
    from pt_dynamic import full_dynamic_analysis
    from pt_static import full_static_analysis

    summary: Dict[str, Any] = {"ok": True, "run_dir": str(run_dir()), "steps": {}}
    static_result: Dict[str, Any] = {}
    try:
        static_result = full_static_analysis(apk_path, record_findings=record_findings)
        summary["steps"]["static"] = {
            "ok": static_result.get("ok"),
            "package": static_result.get("package"),
            "secrets_total": (static_result.get("secrets") or {}).get("summary", {}).get("total"),
            "credential_keywords": (static_result.get("credential_keywords") or {}).get("count"),
            "findings_added": static_result.get("findings_added"),
            "artifacts": static_result.get("artifacts"),
        }
    except Exception as exc:
        summary["steps"]["static"] = {"ok": False, "error": str(exc)}
        summary["ok"] = False
    if dynamic:
        try:
            dyn = full_dynamic_analysis(
                package=package or static_result.get("package"),
                apk_path=apk_path,
                record_findings=record_findings,
            )
            summary["steps"]["dynamic"] = {
                "ok": dyn.get("ok"),
                "device": dyn.get("device"),
                "traffic": {k: (dyn.get("traffic") or {}).get(k) for k in ("endpoints_count", "hosts_count", "sensitive_count")} if dyn.get("traffic") else None,
                "storage": dyn.get("storage"),
                "errors": dyn.get("errors"),
                "findings_added": dyn.get("findings_added"),
            }
        except Exception as exc:
            summary["steps"]["dynamic"] = {"ok": False, "error": str(exc)}
    try:
        summary["steps"]["report"] = generate_report()
    except Exception as exc:
        summary["steps"]["report"] = {"ok": False, "error": str(exc)}
    return summary
