#!/usr/bin/env python3
"""Dynamic/runtime tooling for the viny-motion MCP server."""

from __future__ import annotations

import os
import re
import shlex
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse
from xml.etree import ElementTree as ET

from pt_core import (
    FRIDA_SCRIPTS_DIR,
    ToolError,
    adb,
    adb_argv,
    cfg_get,
    device_status,
    emulator_profiles,
    emulator_root,
    emulator_start,
    env_with,
    json_safe,
    proxy_settings,
    require_authorization,
    require_device,
    resolve_apk_path,
    resolve_package,
    run_bytes,
    run_cmd,
    run_dir,
    safe_name,
    truncate,
    which_cmd,
)
from pt_findings import fadd

SENSITIVE_WORD_RE = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|auth|credential|jwt|session|cookie|pin|otp)"
)


def install_apk(apk_path: Optional[str] = None) -> Dict[str, Any]:
    require_authorization()
    apk = resolve_apk_path(apk_path)
    res = adb("install", "-r", str(apk), timeout=240)
    combined = res.out + res.err
    installed = res.rc == 0 and "success" in combined.lower()
    return {
        "ok": installed,
        "apk_path": str(apk),
        "package_name": str(cfg_get("apk.package_name", "") or ""),
        "output": res.text(4000),
    }


def uninstall_app(package: Optional[str] = None) -> Dict[str, Any]:
    require_authorization()
    require_device()
    pkg = resolve_package(package)
    res = adb("uninstall", pkg, timeout=120)
    return {"ok": res.rc == 0 and "success" in (res.out + res.err).lower(), "package": pkg, "output": res.text(2000)}


def launch_app(package: Optional[str] = None) -> Dict[str, Any]:
    require_authorization()
    require_device()
    pkg = resolve_package(package)
    resolved = adb("shell", "cmd", "package", "resolve-activity", "--brief", pkg, timeout=20)
    activity = ""
    if resolved.ok:
        lines = [ln.strip() for ln in resolved.out.splitlines() if ln.strip()]
        if lines and "/" in lines[-1]:
            activity = lines[-1]
    if activity:
        res = adb("shell", "am", "start", "-n", activity, timeout=30)
    else:
        res = adb("shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1", timeout=30)
    return {"ok": res.rc == 0, "package": pkg, "activity": activity or None, "output": res.text(2000)}


def stop_app(package: Optional[str] = None) -> Dict[str, Any]:
    require_authorization()
    require_device()
    pkg = resolve_package(package)
    res = adb("shell", "am", "force-stop", pkg, timeout=30)
    return {"ok": res.rc == 0, "package": pkg, "output": res.text(1000)}


def clear_app_data(package: Optional[str] = None) -> Dict[str, Any]:
    require_authorization()
    require_device()
    pkg = resolve_package(package)
    res = adb("shell", "pm", "clear", pkg, timeout=30)
    return {"ok": res.rc == 0 and "success" in res.out.lower(), "package": pkg, "output": res.text(1000)}


def set_proxy(host: Optional[str] = None, port: Optional[int] = None) -> Dict[str, Any]:
    require_authorization()
    require_device()
    conf = proxy_settings(host, port)
    if not conf:
        raise ToolError("Proxy host/port not provided and proxy.host/proxy.port missing in config/target.yaml")
    h, p = conf
    res = adb("shell", "settings", "put", "global", "http_proxy", f"{h}:{p}", timeout=20)
    return {"ok": res.rc == 0, "proxy": f"{h}:{p}", "output": res.text(1000)}


def clear_proxy() -> Dict[str, Any]:
    require_authorization()
    require_device()
    res = adb("shell", "settings", "put", "global", "http_proxy", ":0", timeout=20)
    return {"ok": res.rc == 0, "output": res.text(1000)}


def adb_shell(command: str, timeout: int = 60) -> Dict[str, Any]:
    require_authorization()
    require_device()
    if not command or not command.strip():
        raise ToolError("command is required")
    res = adb("shell", command, timeout=max(1, min(int(timeout), 1200)))
    return {"ok": res.rc == 0, "returncode": res.rc, "command": command, "output": res.text(12000)}


def logcat(
    package: Optional[str] = None,
    lines: int = 200,
    level: Optional[str] = None,
    clear: bool = False,
    duration: Optional[int] = None,
) -> Dict[str, Any]:
    require_authorization()
    require_device()
    lines = max(1, min(int(lines), 5000))
    lvl = (level or "").strip().upper()
    if lvl and lvl not in ("V", "D", "I", "W", "E", "F", "S"):
        raise ToolError("level must be one of V, D, I, W, E, F, S")
    if clear:
        adb("logcat", "-c", timeout=20)
    if duration:
        time.sleep(max(1, min(int(duration), 120)))
    args: List[str] = ["logcat", "-d", "-v", "time", "-t", str(lines)]
    pid = None
    if package:
        pkg = resolve_package(package)
        pid_res = adb("shell", "pidof", pkg, timeout=10)
        pid_text = pid_res.out.strip().split()[0] if pid_res.ok and pid_res.out.strip() else ""
        if pid_text.isdigit():
            pid = pid_text
            args += ["--pid", pid]
    if lvl:
        args.append(f"*:{lvl}")
    res = adb(*args, timeout=60)
    return {
        "ok": res.rc == 0,
        "package": package,
        "pid": pid,
        "lines_requested": lines,
        "output": res.text(20000),
    }


def objection_command(package: Optional[str] = None, command: str = "", timeout: int = 60) -> Dict[str, Any]:
    require_authorization()
    require_device()
    pkg = resolve_package(package)
    if not command or not command.strip():
        raise ToolError("command is required")
    if not which_cmd("objection"):
        raise ToolError("objection not found. Install with: pip install objection")
    timeout = max(5, min(int(timeout), 600))
    argv = ["timeout", str(timeout), "objection", "-g", pkg, "explore", "--startup-command", command]
    res = run_cmd(argv, timeout=timeout + 15)
    out = run_dir() / "objection" / f"{safe_name(command)}.txt"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(res.text(50000), errors="ignore")
    return {
        "ok": res.rc == 0 and not res.timed_out,
        "package": pkg,
        "command": command,
        "returncode": res.rc,
        "timed_out": res.timed_out or res.rc == 124,
        "output": res.text(12000),
        "artifact": str(out),
    }


def objection_ssl_pinning_bypass(package: Optional[str] = None, timeout: int = 60) -> Dict[str, Any]:
    return objection_command(package, "android sslpinning disable", timeout=timeout)


def objection_root_bypass(package: Optional[str] = None, timeout: int = 60) -> Dict[str, Any]:
    return objection_command(package, "android root disable", timeout=timeout)


def ssl_pinning_bypass(package: Optional[str] = None, method: str = "objection", duration: int = 10) -> Dict[str, Any]:
    method = (method or "objection").strip().lower()
    if method in ("objection", "obj"):
        return objection_ssl_pinning_bypass(package, timeout=max(int(duration), 20))
    if method in ("frida", "script"):
        return frida_run_script(package, "ssl-pinning-bypass.js", spawn=True, duration=duration)
    raise ToolError("method must be 'objection' or 'frida'")


def root_bypass(package: Optional[str] = None, method: str = "objection", duration: int = 10) -> Dict[str, Any]:
    method = (method or "objection").strip().lower()
    if method in ("objection", "obj"):
        return objection_root_bypass(package, timeout=max(int(duration), 20))
    if method in ("frida", "script"):
        return frida_run_script(package, "root-detection-bypass.js", spawn=True, duration=duration)
    raise ToolError("method must be 'objection' or 'frida'")


def frida_ps() -> Dict[str, Any]:
    require_authorization()
    require_device()
    binary = which_cmd("frida-ps")
    if not binary:
        raise ToolError("frida-ps not found. Install with: pip install frida-tools")
    res = run_cmd([binary, "-U"], timeout=30)
    return {"ok": res.rc == 0, "output": res.text(12000)}


def frida_list_scripts() -> Dict[str, Any]:
    if not FRIDA_SCRIPTS_DIR.is_dir():
        return {"ok": True, "dir": str(FRIDA_SCRIPTS_DIR), "count": 0, "scripts": []}
    scripts = []
    for path in sorted(FRIDA_SCRIPTS_DIR.glob("*.js")):
        try:
            size = path.stat().st_size
        except OSError:
            size = 0
        scripts.append({"name": path.name, "size_bytes": size})
    return {"ok": True, "dir": str(FRIDA_SCRIPTS_DIR), "count": len(scripts), "scripts": scripts}


def _resolve_frida_script(script: str) -> Path:
    if not script:
        raise ToolError("script is required (path or name from extras/frida-scripts/)")
    path = Path(script).expanduser()
    if path.is_file():
        return path
    candidate = FRIDA_SCRIPTS_DIR / script
    if candidate.is_file():
        return candidate
    if not script.endswith(".js"):
        candidate = FRIDA_SCRIPTS_DIR / (script + ".js")
        if candidate.is_file():
            return candidate
    available = [x.name for x in sorted(FRIDA_SCRIPTS_DIR.glob("*.js"))] if FRIDA_SCRIPTS_DIR.is_dir() else []
    raise ToolError(f"Frida script not found: {script}. Available built-ins: {', '.join(available[:30])}")


def frida_run_script(
    package: Optional[str] = None,
    script: str = "ssl-pinning-bypass.js",
    spawn: bool = True,
    duration: int = 10,
    extra_args: str = "",
) -> Dict[str, Any]:
    require_authorization()
    require_device()
    pkg = resolve_package(package)
    script_path = _resolve_frida_script(script)
    binary = which_cmd("frida")
    if not binary:
        raise ToolError("frida CLI not found. Install with: pip install frida-tools")
    duration = max(1, min(int(duration), 300))
    argv = (
        [binary, "-U", "-f", pkg, "-l", str(script_path), "--no-pause"]
        if spawn
        else [binary, "-U", pkg, "-l", str(script_path)]
    )
    if extra_args:
        argv += shlex.split(extra_args)
    log_path = run_dir() / "frida" / f"{safe_name(script_path.stem)}_{int(time.time())}.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    output = ""
    rc: Optional[int] = None
    try:
        proc = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            env=env_with(),
            start_new_session=True,
        )
        try:
            out, _ = proc.communicate(timeout=duration)
            rc = proc.returncode
            output = out or ""
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), 15)
            except Exception:
                proc.terminate()
            try:
                out, _ = proc.communicate(timeout=5)
            except Exception:
                try:
                    os.killpg(os.getpgid(proc.pid), 9)
                except Exception:
                    proc.kill()
                out, _ = proc.communicate()
            output = out or ""
            rc = proc.returncode
    except FileNotFoundError:
        raise ToolError("frida CLI not found")
    log_path.write_text(output, errors="ignore")
    return {
        "ok": True,
        "package": pkg,
        "script": str(script_path),
        "spawn": bool(spawn),
        "duration_seconds": duration,
        "returncode": rc,
        "output": truncate(output, 12000),
        "artifact": str(log_path),
    }


def _app_list(pkg: str, rel: str) -> List[str]:
    rel = rel.strip("/")
    commands: List[List[str]] = []
    if rel:
        commands.append(["shell", "run-as", pkg, "ls", "-1", rel])
        commands.append(["shell", "ls", "-1", f"/data/data/{pkg}/{rel}"])
        commands.append(["shell", f"su -c 'ls -1 /data/data/{pkg}/{rel}'"])
    else:
        commands.append(["shell", "run-as", pkg, "ls", "-1"])
        commands.append(["shell", "ls", "-1", f"/data/data/{pkg}"])
        commands.append(["shell", f"su -c 'ls -1 /data/data/{pkg}'"])
    for args in commands:
        res = adb(*args, timeout=20)
        if res.ok:
            entries = [ln.strip() for ln in res.out.splitlines() if ln.strip() and ln.strip() not in (".", "..")]
            if entries:
                return entries
    return []


def _pull_app_file(pkg: str, rel: str, dest: Path) -> bool:
    rel = rel.lstrip("/")
    attempts = [
        adb_argv() + ["exec-out", "run-as", pkg, "cat", rel],
        adb_argv() + ["exec-out", "cat", f"/data/data/{pkg}/{rel}"],
        adb_argv() + ["exec-out", "su", "-c", f"cat /data/data/{pkg}/{rel}"],
    ]
    dest.parent.mkdir(parents=True, exist_ok=True)
    for argv in attempts:
        rc, out, _err = run_bytes(argv, timeout=30)
        if rc == 0:
            dest.write_bytes(out)
            return True
    return False


def _parse_prefs_file(path: Path) -> List[Dict[str, Any]]:
    entries: List[Dict[str, Any]] = []
    try:
        root = ET.parse(path).getroot()
    except Exception:
        return entries
    for child in root:
        name = child.get("name")
        if not name:
            continue
        tag = child.tag.split("}")[-1]
        if tag == "set":
            value: Any = [sub.text or "" for sub in child]
        elif child.get("value") is not None:
            value = child.get("value")
        else:
            value = child.text or ""
        text_value = str(value) if not isinstance(value, list) else str(value)
        entries.append({
            "file": path.name,
            "key": name,
            "type": tag,
            "value": truncate(text_value, 500),
            "sensitive": bool(SENSITIVE_WORD_RE.search(name)),
        })
    return entries


def _pull_shared_prefs(pkg: str, out_dir: Path) -> Tuple[List[str], List[Dict[str, Any]]]:
    out_dir.mkdir(parents=True, exist_ok=True)
    files = _app_list(pkg, "shared_prefs")
    pulled: List[str] = []
    entries: List[Dict[str, Any]] = []
    for name in files:
        if not name or name.endswith("/"):
            continue
        dest = out_dir / safe_name(name)
        if _pull_app_file(pkg, f"shared_prefs/{name}", dest):
            pulled.append(str(dest))
            entries.extend(_parse_prefs_file(dest))
    return pulled, entries


def _sqlite_tables(path: Path) -> Tuple[bool, List[str], Optional[str]]:
    try:
        with path.open("rb") as fh:
            header = fh.read(16)
    except OSError:
        return False, [], "unreadable"
    if header != b"SQLite format 3\x00":
        return False, [], "not sqlite (encrypted or non-database file)"
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()
            return True, [str(r[0]) for r in rows], None
        finally:
            conn.close()
    except sqlite3.Error as exc:
        return True, [], str(exc)


def _pull_databases(pkg: str, out_dir: Path) -> Tuple[List[str], List[Dict[str, Any]]]:
    out_dir.mkdir(parents=True, exist_ok=True)
    files = _app_list(pkg, "databases")
    pulled: List[str] = []
    info: List[Dict[str, Any]] = []
    for name in files:
        if not name or name.endswith("/"):
            continue
        dest = out_dir / safe_name(name)
        if not _pull_app_file(pkg, f"databases/{name}", dest):
            continue
        pulled.append(str(dest))
        is_sqlite, tables, err = _sqlite_tables(dest)
        entry: Dict[str, Any] = {
            "name": name,
            "path": str(dest),
            "size_bytes": dest.stat().st_size,
            "sqlite": is_sqlite,
            "tables": tables,
        }
        if err:
            entry["note"] = err
        info.append(entry)
    return pulled, info


def dump_storage_impl(pkg: str, record_findings: bool = True) -> Dict[str, Any]:
    storage = run_dir() / "storage"
    prefs_dir = storage / "shared_prefs"
    db_dir = storage / "databases"
    files_dir = storage / "files"
    for directory in (prefs_dir, db_dir, files_dir):
        directory.mkdir(parents=True, exist_ok=True)
    prefs_files, prefs_entries = _pull_shared_prefs(pkg, prefs_dir)
    suspicious = [e for e in prefs_entries if e.get("sensitive")]
    db_files, db_info = _pull_databases(pkg, db_dir)
    files = _app_list(pkg, "files")
    pulled_files: List[str] = []
    for name in files:
        if not name or name.endswith("/"):
            continue
        dest = files_dir / safe_name(name)
        if _pull_app_file(pkg, f"files/{name}", dest):
            pulled_files.append(str(dest))
        else:
            sub_entries = _app_list(pkg, f"files/{name}")
            for sub in sub_entries[:50]:
                sub_dest = files_dir / safe_name(name) / safe_name(sub)
                if _pull_app_file(pkg, f"files/{name}/{sub}", sub_dest):
                    pulled_files.append(str(sub_dest))
    perms_res = adb("shell", f"run-as {pkg} ls -la .", timeout=20)
    if not perms_res.ok:
        perms_res = adb("shell", f"ls -la /data/data/{pkg}", timeout=20)
    perms_artifact = storage / "permissions.txt"
    perms_artifact.write_text(perms_res.text(20000), errors="ignore")
    perms_text = perms_res.out or ""
    insecure_perms = sum(1 for ln in perms_text.splitlines() if "rwxrwx" in ln or "world-readable" in ln or "world-writable" in ln)
    ext_res = adb("shell", "ls", f"/sdcard/Android/data/{pkg}/", timeout=15)
    external_lines = [ln for ln in ext_res.out.splitlines() if ln.strip()]
    (storage / "external_data.txt").write_text("\n".join(external_lines), errors="ignore")
    unencrypted = [d for d in db_info if d.get("sqlite")]
    findings_added: List[str] = []
    if record_findings:
        try:
            if suspicious:
                fid = fadd(
                    "Sensitive data in SharedPreferences",
                    "MEDIUM",
                    "CERTAIN",
                    "CWE-312",
                    "A04:2021",
                    evidence=[str(prefs_dir)],
                    component=pkg,
                    tags=["storage", "secrets"],
                    remediation="Use EncryptedSharedPreferences / Keystore-backed encryption; do not store secrets in plaintext",
                    phase="mcp-storage",
                )
                if fid:
                    findings_added.append(fid)
            for db in unencrypted:
                fid = fadd(
                    f"Unencrypted SQLite database ({db['name']}, {len(db.get('tables', []))} tables)",
                    "LOW",
                    "CERTAIN",
                    "CWE-311",
                    "A04:2021",
                    evidence=[db["path"]],
                    component=pkg,
                    tags=["storage", "database"],
                    remediation="Encrypt sensitive local databases (SQLCipher / Keystore) and minimise stored data",
                    phase="mcp-storage",
                )
                if fid:
                    findings_added.append(fid)
            if insecure_perms > 0:
                fid = fadd(
                    f"Insecure file permissions ({insecure_perms} entries)",
                    "MEDIUM",
                    "CERTAIN",
                    "CWE-276",
                    "A01:2021",
                    evidence=[str(perms_artifact)],
                    component=pkg,
                    tags=["storage", "permissions"],
                    phase="mcp-storage",
                )
                if fid:
                    findings_added.append(fid)
            if external_lines:
                fid = fadd(
                    f"App external data accessible ({len(external_lines)} entries)",
                    "LOW",
                    "CERTAIN",
                    "CWE-200",
                    "A01:2021",
                    evidence=[str(storage / "external_data.txt")],
                    component=pkg,
                    tags=["storage", "external"],
                    phase="mcp-storage",
                )
                if fid:
                    findings_added.append(fid)
        except Exception:
            pass
    return {
        "ok": True,
        "package": pkg,
        "storage_dir": str(storage),
        "shared_prefs": {
            "files": prefs_files,
            "count": len(prefs_files),
            "entries": prefs_entries[:200],
            "entries_count": len(prefs_entries),
            "suspicious": suspicious[:100],
            "suspicious_count": len(suspicious),
        },
        "databases": {
            "files": db_files,
            "count": len(db_files),
            "databases": db_info,
            "unencrypted_count": len(unencrypted),
        },
        "files": {"pulled": pulled_files, "count": len(pulled_files)},
        "permissions": {"entries": len(perms_text.splitlines()), "insecure": insecure_perms, "artifact": str(perms_artifact)},
        "external_data": {"entries": len(external_lines), "artifact": str(storage / "external_data.txt")},
        "findings_added": findings_added,
    }


def dump_storage(package: Optional[str] = None, record_findings: bool = True) -> Dict[str, Any]:
    require_authorization()
    require_device()
    return dump_storage_impl(resolve_package(package), record_findings=record_findings)


def read_shared_prefs(package: Optional[str] = None) -> Dict[str, Any]:
    require_authorization()
    require_device()
    pkg = resolve_package(package)
    out_dir = run_dir() / "storage" / "shared_prefs"
    pulled, entries = _pull_shared_prefs(pkg, out_dir)
    suspicious = [e for e in entries if e.get("sensitive")]
    return {
        "ok": True,
        "package": pkg,
        "files": pulled,
        "entries_count": len(entries),
        "entries": entries[:300],
        "suspicious": suspicious[:100],
    }


def list_databases(package: Optional[str] = None) -> Dict[str, Any]:
    require_authorization()
    require_device()
    pkg = resolve_package(package)
    out_dir = run_dir() / "storage" / "databases"
    pulled, info = _pull_databases(pkg, out_dir)
    return {"ok": True, "package": pkg, "files": pulled, "count": len(info), "databases": info}


def list_app_files(package: Optional[str] = None, subdir: str = "") -> Dict[str, Any]:
    require_authorization()
    require_device()
    pkg = resolve_package(package)
    sub = (subdir or "").strip().strip("/")
    if ".." in sub.split("/"):
        raise ToolError("subdir must not contain '..'")
    entries = _app_list(pkg, sub)
    return {"ok": True, "package": pkg, "subdir": sub, "count": len(entries), "entries": entries}


def query_database(
    package: Optional[str] = None,
    database: Optional[str] = None,
    query: str = "SELECT name, sql FROM sqlite_master WHERE type='table'",
    limit: int = 100,
) -> Dict[str, Any]:
    require_authorization()
    require_device()
    pkg = resolve_package(package)
    q = (query or "").strip()
    if not re.match(r"(?is)^(select|pragma|with|explain)\b", q):
        raise ToolError("Only read-only queries are allowed (SELECT / PRAGMA / WITH / EXPLAIN)")
    if ";" in q.rstrip(";"):
        raise ToolError("Multiple SQL statements are not allowed")
    db_dir = run_dir() / "storage" / "databases"
    existing = [p for p in db_dir.iterdir() if p.is_file()] if db_dir.is_dir() else []
    if not existing:
        _pull_databases(pkg, db_dir)
    files = [p for p in sorted(db_dir.iterdir()) if p.is_file() and not p.name.endswith(("-wal", "-shm", "-journal"))] if db_dir.is_dir() else []
    chosen: Optional[Path] = None
    if database:
        for p in files:
            if p.name == database or p.name == safe_name(database):
                chosen = p
                break
        if not chosen:
            raise ToolError(f"Database not found: {database}. Available: {', '.join(p.name for p in files)}")
    elif len(files) == 1:
        chosen = files[0]
    else:
        raise ToolError(f"Specify database. Available: {', '.join(p.name for p in files) or 'none'}")
    limit = max(1, min(int(limit), 1000))
    try:
        conn = sqlite3.connect(f"file:{chosen}?mode=ro", uri=True)
        try:
            cur = conn.execute(q)
            columns = [d[0] for d in (cur.description or [])]
            rows = cur.fetchmany(limit + 1)
        finally:
            conn.close()
    except sqlite3.Error as exc:
        raise ToolError(f"SQLite query failed: {exc}")
    truncated = len(rows) > limit
    rows = rows[:limit]
    return {
        "ok": True,
        "package": pkg,
        "database": chosen.name,
        "path": str(chosen),
        "query": q,
        "columns": columns,
        "rows": json_safe(rows),
        "row_count": len(rows),
        "truncated": truncated,
    }


def _extract_traffic_artifacts(log_text: str, out_dir: Path) -> Dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    url_rx = re.compile(r"https?://[A-Za-z0-9][A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*")
    urls = sorted({u.rstrip(".,);'\"") for u in url_rx.findall(log_text)})
    methods = sorted({f"{m} {p}" for m, p in re.findall(r"\b(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)", log_text)})
    hosts = sorted({h for h in (urlparse(u).hostname for u in urls) if h})
    sensitive_lines: List[str] = []
    seen = set()
    sens_rx = re.compile(r"(?i)(token|key|secret|password|auth|bearer|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)")
    for line in log_text.splitlines():
        if sens_rx.search(line):
            stripped = line.strip()[:500]
            if stripped not in seen:
                seen.add(stripped)
                sensitive_lines.append(stripped)
        if len(sensitive_lines) >= 300:
            break
    (out_dir / "logcat.txt").write_text(log_text, errors="ignore")
    (out_dir / "api_endpoints.txt").write_text("\n".join(urls) + ("\n" if urls else ""), errors="ignore")
    (out_dir / "http_methods.txt").write_text("\n".join(methods), errors="ignore")
    (out_dir / "hosts.txt").write_text("\n".join(hosts), errors="ignore")
    (out_dir / "sensitive_data.txt").write_text("\n".join(sensitive_lines), errors="ignore")
    return {
        "dir": str(out_dir),
        "endpoints": urls,
        "endpoints_count": len(urls),
        "methods_count": len(methods),
        "hosts": hosts,
        "hosts_count": len(hosts),
        "sensitive_count": len(sensitive_lines),
        "logcat_chars": len(log_text),
        "artifacts": {
            "logcat": str(out_dir / "logcat.txt"),
            "api_endpoints": str(out_dir / "api_endpoints.txt"),
            "http_methods": str(out_dir / "http_methods.txt"),
            "hosts": str(out_dir / "hosts.txt"),
            "sensitive_data": str(out_dir / "sensitive_data.txt"),
        },
    }


def capture_traffic_impl(
    pkg: str,
    duration: int = 15,
    proxy_host: Optional[str] = None,
    proxy_port: Optional[Any] = None,
    use_proxy: bool = True,
    clear_proxy_after: bool = True,
    record_findings: bool = True,
) -> Dict[str, Any]:
    duration = max(1, min(int(duration), 300))
    out_dir = run_dir() / "traffic"
    out_dir.mkdir(parents=True, exist_ok=True)
    proxy_conf = proxy_settings(proxy_host, proxy_port) if use_proxy else None
    proxy_set = False
    warnings: List[str] = []
    if use_proxy and proxy_conf:
        h, p = proxy_conf
        res = adb("shell", "settings", "put", "global", "http_proxy", f"{h}:{p}", timeout=20)
        proxy_set = res.ok
        if not res.ok:
            warnings.append("failed to set device proxy")
    elif use_proxy:
        warnings.append("proxy not configured in config/target.yaml; capturing via logcat only")
    log_text = ""
    try:
        adb("logcat", "-c", timeout=20)
        adb("shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1", timeout=30)
        time.sleep(duration)
        res = adb("logcat", "-d", "-v", "time", timeout=60)
        log_text = res.out if res.ok else ""
    finally:
        if proxy_set and clear_proxy_after:
            adb("shell", "settings", "put", "global", "http_proxy", ":0", timeout=20)
    extracted = _extract_traffic_artifacts(log_text, out_dir)
    findings_added: List[str] = []
    if record_findings and extracted["sensitive_count"] > 0:
        try:
            fid = fadd(
                "Sensitive data in logcat",
                "HIGH",
                "MEDIUM",
                "CWE-532",
                "A09:2021",
                evidence=[extracted["artifacts"]["sensitive_data"]],
                component=pkg,
                tags=["logging", "traffic"],
                remediation="Do not log secrets/tokens; strip debug logging from release builds",
                phase="mcp-traffic",
            )
            if fid:
                findings_added.append(fid)
        except Exception:
            pass
    return {
        "ok": True,
        "package": pkg,
        "duration_seconds": duration,
        "proxy": f"{proxy_conf[0]}:{proxy_conf[1]}" if proxy_conf else None,
        "proxy_set": proxy_set,
        "warnings": warnings,
        "endpoints": extracted["endpoints"][:200],
        "endpoints_count": extracted["endpoints_count"],
        "methods_count": extracted["methods_count"],
        "hosts": extracted["hosts"][:100],
        "hosts_count": extracted["hosts_count"],
        "sensitive_count": extracted["sensitive_count"],
        "artifacts": extracted["artifacts"],
        "findings_added": findings_added,
    }


def capture_traffic(
    package: Optional[str] = None,
    duration: int = 15,
    proxy_host: Optional[str] = None,
    proxy_port: Optional[int] = None,
    use_proxy: bool = True,
    clear_proxy_after: bool = True,
    record_findings: bool = True,
) -> Dict[str, Any]:
    require_authorization()
    require_device()
    return capture_traffic_impl(
        resolve_package(package), duration, proxy_host, proxy_port,
        use_proxy, clear_proxy_after, record_findings,
    )


def get_api_endpoints(path: Optional[str] = None, max_results: int = 500) -> Dict[str, Any]:
    file_path: Optional[Path] = None
    if path:
        candidate = Path(path).expanduser()
        if candidate.is_dir():
            candidate = candidate / "api_endpoints.txt"
        if candidate.is_file():
            file_path = candidate
    else:
        primary = run_dir() / "traffic" / "api_endpoints.txt"
        if primary.is_file():
            file_path = primary
        else:
            runs_dir = run_dir().parent
            matches = sorted(runs_dir.glob("*/traffic/api_endpoints.txt"), key=lambda p: p.stat().st_mtime, reverse=True) if runs_dir.is_dir() else []
            if matches:
                file_path = matches[0]
    if not file_path:
        return {"ok": True, "file": None, "count": 0, "endpoints": [], "hint": "Run capture_traffic (or phase 06) first"}
    lines = [ln.strip() for ln in file_path.read_text(errors="ignore").splitlines() if ln.strip()]
    cap = max(1, min(int(max_results), 2000))
    return {"ok": True, "file": str(file_path), "count": len(lines), "endpoints": lines[:cap]}


def full_dynamic_analysis(
    package: Optional[str] = None,
    apk_path: Optional[str] = None,
    capture_seconds: int = 15,
    dump_storage_data: bool = True,
    bypass: bool = True,
    use_proxy: bool = True,
    record_findings: bool = True,
) -> Dict[str, Any]:
    require_authorization()
    pkg = resolve_package(package)
    errors: List[str] = []
    result: Dict[str, Any] = {"ok": True, "package": pkg, "run_dir": str(run_dir()), "errors": errors}
    status = device_status()
    if not status.get("online"):
        try:
            start = emulator_start("root", auto_root=True)
            result["emulator_start"] = {
                "ok": start.get("ok"),
                "profile": start.get("profile", "root"),
                "rooted": start.get("rooted"),
                "output": truncate(start.get("output", ""), 1500),
            }
            status = start.get("status") or device_status("root")
        except Exception as exc:
            errors.append(f"emulator start failed: {exc}")
    elif not status.get("rooted") and status.get("serial") == emulator_profiles()["root"]["serial"]:
        try:
            rr = emulator_root("root")
            result["root"] = {"ok": rr.get("ok"), "rooted": rr.get("rooted"), "output": truncate(rr.get("output", ""), 800)}
            status = device_status("root")
        except Exception as exc:
            errors.append(f"auto-root failed: {exc}")
    result["device"] = {k: status.get(k) for k in ("serial", "profile", "online", "rooted", "model", "android_version", "sdk", "abi", "shell_id")}
    if not status.get("online"):
        result["ok"] = False
        result["error"] = "No device online; cannot run dynamic analysis"
        return result
    if apk_path:
        apk = resolve_apk_path(apk_path)
    else:
        from pt_core import maybe_config_apk
        apk = maybe_config_apk(None)
    if apk:
        try:
            inst = install_apk(str(apk))
            result["install"] = {"ok": inst.get("ok"), "apk_path": inst.get("apk_path"), "output": truncate(inst.get("output", ""), 1200)}
        except Exception as exc:
            errors.append(f"install failed: {exc}")
    proxy_conf = proxy_settings() if use_proxy else None
    proxy_set = False
    if proxy_conf:
        try:
            set_proxy(proxy_conf[0], proxy_conf[1])
            proxy_set = True
        except Exception as exc:
            errors.append(f"set_proxy failed: {exc}")
    try:
        adb("logcat", "-c", timeout=20)
        try:
            launch = launch_app(pkg)
            result["launch"] = {"ok": launch.get("ok"), "activity": launch.get("activity")}
        except Exception as exc:
            errors.append(f"launch failed: {exc}")
        if bypass:
            if which_cmd("objection"):
                try:
                    ssl = objection_ssl_pinning_bypass(pkg, timeout=25)
                    result["ssl_pinning_bypass"] = {"ok": ssl.get("ok"), "output": truncate(ssl.get("output", ""), 1500)}
                except Exception as exc:
                    errors.append(f"ssl bypass failed: {exc}")
                try:
                    rootb = objection_root_bypass(pkg, timeout=25)
                    result["root_bypass"] = {"ok": rootb.get("ok"), "output": truncate(rootb.get("output", ""), 800)}
                except Exception as exc:
                    errors.append(f"root bypass failed: {exc}")
            else:
                errors.append("objection not installed; skipped SSL/root bypass")
        try:
            adb("logcat", "-c", timeout=20)
            launch_app(pkg)
            time.sleep(max(1, min(int(capture_seconds), 300)))
            log_res = adb("logcat", "-d", "-v", "time", timeout=60)
            traffic = _extract_traffic_artifacts(log_res.out if log_res.ok else "", run_dir() / "traffic")
            result["traffic"] = {
                "endpoints_count": traffic["endpoints_count"],
                "methods_count": traffic["methods_count"],
                "hosts_count": traffic["hosts_count"],
                "sensitive_count": traffic["sensitive_count"],
                "endpoints": traffic["endpoints"][:50],
                "artifacts": traffic["artifacts"],
            }
            if record_findings and traffic["sensitive_count"] > 0:
                try:
                    fid = fadd(
                        "Sensitive data in logcat",
                        "HIGH",
                        "MEDIUM",
                        "CWE-532",
                        "A09:2021",
                        evidence=[traffic["artifacts"]["sensitive_data"]],
                        component=pkg,
                        tags=["logging", "traffic"],
                        phase="mcp-dynamic",
                    )
                    if fid:
                        result.setdefault("findings_added", []).append(fid)
                except Exception:
                    pass
        except Exception as exc:
            errors.append(f"traffic capture failed: {exc}")
        if dump_storage_data:
            try:
                store = dump_storage_impl(pkg, record_findings=record_findings)
                result["storage"] = {
                    "storage_dir": store["storage_dir"],
                    "shared_prefs_count": store["shared_prefs"]["count"],
                    "suspicious_prefs_count": store["shared_prefs"]["suspicious_count"],
                    "databases_count": store["databases"]["count"],
                    "unencrypted_count": store["databases"]["unencrypted_count"],
                    "files_count": store["files"]["count"],
                    "insecure_permissions": store["permissions"]["insecure"],
                    "findings_added": store.get("findings_added", []),
                }
                result.setdefault("findings_added", []).extend(store.get("findings_added", []))
            except Exception as exc:
                errors.append(f"storage dump failed: {exc}")
    finally:
        if proxy_set:
            try:
                adb("shell", "settings", "put", "global", "http_proxy", ":0", timeout=20)
            except Exception:
                proxy_set = False
    result["ok"] = not errors or bool(result.get("traffic") or result.get("storage"))
    return result
