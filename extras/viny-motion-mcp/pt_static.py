#!/usr/bin/env python3
"""Static analysis tools for the viny-motion MCP server."""

from __future__ import annotations

import json
import os
import re
import sys
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from xml.etree import ElementTree as ET

from pt_core import (
    PIPELINE_ROOT,
    _LOCK,
    _STATE,
    ToolError,
    iter_text_files,
    maybe_config_apk,
    require_authorization,
    resolve_apk_path,
    run_cmd,
    run_dir,
    safe_name,
    which_cmd,
)
from pt_findings import fadd

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
SEMGREP_SCAN = PIPELINE_ROOT / "extras" / "semgrep" / "semgrep-scan.py"
SECRETS_KEYWORD_FILE = PIPELINE_ROOT / "config" / "secret-keyword-regex.txt"


def _parse_aapt_badging(text: str) -> Dict[str, Any]:
    parsed: Dict[str, Any] = {}
    m = re.search(r"package: name='([^']*)' versionCode='([^']*)' versionName='([^']*)'", text)
    if m:
        parsed["package"] = m.group(1)
        parsed["version_code"] = m.group(2)
        parsed["version_name"] = m.group(3)
    label = re.search(r"application-label:'([^']*)'", text)
    if label:
        parsed["label"] = label.group(1)
    for key, pat in (("min_sdk", r"sdkVersion:'(\d+)'"), ("target_sdk", r"targetSdkVersion:'(\d+)'")):
        hit = re.search(pat, text)
        if hit:
            parsed[key] = int(hit.group(1))
    parsed["permissions"] = sorted(set(re.findall(r"uses-permission: name='([^']+)'", text)))
    native = re.search(r"native-code: (.*)", text)
    if native:
        parsed["native_code"] = re.findall(r"'([^']+)'", native.group(1))
    launchable = re.search(r"launchable-activity: name='([^']+)'", text)
    if launchable:
        parsed["launchable_activity"] = launchable.group(1)
    return parsed


def apk_metadata_impl(apk: Path) -> Dict[str, Any]:
    static_dir = run_dir() / "static"
    static_dir.mkdir(parents=True, exist_ok=True)
    tool_used: Optional[str] = None
    raw = ""
    parsed: Dict[str, Any] = {}
    warnings: List[str] = []
    for name in ("aapt", "aapt2"):
        binary = which_cmd(name)
        if not binary:
            continue
        res = run_cmd([binary, "dump", "badging", str(apk)], timeout=60)
        if res.ok and res.out.strip():
            raw = res.out
            tool_used = Path(binary).name
            parsed = _parse_aapt_badging(raw)
            (static_dir / "aapt_badging.txt").write_text(raw, errors="ignore")
            break
    if not tool_used:
        warnings.append("aapt/aapt2 not found on PATH; parsed only APK zip structure")
    aapt = which_cmd("aapt")
    if aapt:
        perm_res = run_cmd([aapt, "dump", "permissions", str(apk)], timeout=60)
        if perm_res.ok:
            (static_dir / "aapt_permissions.txt").write_text(perm_res.out, errors="ignore")
    try:
        with zipfile.ZipFile(apk) as zf:
            names = zf.namelist()
            parsed["dex_files"] = [n for n in names if n.endswith(".dex")]
            parsed["native_libs"] = sorted(n for n in names if n.startswith("lib/") and n.endswith(".so"))
            parsed["entry_count"] = len(names)
            parsed["has_manifest"] = "AndroidManifest.xml" in names
    except zipfile.BadZipFile:
        raise ToolError(f"Not a valid APK/ZIP: {apk}")
    artifacts = [str(static_dir / "aapt_badging.txt")] if raw else []
    return {
        "apk_path": str(apk),
        "size_bytes": apk.stat().st_size,
        "tool": tool_used,
        "metadata": parsed,
        "artifacts": artifacts,
        "warnings": warnings,
    }


def apk_metadata(apk_path: Optional[str] = None) -> Dict[str, Any]:
    require_authorization()
    apk = resolve_apk_path(apk_path)
    return apk_metadata_impl(apk)


def decompile_impl(
    apk: Path,
    output_dir: Optional[str] = None,
    use_apktool: bool = False,
    force: bool = False,
) -> Dict[str, Any]:
    base = Path(output_dir).expanduser() if output_dir else (run_dir() / "decompile" / safe_name(apk.stem))
    base.mkdir(parents=True, exist_ok=True)
    tools_used: List[str] = []
    logs: List[str] = []
    jadx_dir: Optional[Path] = None
    apktool_dir: Optional[Path] = None
    jadx_bin = os.environ.get("JADX_BIN") or which_cmd("jadx")
    apktool_bin = which_cmd("apktool")
    if jadx_bin and Path(jadx_bin).is_file():
        jadx_dir = base / "jadx"
        has_sources = False
        if not force and jadx_dir.is_dir():
            try:
                has_sources = any(jadx_dir.rglob("*.java"))
            except OSError:
                has_sources = False
        if force or not has_sources:
            res = run_cmd([jadx_bin, "-d", str(jadx_dir), str(apk)], timeout=900)
            logs.append(res.text(2000))
            if res.rc != 0 and not jadx_dir.exists():
                jadx_dir = None
            else:
                tools_used.append("jadx")
    if (use_apktool or not jadx_dir) and apktool_bin:
        apktool_dir = base / "apktool"
        if force or not (apktool_dir / "AndroidManifest.xml").exists():
            res = run_cmd([apktool_bin, "d", "-f", "-o", str(apktool_dir), str(apk)], timeout=600)
            logs.append(res.text(2000))
            if res.rc != 0 and not apktool_dir.exists():
                apktool_dir = None
            else:
                tools_used.append("apktool")
    if not tools_used:
        raise ToolError(
            "Neither jadx nor apktool is available (or decompilation failed). "
            "Install jadx (apt install jadx) or apktool (apt install apktool)."
        )
    java_files = smali_files = xml_files = 0
    if jadx_dir and jadx_dir.is_dir():
        for _dirpath, _dirs, files in os.walk(jadx_dir):
            for name in files:
                low = name.lower()
                if low.endswith((".java", ".kt")):
                    java_files += 1
                elif low.endswith(".xml"):
                    xml_files += 1
    if apktool_dir and apktool_dir.is_dir():
        for _dirpath, _dirs, files in os.walk(apktool_dir):
            smali_files += sum(1 for n in files if n.endswith(".smali"))
    if jadx_dir:
        with _LOCK:
            _STATE["last_jadx"] = str(jadx_dir)
            _STATE["decompile"][str(apk)] = {
                "base": str(base),
                "jadx_dir": str(jadx_dir),
                "apktool_dir": str(apktool_dir) if apktool_dir else None,
            }
    return {
        "apk_path": str(apk),
        "base_dir": str(base),
        "jadx_dir": str(jadx_dir) if jadx_dir else None,
        "apktool_dir": str(apktool_dir) if apktool_dir else None,
        "tools_used": tools_used,
        "java_files": java_files,
        "smali_files": smali_files,
        "xml_files": xml_files,
        "logs": logs,
    }


def decompile_apk(
    apk_path: Optional[str] = None,
    output_dir: Optional[str] = None,
    use_apktool: bool = False,
    force: bool = False,
) -> Dict[str, Any]:
    require_authorization()
    apk = resolve_apk_path(apk_path)
    result = decompile_impl(apk, output_dir=output_dir, use_apktool=use_apktool, force=force)
    result["ok"] = True
    return result


def _cached_decompile(apk: Path) -> Optional[Dict[str, Any]]:
    with _LOCK:
        entry = _STATE["decompile"].get(str(apk))
    if entry:
        return entry
    base = run_dir() / "decompile" / safe_name(apk.stem)
    jadx_dir = base / "jadx"
    apktool_dir = base / "apktool"
    if (jadx_dir / "resources" / "AndroidManifest.xml").is_file() or (apktool_dir / "AndroidManifest.xml").is_file():
        return {
            "base": str(base),
            "jadx_dir": str(jadx_dir) if jadx_dir.is_dir() else None,
            "apktool_dir": str(apktool_dir) if apktool_dir.is_dir() else None,
        }
    return None


def _manifest_xml_from_cache(apk: Path) -> Optional[Path]:
    entry = _cached_decompile(apk)
    if entry:
        if entry.get("jadx_dir"):
            p = Path(entry["jadx_dir"]) / "resources" / "AndroidManifest.xml"
            if p.is_file():
                return p
        if entry.get("apktool_dir"):
            p = Path(entry["apktool_dir"]) / "AndroidManifest.xml"
            if p.is_file():
                return p
    return None


def ensure_manifest_xml(apk: Path) -> Path:
    cached = _manifest_xml_from_cache(apk)
    if cached:
        return cached
    static_dir = run_dir() / "static"
    static_dir.mkdir(parents=True, exist_ok=True)
    apktool_bin = which_cmd("apktool")
    if apktool_bin:
        out = static_dir / "apktool_manifest"
        if not (out / "AndroidManifest.xml").is_file():
            run_cmd([apktool_bin, "d", "-f", "-s", "-o", str(out), str(apk)], timeout=300)
        if (out / "AndroidManifest.xml").is_file():
            return out / "AndroidManifest.xml"
    jadx_bin = os.environ.get("JADX_BIN") or which_cmd("jadx")
    if jadx_bin and Path(jadx_bin).is_file():
        out = static_dir / "manifest_only"
        if not (out / "resources" / "AndroidManifest.xml").is_file():
            run_cmd([jadx_bin, "--no-src", "-d", str(out), str(apk)], timeout=300)
        if (out / "resources" / "AndroidManifest.xml").is_file():
            return out / "resources" / "AndroidManifest.xml"
        dec = decompile_impl(apk)
        if dec.get("jadx_dir"):
            p = Path(dec["jadx_dir"]) / "resources" / "AndroidManifest.xml"
            if p.is_file():
                return p
        if dec.get("apktool_dir"):
            p = Path(dec["apktool_dir"]) / "AndroidManifest.xml"
            if p.is_file():
                return p
    raise ToolError(
        "Cannot extract AndroidManifest.xml: install jadx (apt install jadx) or apktool "
        "(apt install apktool), or run decompile_apk first."
    )


def _android_attr(el: ET.Element, name: str) -> Optional[str]:
    return el.get(ANDROID_NS + name)


def _bool_attr(el: ET.Element, name: str) -> Optional[bool]:
    value = _android_attr(el, name)
    if value is None:
        return None
    return value.strip().lower() == "true"


def parse_manifest_xml(xml_path: Path, metadata: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    metadata = metadata or {}
    tree = ET.parse(xml_path)
    root = tree.getroot()
    target_sdk = 0
    if isinstance(metadata.get("target_sdk"), int):
        target_sdk = metadata["target_sdk"]
    permissions: List[str] = []
    features: List[Dict[str, Any]] = []
    for child in root:
        tag = child.tag.split("}")[-1]
        if tag in ("uses-permission", "uses-permission-sdk-23"):
            perm = _android_attr(child, "name")
            if perm:
                permissions.append(perm)
        elif tag == "uses-feature":
            features.append({"name": _android_attr(child, "name"), "required": _android_attr(child, "required")})
    app = root.find("application")
    app_attrs: Dict[str, Any] = {}
    if app is not None:
        for key in (
            "name", "label", "debuggable", "allowBackup", "usesCleartextTraffic",
            "networkSecurityConfig", "testOnly", "requestLegacyExternalStorage",
            "fullBackupContent", "dataExtractionRules", "extractNativeLibs",
        ):
            value = _android_attr(app, key)
            if value is not None:
                app_attrs[key] = value
    components: Dict[str, List[Dict[str, Any]]] = {
        "activities": [], "activity_aliases": [], "services": [], "receivers": [], "providers": [],
    }
    deep_links: List[Dict[str, Any]] = []
    type_map = (
        ("activity", "activities"),
        ("activity-alias", "activity_aliases"),
        ("service", "services"),
        ("receiver", "receivers"),
        ("provider", "providers"),
    )
    if app is not None:
        for tag, key in type_map:
            for el in app.findall(tag):
                name = _android_attr(el, "name") or ""
                exported_attr = _bool_attr(el, "exported")
                intent_filters_el = el.findall("intent-filter")
                has_filter = bool(intent_filters_el)
                if exported_attr is None:
                    effective = (target_sdk <= 16) if tag == "provider" else has_filter
                else:
                    effective = exported_attr
                entry: Dict[str, Any] = {
                    "name": name,
                    "exported": bool(effective),
                    "exported_explicit": exported_attr,
                    "has_intent_filter": has_filter,
                }
                for attr in (
                    "permission", "readPermission", "writePermission", "authorities",
                    "grantUriPermissions", "process", "targetActivity", "directBootAware",
                ):
                    value = _android_attr(el, attr)
                    if value is not None:
                        entry[attr] = value
                filters_parsed: List[Dict[str, Any]] = []
                for intent_filter in intent_filters_el:
                    actions = [a for a in (_android_attr(x, "name") for x in intent_filter.findall("action")) if a]
                    categories = [c for c in (_android_attr(x, "name") for x in intent_filter.findall("category")) if c]
                    data_entries: List[Dict[str, str]] = []
                    for data_el in intent_filter.findall("data"):
                        item: Dict[str, str] = {}
                        for k in ("scheme", "host", "port", "path", "pathPrefix", "pathPattern", "mimeType"):
                            value = _android_attr(data_el, k)
                            if value:
                                item[k] = value
                        if item:
                            data_entries.append(item)
                        if item.get("scheme"):
                            deep_links.append({
                                "component": name,
                                "component_type": tag,
                                "scheme": item.get("scheme"),
                                "host": item.get("host"),
                                "path": item.get("path") or item.get("pathPrefix") or item.get("pathPattern"),
                                "actions": actions,
                                "categories": categories,
                                "exported": bool(effective),
                            })
                    filters_parsed.append({"actions": actions, "categories": categories, "data": data_entries})
                entry["intent_filters"] = filters_parsed
                components[key].append(entry)
    exported: Dict[str, List[Dict[str, Any]]] = {
        "activities": [c for c in components["activities"] if c["exported"]],
        "activity_aliases": [c for c in components["activity_aliases"] if c["exported"]],
        "services": [c for c in components["services"] if c["exported"]],
        "receivers": [c for c in components["receivers"] if c["exported"]],
        "providers": [c for c in components["providers"] if c["exported"]],
    }
    debuggable = str(app_attrs.get("debuggable", "")).lower() == "true"
    allow_backup = str(app_attrs.get("allowBackup", "")).lower() == "true"
    cleartext = str(app_attrs.get("usesCleartextTraffic", "")).lower() == "true"
    if "usesCleartextTraffic" not in app_attrs and not app_attrs.get("networkSecurityConfig"):
        cleartext = 0 < target_sdk < 28
    return {
        "package": root.get("package") or metadata.get("package"),
        "target_sdk": target_sdk or metadata.get("target_sdk"),
        "app": app_attrs,
        "debuggable": debuggable,
        "allow_backup": allow_backup,
        "cleartext_traffic": cleartext,
        "permissions": sorted(set(permissions)),
        "permissions_count": len(set(permissions)),
        "features": features,
        "components": components,
        "components_count": {k: len(v) for k, v in components.items()},
        "exported": exported,
        "exported_count": {k: len(v) for k, v in exported.items()},
        "deep_links": deep_links,
        "deep_links_count": len(deep_links),
        "manifest_path": str(xml_path),
    }


def manifest_impl(apk: Path, metadata: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    meta = metadata if metadata is not None else apk_metadata_impl(apk).get("metadata", {})
    xml_path = ensure_manifest_xml(apk)
    parsed = parse_manifest_xml(xml_path, meta)
    parsed["apk_path"] = str(apk)
    try:
        out = run_dir() / "static" / "manifest_analysis.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(parsed, indent=2, default=str), errors="ignore")
        parsed["artifact"] = str(out)
    except OSError:
        pass
    return parsed


def analyze_manifest(apk_path: Optional[str] = None) -> Dict[str, Any]:
    require_authorization()
    apk = resolve_apk_path(apk_path)
    result = manifest_impl(apk)
    result["ok"] = True
    return result


def list_exported_components(apk_path: Optional[str] = None) -> Dict[str, Any]:
    require_authorization()
    apk = resolve_apk_path(apk_path)
    manifest = manifest_impl(apk)
    return {
        "ok": True,
        "apk_path": str(apk),
        "package": manifest.get("package"),
        "exported": manifest.get("exported"),
        "exported_count": manifest.get("exported_count"),
        "deep_links": manifest.get("deep_links"),
        "deep_links_count": manifest.get("deep_links_count"),
    }


def secrets_module():
    root = str(PIPELINE_ROOT)
    if root not in sys.path:
        sys.path.insert(0, root)
    import secrets_scanner  # type: ignore
    return secrets_scanner


def last_jadx_dir() -> Optional[Path]:
    with _LOCK:
        last = _STATE.get("last_jadx")
    if last and Path(last).is_dir():
        return Path(last)
    base = run_dir() / "decompile"
    if base.is_dir():
        candidates = sorted(base.glob("*/jadx"), key=lambda p: p.stat().st_mtime if p.exists() else 0, reverse=True)
        for cand in candidates:
            if cand.is_dir():
                return cand
    return None


def resolve_source_target(target: Optional[str] = None, apk_path: Optional[str] = None) -> Path:
    if target:
        path = Path(str(target)).expanduser()
        if path.is_dir():
            return path
        if path.is_file():
            if path.suffix.lower() == ".apk":
                dec = decompile_impl(path)
                if dec.get("jadx_dir"):
                    return Path(dec["jadx_dir"])
                if dec.get("apktool_dir"):
                    return Path(dec["apktool_dir"])
                raise ToolError("Could not decompile APK for source scanning")
            return path
        raise ToolError(f"Target not found: {path}")
    last = last_jadx_dir()
    if last:
        return last
    apk = maybe_config_apk(apk_path)
    if apk:
        dec = decompile_impl(apk)
        if dec.get("jadx_dir"):
            return Path(dec["jadx_dir"])
        if dec.get("apktool_dir"):
            return Path(dec["apktool_dir"])
    raise ToolError(
        "No decompiled source available. Pass target=<dir|apk> or apk_path=<apk>, "
        "or run decompile_apk / full_static_analysis first."
    )


def scan_secrets_impl(
    target: Optional[str],
    apk_path: Optional[str],
    min_severity: str,
    max_findings: int,
) -> Dict[str, Any]:
    source = resolve_source_target(target, apk_path)
    scanner = secrets_module()
    findings = scanner.scan_paths([str(source)], min_severity=min_severity.upper())
    summary = scanner.summarize(findings)
    out_dir = run_dir() / "static"
    out_dir.mkdir(parents=True, exist_ok=True)
    artifact = out_dir / "secrets.json"
    artifact.write_text(
        json.dumps({"target": str(source), "summary": summary, "findings": findings}, indent=2, default=str),
        errors="ignore",
    )
    trimmed = findings[: max(1, min(int(max_findings), 1000))]
    return {
        "ok": True,
        "target": str(source),
        "min_severity": min_severity.upper(),
        "summary": summary,
        "findings": trimmed,
        "truncated": len(findings) > len(trimmed),
        "artifact": str(artifact),
    }


def extract_secrets(
    target: Optional[str] = None,
    apk_path: Optional[str] = None,
    min_severity: str = "INFO",
    max_findings: int = 100,
) -> Dict[str, Any]:
    require_authorization()
    return scan_secrets_impl(target, apk_path, min_severity, max_findings)


def sast_secrets_scan(
    target: Optional[str] = None,
    apk_path: Optional[str] = None,
    min_severity: str = "INFO",
    max_findings: int = 200,
) -> Dict[str, Any]:
    require_authorization()
    result = scan_secrets_impl(target, apk_path, min_severity, max_findings)
    result["scanner"] = "secrets_scanner.py"
    return result


def credential_keyword_impl(target: Optional[str], apk_path: Optional[str], max_results: int = 200) -> Dict[str, Any]:
    source = resolve_source_target(target, apk_path)
    pattern_text = SECRETS_KEYWORD_FILE.read_text(errors="ignore").strip()
    if not pattern_text:
        raise ToolError(f"Credential keyword regex file is empty: {SECRETS_KEYWORD_FILE}")
    try:
        rx = re.compile(pattern_text, re.IGNORECASE)
    except re.error as exc:
        raise ToolError(f"Invalid credential keyword regex: {exc}")
    matches: List[Dict[str, Any]] = []
    seen = set()
    for path, text in iter_text_files(source, max_files=4000):
        for lineno, line in enumerate(text.splitlines(), 1):
            if not rx.search(line):
                continue
            snippet = line.strip()[:300]
            key = (str(path), lineno, snippet)
            if key in seen:
                continue
            seen.add(key)
            matches.append({"file": str(path), "line": lineno, "text": snippet})
            if len(matches) >= max_results:
                break
        if len(matches) >= max_results:
            break
    out = run_dir() / "static" / "credential_keywords.txt"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(m["text"] for m in matches), errors="ignore")
    return {"count": len(matches), "matches": matches, "artifact": str(out), "source": str(source)}


def sast_credential_keywords(
    target: Optional[str] = None,
    apk_path: Optional[str] = None,
    max_results: int = 200,
) -> Dict[str, Any]:
    require_authorization()
    result = credential_keyword_impl(target, apk_path, max_results)
    result["ok"] = True
    return result


def _sensitive_strings(text: str) -> List[str]:
    rx = re.compile(r"(?i)(password|passwd|secret|api[_-]?key|token|http://|https://|BEGIN [A-Z ]+KEY|firebase|auth)")
    out: List[str] = []
    seen = set()
    for line in text.splitlines():
        line = line.strip()
        if 6 <= len(line) <= 400 and rx.search(line) and line not in seen:
            seen.add(line)
            out.append(line)
        if len(out) >= 500:
            break
    return out


def native_libs_impl(apk: Path, max_strings: int = 200) -> Dict[str, Any]:
    out_dir = run_dir() / "static" / "native_libs"
    out_dir.mkdir(parents=True, exist_ok=True)
    strings_bin = which_cmd("strings")
    libs: List[Dict[str, Any]] = []
    sensitive: List[str] = []
    seen = set()
    with zipfile.ZipFile(apk) as zf:
        members = [n for n in zf.namelist() if n.startswith("lib/") and n.endswith(".so")]
        for member in sorted(members):
            parts = member.split("/")
            abi = parts[1] if len(parts) > 2 else "unknown"
            dest = out_dir / safe_name(abi) / safe_name(parts[-1])
            dest.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member) as src:
                dest.write_bytes(src.read())
            libs.append({"path": str(dest), "member": member, "abi": abi, "name": parts[-1], "size_bytes": dest.stat().st_size})
            text = ""
            if strings_bin:
                res = run_cmd([strings_bin, "-n", "6", str(dest)], timeout=60)
                text = res.out
            if not text:
                data = dest.read_bytes()
                text = "\n".join(m.decode("ascii", "ignore") for m in re.findall(rb"[\x20-\x7e]{6,}", data))
            for item in _sensitive_strings(text):
                if item not in seen:
                    seen.add(item)
                    sensitive.append(item)
    sensitive = sensitive[: max(1, min(int(max_strings), 1000))]
    artifact = run_dir() / "static" / "native_sensitive_strings.txt"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text("\n".join(sensitive), errors="ignore")
    return {
        "apk_path": str(apk),
        "count": len(libs),
        "libs": libs,
        "sensitive_strings": sensitive,
        "sensitive_count": len(sensitive),
        "artifact": str(artifact),
    }


def analyze_native_libs(apk_path: Optional[str] = None, max_strings: int = 200) -> Dict[str, Any]:
    require_authorization()
    apk = resolve_apk_path(apk_path)
    result = native_libs_impl(apk, max_strings=max_strings)
    result["ok"] = True
    return result


def search_code(
    query: str,
    target: Optional[str] = None,
    apk_path: Optional[str] = None,
    use_regex: bool = False,
    max_results: int = 100,
) -> Dict[str, Any]:
    require_authorization()
    if not query:
        raise ToolError("query is required")
    source = resolve_source_target(target, apk_path)
    try:
        rx = re.compile(query if use_regex else re.escape(query), 0 if use_regex else re.IGNORECASE)
    except re.error as exc:
        raise ToolError(f"Invalid regex: {exc}")
    cap = max(1, min(int(max_results), 1000))
    matches: List[Dict[str, Any]] = []
    for path, text in iter_text_files(source, max_files=4000):
        for lineno, line in enumerate(text.splitlines(), 1):
            if rx.search(line):
                matches.append({"file": str(path), "line": lineno, "text": line.strip()[:400]})
                if len(matches) >= cap:
                    break
        if len(matches) >= cap:
            break
    return {"ok": True, "query": query, "regex": use_regex, "target": str(source), "count": len(matches), "matches": matches}


def run_semgrep(target: Optional[str] = None, apk_path: Optional[str] = None) -> Dict[str, Any]:
    require_authorization()
    if not SEMGREP_SCAN.is_file():
        raise ToolError(f"Semgrep scan script not found: {SEMGREP_SCAN}")
    source = resolve_source_target(target, apk_path)
    out_dir = run_dir() / "semgrep"
    out_dir.mkdir(parents=True, exist_ok=True)
    res = run_cmd([sys.executable, str(SEMGREP_SCAN), str(source), str(out_dir)], timeout=900)
    artifacts = [str(p) for p in sorted(out_dir.glob("*")) if p.is_file()]
    return {
        "ok": res.rc == 0,
        "returncode": res.rc,
        "target": str(source),
        "output": res.text(8000),
        "artifacts": artifacts,
    }


_DEEP_CATEGORIES: Dict[str, str] = {
    "dangerous_functions": r"Runtime\.getRuntime\(\)\.exec|ProcessBuilder|System\.exit|Thread\.sleep|Thread\.stop",
    "http_clients": r"HttpURLConnection|OkHttpClient|Retrofit|Volley|HttpClient|URLConnection",
    "hardcoded_secrets": r"(?i)(password|secret|apikey|api_key|token|private_key)\s*=\s*\"[^\"]{8,}\"",
    "debug_logging": r"Log\.(d|v|i|w|e)\(|println|System\.out|System\.err",
    "cleartext_urls": r"http://[^\"'\s<>]+",
    "dangerous_permissions": r"SEND_SMS|CALL_PHONE|WRITE_EXTERNAL|READ_CONTACTS|CAMERA|RECORD_AUDIO",
    "crypto_patterns": r"\b(DES|MD5|SHA1|ECB|NoPadding|getInstance)\b",
    "webview_patterns": r"setJavaScriptEnabled|addJavascriptInterface|loadUrl|evaluateJavascript",
    "intent_ipc": r"startActivity|sendBroadcast|startService|bindService|PendingIntent",
    "sql_patterns": r"rawQuery|execSQL|query\(|insert\(|delete\(|update\(",
}


def deep_code_scan(source: Path, max_per_category: int = 500) -> Dict[str, Any]:
    out_dir = run_dir() / "code_analysis"
    out_dir.mkdir(parents=True, exist_ok=True)
    compiled = {name: re.compile(pat, re.IGNORECASE) for name, pat in _DEEP_CATEGORIES.items()}
    buckets: Dict[str, List[str]] = {name: [] for name in compiled}
    seen: Dict[str, set] = {name: set() for name in compiled}
    exts = (".java", ".kt", ".xml", ".smali", ".js", ".json")
    for path, text in iter_text_files(source, exts=exts, max_files=4000):
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            for name, rx in compiled.items():
                if rx.search(stripped):
                    key = stripped[:400]
                    if key not in seen[name] and len(buckets[name]) < max_per_category:
                        seen[name].add(key)
                        buckets[name].append(f"{path}: {key}")
    artifacts: List[str] = []
    counts: Dict[str, int] = {}
    for name, entries in buckets.items():
        out = out_dir / f"{name}.txt"
        out.write_text("\n".join(entries), errors="ignore")
        artifacts.append(str(out))
        counts[name] = len(entries)
    return {"counts": counts, "total": sum(counts.values()), "artifacts": artifacts, "out_dir": str(out_dir)}


def deep_code_analysis(target: Optional[str] = None, apk_path: Optional[str] = None) -> Dict[str, Any]:
    require_authorization()
    source = resolve_source_target(target, apk_path)
    result = deep_code_scan(source)
    result["ok"] = True
    result["target"] = str(source)
    return result


def extract_urls_and_hosts(source: Path) -> Tuple[List[str], List[str]]:
    url_rx = re.compile(r"https?://[A-Za-z0-9][A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*")
    urls, hosts = set(), set()
    for _path, text in iter_text_files(source, max_files=3000):
        for url in url_rx.findall(text):
            url = url.rstrip(".,);'\"")
            urls.add(url)
            host = re.sub(r"^[a-zA-Z]+://", "", url).split("/", 1)[0].split(":", 1)[0]
            if host:
                hosts.add(host)
    return sorted(urls), sorted(hosts)


def full_static_analysis(
    apk_path: Optional[str] = None,
    record_findings: bool = True,
    include_deep_code: bool = True,
) -> Dict[str, Any]:
    require_authorization()
    apk = resolve_apk_path(apk_path)
    static_dir = run_dir() / "static"
    static_dir.mkdir(parents=True, exist_ok=True)
    meta_result = apk_metadata_impl(apk)
    meta = meta_result.get("metadata", {})
    decompile: Dict[str, Any] = {}
    try:
        dec = decompile_impl(apk, use_apktool=False)
        decompile = {
            "jadx_dir": dec.get("jadx_dir"),
            "apktool_dir": dec.get("apktool_dir"),
            "tools_used": dec.get("tools_used"),
            "java_files": dec.get("java_files"),
            "smali_files": dec.get("smali_files"),
        }
    except ToolError as exc:
        decompile = {"error": str(exc)}
    manifest: Dict[str, Any] = {}
    try:
        manifest = manifest_impl(apk, meta)
    except Exception as exc:
        manifest = {"error": str(exc)}
    source = Path(decompile["jadx_dir"]) if decompile.get("jadx_dir") else (Path(decompile["apktool_dir"]) if decompile.get("apktool_dir") else None)
    secrets_summary: Dict[str, Any] = {}
    secrets_findings: List[Dict[str, Any]] = []
    secrets_artifact: Optional[str] = None
    if source:
        try:
            scan = scan_secrets_impl(str(source), None, "INFO", 100)
            secrets_summary = scan.get("summary", {})
            secrets_findings = scan.get("findings", [])[:25]
            secrets_artifact = scan.get("artifact")
        except Exception as exc:
            secrets_summary = {"error": str(exc)}
    cred: Dict[str, Any] = {"count": 0, "matches": [], "artifact": None}
    if source:
        try:
            cred = credential_keyword_impl(str(source), None, max_results=200)
            cred["matches"] = cred.get("matches", [])[:20]
        except Exception as exc:
            cred = {"error": str(exc), "count": 0, "matches": []}
    urls: List[str] = []
    hosts: List[str] = []
    if source:
        try:
            urls, hosts = extract_urls_and_hosts(source)
            (static_dir / "urls.txt").write_text("\n".join(urls), errors="ignore")
            (static_dir / "hosts.txt").write_text("\n".join(hosts), errors="ignore")
        except Exception:
            pass
    native: Dict[str, Any] = {"count": 0, "libs": [], "sensitive_strings": []}
    try:
        native = native_libs_impl(apk, max_strings=200)
        native["sensitive_strings"] = native.get("sensitive_strings", [])[:25]
    except Exception as exc:
        native = {"error": str(exc), "count": 0, "libs": [], "sensitive_strings": []}
    code_analysis: Dict[str, Any] = {}
    if include_deep_code and source:
        try:
            code_analysis = deep_code_scan(source)
        except Exception as exc:
            code_analysis = {"error": str(exc)}
    findings_added: List[str] = []
    if record_findings:
        try:
            if manifest.get("debuggable"):
                fid = fadd("App is debuggable (android:debuggable=true)", "HIGH", "CERTAIN", "CWE-215", "A05:2021", phase="mcp-static")
                if fid:
                    findings_added.append(fid)
            if manifest.get("allow_backup"):
                fid = fadd("Backup enabled (android:allowBackup=true)", "MEDIUM", "CERTAIN", "CWE-212", "A04:2021", phase="mcp-static")
                if fid:
                    findings_added.append(fid)
            if manifest.get("cleartext_traffic"):
                fid = fadd("Cleartext traffic allowed", "MEDIUM", "CERTAIN", "CWE-319", "A02:2021", phase="mcp-static")
                if fid:
                    findings_added.append(fid)
            total_secrets = int(secrets_summary.get("total", 0) or 0)
            if total_secrets > 0:
                fid = fadd(
                    f"{total_secrets} secrets via master scanner (38 patterns)",
                    "HIGH",
                    "PROBABLE",
                    "CWE-798",
                    "A07:2021",
                    evidence=[secrets_artifact] if secrets_artifact else None,
                    component="source",
                    tags=["secrets", "sast"],
                    remediation="Remove hardcoded secrets; use a secrets manager / environment variables",
                    phase="mcp-static",
                )
                if fid:
                    findings_added.append(fid)
            cred_count = int(cred.get("count", 0) or 0)
            if cred_count > 0:
                fid = fadd(
                    f"{cred_count} hardcoded credential assignments (gitleaks patterns)",
                    "HIGH",
                    "PROBABLE",
                    "CWE-798",
                    "A07:2021",
                    evidence=[cred.get("artifact")] if cred.get("artifact") else None,
                    component="source",
                    tags=["secrets", "sast"],
                    remediation="Remove hardcoded credentials; rotate exposed secrets",
                    phase="mcp-static",
                )
                if fid:
                    findings_added.append(fid)
        except Exception:
            pass
    summary = {
        "ok": True,
        "apk_path": str(apk),
        "run_dir": str(run_dir()),
        "package": meta.get("package") or manifest.get("package"),
        "version": meta.get("version_name"),
        "metadata": {
            "label": meta.get("label"),
            "version_name": meta.get("version_name"),
            "version_code": meta.get("version_code"),
            "min_sdk": meta.get("min_sdk"),
            "target_sdk": meta.get("target_sdk"),
            "permissions_count": len(meta.get("permissions") or []),
            "native_code": meta.get("native_code") or [],
            "dex_files": meta.get("dex_files") or [],
            "size_bytes": meta_result.get("size_bytes"),
            "tool": meta_result.get("tool"),
            "warnings": meta_result.get("warnings", []),
        },
        "manifest": {
            "debuggable": manifest.get("debuggable"),
            "allow_backup": manifest.get("allow_backup"),
            "cleartext_traffic": manifest.get("cleartext_traffic"),
            "permissions_count": manifest.get("permissions_count"),
            "exported_count": manifest.get("exported_count"),
            "components_count": manifest.get("components_count"),
            "deep_links_count": manifest.get("deep_links_count"),
            "error": manifest.get("error"),
        },
        "decompile": decompile,
        "secrets": {"summary": secrets_summary, "findings": secrets_findings, "artifact": secrets_artifact},
        "credential_keywords": cred,
        "urls_count": len(urls),
        "hosts_count": len(hosts),
        "native_libs": native,
        "code_analysis": {"counts": code_analysis.get("counts"), "total": code_analysis.get("total"), "artifacts": code_analysis.get("artifacts")},
        "findings_added": findings_added,
        "artifacts": {
            "static_dir": str(static_dir),
            "urls": str(static_dir / "urls.txt"),
            "hosts": str(static_dir / "hosts.txt"),
            "manifest": manifest.get("artifact"),
            "secrets": secrets_artifact,
        },
    }
    try:
        (static_dir / "summary.json").write_text(json.dumps(summary, indent=2, default=str), errors="ignore")
    except OSError:
        pass
    return summary
