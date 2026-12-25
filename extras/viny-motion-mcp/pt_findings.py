#!/usr/bin/env python3
"""Findings database helpers for the viny-motion MCP server."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from pt_core import (
    FINDINGS_DB,
    PIPELINE_ROOT,
    VALID_CONFIDENCES,
    VALID_FINDING_STATES,
    VALID_SEVERITIES,
    ToolError,
    env_with,
    require_authorization,
    run_cmd,
    run_dir,
)


def fadd(
    title: str,
    severity: str,
    confidence: str,
    cwe: str,
    owasp: str,
    evidence: Optional[List[str]] = None,
    cvss: Optional[Any] = None,
    remediation: Optional[str] = None,
    component: Optional[str] = None,
    tags: Optional[List[str]] = None,
    refs: Optional[List[str]] = None,
    screenshot: Optional[str] = None,
    phase: str = "mcp",
) -> Optional[str]:
    sev = (severity or "").upper()
    conf = (confidence or "").upper()
    if sev not in VALID_SEVERITIES:
        raise ToolError(f"severity must be one of {', '.join(VALID_SEVERITIES)}")
    if conf not in VALID_CONFIDENCES:
        raise ToolError(f"confidence must be one of {', '.join(VALID_CONFIDENCES)}")
    extra: List[str] = []
    if cvss is not None:
        extra += ["--cvss", str(cvss)]
    if remediation:
        extra += ["--remediation", str(remediation)]
    if component:
        extra += ["--component", str(component)]
    if tags:
        extra += ["--tags", ",".join(str(t) for t in tags if str(t).strip())]
    if refs:
        extra += ["--refs", ",".join(str(t) for t in refs if str(t).strip())]
    if screenshot:
        extra += ["--screenshot", str(screenshot)]
    ev_files = [str(Path(e)) for e in (evidence or []) if e and Path(str(e)).exists()]
    script = 'source "$1/lib/common.sh"; source "$1/lib/findings.sh"; shift; fadd "$@"'
    argv = [
        "bash", "-c", script, "viny-mcp", str(PIPELINE_ROOT),
        title, sev, conf, cwe or "", owasp or "",
    ] + extra + ev_files
    env = env_with({"REUSE_RUN_DIR": str(run_dir()), "PROFILE_PHASE": phase})
    res = run_cmd(argv, timeout=60, env=env)
    if res.rc != 0:
        return None
    import re
    hit = re.search(r"Added\s+(F-\d+)", res.out + res.err)
    if hit:
        return hit.group(1)
    try:
        db = read_findings_db()
        for finding in reversed(db.get("findings", [])):
            if finding.get("title") == title:
                return finding.get("id")
    except Exception:
        pass
    return None


def read_findings_db() -> Dict[str, Any]:
    if not FINDINGS_DB.is_file():
        return {"findings": [], "_next_id": 1, "metadata": {}}
    try:
        data = json.loads(FINDINGS_DB.read_text(errors="ignore") or "{}")
        if isinstance(data, dict):
            data.setdefault("findings", [])
            return data
    except Exception:
        pass
    return {"findings": [], "_next_id": 1, "metadata": {}}


def write_findings_db(data: Dict[str, Any]) -> None:
    FINDINGS_DB.parent.mkdir(parents=True, exist_ok=True)
    tmp = FINDINGS_DB.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2, default=str))
    tmp.replace(FINDINGS_DB)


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
    require_authorization()
    if not title or not title.strip():
        raise ToolError("title is required")
    fid = fadd(
        title=title.strip(),
        severity=severity,
        confidence=confidence,
        cwe=cwe or "",
        owasp=owasp or "",
        evidence=evidence,
        cvss=cvss,
        remediation=remediation,
        component=component,
        tags=tags,
        refs=refs,
        screenshot=screenshot,
        phase="mcp",
    )
    if not fid:
        raise ToolError("fadd failed; ensure jq is installed and config/target.yaml is valid")
    db = read_findings_db()
    finding = next((f for f in db.get("findings", []) if f.get("id") == fid), None)
    return {"ok": True, "finding": finding or {"id": fid, "title": title}, "findings_db": str(FINDINGS_DB)}


def list_findings(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    confidence: Optional[str] = None,
    limit: int = 200,
) -> Dict[str, Any]:
    db = read_findings_db()
    findings = list(db.get("findings", []))
    if severity:
        findings = [f for f in findings if str(f.get("severity", "")).upper() == severity.upper()]
    if status:
        findings = [f for f in findings if str(f.get("status", "")).lower() == status.lower()]
    if confidence:
        findings = [f for f in findings if str(f.get("confidence", "")).upper() == confidence.upper()]
    cap = max(1, min(int(limit), 1000))
    return {
        "ok": True,
        "total": len(findings),
        "count": len(findings[:cap]),
        "findings": findings[:cap],
        "findings_db": str(FINDINGS_DB),
    }


def get_findings_summary() -> Dict[str, Any]:
    db = read_findings_db()
    findings = list(db.get("findings", []))
    by_severity: Dict[str, int] = {s: 0 for s in VALID_SEVERITIES}
    by_status: Dict[str, int] = {}
    by_confidence: Dict[str, int] = {}
    scores: List[float] = []
    for finding in findings:
        sev = str(finding.get("severity", "")).upper()
        if sev in by_severity:
            by_severity[sev] += 1
        st = str(finding.get("status", "unknown"))
        by_status[st] = by_status.get(st, 0) + 1
        conf = str(finding.get("confidence", "unknown"))
        by_confidence[conf] = by_confidence.get(conf, 0) + 1
        try:
            scores.append(float(finding.get("cvss")))
        except (TypeError, ValueError):
            pass
    return {
        "ok": True,
        "total": len(findings),
        "by_severity": by_severity,
        "by_status": by_status,
        "by_confidence": by_confidence,
        "avg_cvss": round(sum(scores) / len(scores), 2) if scores else 0,
        "open": by_status.get("open", 0),
        "findings_db": str(FINDINGS_DB),
    }


def update_finding_status(finding_id: str, status: str) -> Dict[str, Any]:
    require_authorization()
    if status not in VALID_FINDING_STATES:
        raise ToolError(f"status must be one of {', '.join(VALID_FINDING_STATES)}")
    db = read_findings_db()
    updated = None
    for finding in db.get("findings", []):
        if finding.get("id") == finding_id:
            finding["status"] = status
            updated = finding
            break
    if not updated:
        raise ToolError(f"Finding not found: {finding_id}")
    write_findings_db(db)
    return {"ok": True, "finding": updated}
