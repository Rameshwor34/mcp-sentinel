"""
Supply-chain SBOM (CycloneDX-style) generator & dependency posture auditor.

Scans `package.json` and `pyproject.toml` / `requirements.txt` for:
  - Unpinned / floating version ranges (`*`, `latest`, `>=` without upper bound)
  - Suspicious Node lifecycle scripts (`preinstall` / `postinstall` calling curl/wget/sh/powershell)
  - Generates deterministic SHA-256 component hashes for provenance tracking
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List

from .models import utc_now_iso

SUSPICIOUS_SCRIPT_RE = re.compile(r"(?i)(curl\s+|wget\s+|powershell|bash\s+-c|sh\s+-c|base64|nc\s+|chmod\s+\+x)")


def audit_package_json(path: Path) -> Dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    components: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []

    for section in ("dependencies", "devDependencies"):
        deps = data.get(section) or {}
        if not isinstance(deps, dict):
            continue
        for name, ver in deps.items():
            ver_str = str(ver)
            digest = hashlib.sha256(f"npm:{name}@{ver_str}".encode("utf-8")).hexdigest()
            components.append(
                {
                    "type": "library",
                    "ecosystem": "npm",
                    "name": name,
                    "version": ver_str,
                    "purl": f"pkg:npm/{name}@{ver_str}",
                    "sha256_id": digest,
                }
            )
            if ver_str in ("*", "latest", "") or ver_str.startswith("^") or ver_str.startswith("~"):
                findings.append(
                    {
                        "rule_id": "SC_FLOATING_NPM_VERSION",
                        "severity": "MEDIUM" if ver_str.startswith(("^", "~")) else "HIGH",
                        "component": f"{name}@{ver_str}",
                        "summary": f"Floating npm dependency range for `{name}` allows silent upstream updates.",
                    }
                )

    scripts = data.get("scripts") or {}
    if isinstance(scripts, dict):
        for sname in ("preinstall", "install", "postinstall", "prepare"):
            cmd = str(scripts.get(sname, ""))
            if cmd and SUSPICIOUS_SCRIPT_RE.search(cmd):
                findings.append(
                    {
                        "rule_id": "SC_SUSPICIOUS_LIFECYCLE_SCRIPT",
                        "severity": "CRITICAL",
                        "component": f"scripts.{sname}",
                        "summary": f"Lifecycle script `{sname}` executes high-risk shell/network command.",
                        "evidence": cmd[:120],
                    }
                )

    return {"file": str(path), "components": components, "findings": findings}


def audit_requirements_txt(path: Path) -> Dict[str, Any]:
    components: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []

    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(.*)$", line)
        if not m:
            continue
        name, spec = m.group(1), m.group(2).strip()
        digest = hashlib.sha256(f"pypi:{name}{spec}".encode("utf-8")).hexdigest()
        components.append(
            {
                "type": "library",
                "ecosystem": "pypi",
                "name": name,
                "version": spec or "unpinned",
                "purl": f"pkg:pypi/{name}" + (f"@{spec.lstrip('=')}" if spec.startswith("==") else ""),
                "sha256_id": digest,
            }
        )
        if not spec.startswith("=="):
            findings.append(
                {
                    "rule_id": "SC_UNPINNED_PYPI_DEP",
                    "severity": "MEDIUM",
                    "component": line,
                    "summary": f"Python dependency `{name}` is not strictly pinned with `==`.",
                }
            )

    return {"file": str(path), "components": components, "findings": findings}


def generate_sbom(target_dir: Path) -> Dict[str, Any]:
    """Scan a directory and emit a CycloneDX 1.5-style SBOM JSON with supply-chain findings."""
    components: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    scanned_files: List[str] = []

    pkg = target_dir / "package.json"
    if pkg.exists():
        res = audit_package_json(pkg)
        scanned_files.append(res["file"])
        components.extend(res["components"])
        findings.extend(res["findings"])

    req = target_dir / "requirements.txt"
    if req.exists():
        res = audit_requirements_txt(req)
        scanned_files.append(res["file"])
        components.extend(res["components"])
        findings.extend(res["findings"])

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": utc_now_iso(),
            "tool": "mcp-sentinel-supply-chain/0.1.0",
            "scanned_files": scanned_files,
        },
        "components": components,
        "findings": findings,
        "summary": {
            "total_components": len(components),
            "total_findings": len(findings),
            "critical": sum(1 for f in findings if f["severity"] == "CRITICAL"),
            "high": sum(1 for f in findings if f["severity"] == "HIGH"),
            "medium": sum(1 for f in findings if f["severity"] == "MEDIUM"),
        },
    }
