from __future__ import annotations

import json
import re
from typing import Any

import httpx

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*==\s*([A-Za-z0-9_.*+-]+)")


def parse_requirements(content: str) -> list[tuple[str, str, str, int]]:
    deps: list[tuple[str, str, str, int]] = []
    for idx, line in enumerate(content.splitlines(), start=1):
        stripped = line.split("#", 1)[0].strip()
        match = REQ_LINE_RE.match(stripped)
        if match:
            deps.append(("PyPI", match.group(1), match.group(2), idx))
    return deps


def parse_package_json(content: str) -> list[tuple[str, str, str, int]]:
    deps: list[tuple[str, str, str, int]] = []
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return deps

    lines = content.splitlines()
    for section in ("dependencies", "devDependencies"):
        block = data.get(section, {})
        if not isinstance(block, dict):
            continue
        for pkg, raw_ver in block.items():
            clean_ver = str(raw_ver).lstrip("^~>=< ")
            line_no = next((i for i, l in enumerate(lines, start=1) if f'"{pkg}"' in l), 1)
            deps.append(("npm", pkg, clean_ver, line_no))
    return deps


def scan_dependencies_osv(
    content: str,
    file_path: str,
    timeout_s: float = 10.0,
) -> list[dict[str, Any]]:
    if file_path.endswith("package.json"):
        deps = parse_package_json(content)
    else:
        deps = parse_requirements(content)

    if not deps:
        return []

    queries = [
        {"package": {"ecosystem": eco, "name": name}, "version": ver}
        for eco, name, ver, _ in deps
    ]

    try:
        with httpx.Client(timeout=timeout_s) as client:
            resp = client.post(OSV_BATCH_URL, json={"queries": queries})
            resp.raise_for_status()
            results = resp.json().get("results", [])
    except httpx.HTTPError:
        return []

    findings: list[dict[str, Any]] = []
    for (eco, name, ver, line_no), res in zip(deps, results):
        vulns = res.get("vulns") or []
        if not vulns:
            continue
        vuln_ids = [v.get("id") for v in vulns if v.get("id")]
        findings.append({
            "file": file_path,
            "line": line_no,
            "type": "CVE",
            "rule": "OSV_KNOWN_VULN",
            "severity": "HIGH",
            "snippet": f"{name}=={ver}" if eco == "PyPI" else f'"{name}": "{ver}"',
            "metadata": {"ecosystem": eco, "package": name, "version": ver, "vulns": vuln_ids[:5]},
        })

    return findings
