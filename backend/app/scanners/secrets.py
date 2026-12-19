from __future__ import annotations

import math
import re
from typing import Any

SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("AWS_ACCESS_KEY", "HIGH", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("DB_URI_CREDS", "CRITICAL", re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/@]+:[^@\s/]+@[^\s/]+")),
    ("JWT_TOKEN", "HIGH", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("PRIVATE_KEY", "CRITICAL", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("GENERIC_SECRET_ASSIGN", "MEDIUM", re.compile(r"(?i)\b(?:api_key|secret_key|token|password)\b\s*[:=]\s*['\"]([^'\"]{12,})['\"]")),
]


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def scan_secrets(content: str, file_path: str = "<unknown>", line_offset: int = 1) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    lines = content.splitlines()

    for idx, line in enumerate(lines):
        line_no = line_offset + idx
        matched_rules: set[str] = set()

        for rule, severity, pattern in SECRET_PATTERNS:
            if pattern.search(line):
                matched_rules.add(rule)
                findings.append({
                    "file": file_path,
                    "line": line_no,
                    "type": "SECRET",
                    "rule": rule,
                    "severity": severity,
                    "snippet": line.strip()[:200],
                    "metadata": {},
                })

        # Secondary entropy check on quoted candidate tokens
        for candidate in re.findall(r"['\"]([A-Za-z0-9_\-/+=]{20,})['\"]", line):
            entropy = shannon_entropy(candidate)
            if entropy >= 4.5 and "GENERIC_SECRET_ASSIGN" not in matched_rules:
                findings.append({
                    "file": file_path,
                    "line": line_no,
                    "type": "SECRET",
                    "rule": "HIGH_ENTROPY_STRING",
                    "severity": "MEDIUM",
                    "snippet": line.strip()[:200],
                    "metadata": {"entropy": round(entropy, 2)},
                })
                break

    return findings
