import os
import hmac
import hashlib
from datetime import datetime, timezone
from dotenv import load_dotenv
from fastapi import FastAPI, Request, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from app.scanners.ast_scanner import scan_python_ast
from app.scanners.cve_scanner import scan_dependencies_osv
from db import init_db, save_scan, get_all_scans
from github_client import fetch_pr_diff, post_pr_comment

# Member 2's scanners (replace with your actual import path if different)
# e.g., from scanners import run_all_scanners
def run_all_scanners(diff_text: str) -> list[dict]:
    """Parse added lines from a unified git diff and run Member 2's scanners."""
    findings: list[dict] = []
    current_file: str | None = None
    added_lines: list[str] = []

    def flush_file(file_path: str | None, lines: list[str]):
        if not file_path or not lines:
            return
        content = "\n".join(lines)
        if file_path.endswith(".py"):
            findings.extend(scan_python_ast(content, file_path=file_path))
        elif file_path.endswith(("requirements.txt", "package.json")):
            findings.extend(scan_dependencies_osv(content, file_path=file_path))

    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            flush_file(current_file, added_lines)
            current_file = line[6:].strip()
            added_lines = []
        elif line.startswith("+") and not line.startswith("+++"):
            added_lines.append(line[1:])

    flush_file(current_file, added_lines)
    return findings


# Member 3's AI module (uncomment and match the real filename/function name)
# from ai_patcher import generate_walkthrough_and_patch

load_dotenv()
WEBHOOK_SECRET = os.getenv("GITHUB_WEBHOOK_SECRET", "")

app = FastAPI(title="PR-Sentinel Backend")

# Allow Member 4's React frontend to call your API
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

SEVERITY_PENALTY = {
    "CRITICAL": 35,
    "HIGH": 20,
    "MEDIUM": 10,
    "LOW": 5,
}


def calculate_security_score(findings: list[dict]) -> int:
    penalty = sum(
        SEVERITY_PENALTY.get(str(f.get("severity", "LOW")).upper(), 5)
        for f in findings
    )
    return max(0, 100 - penalty)


def enrich_with_ai_and_normalize(raw_findings: list[dict]) -> list[dict]:
    normalized = []
    for idx, f in enumerate(raw_findings, start=1):
        severity = str(f.get("severity", "MEDIUM")).upper()
        if severity not in SEVERITY_PENALTY:
            severity = "MEDIUM"

        # Call Member 3's AI module here once imported:
        # ai_result = generate_walkthrough_and_patch(f)
        ai_result = {
            "exploit_walkthrough": f.get(
                "exploit_walkthrough",
                f.get("description", "Potential vulnerability detected."),
            ),
            "suggested_patch": f.get(
                "suggested_patch",
                "# Review and sanitize this line.",
            ),
        }

        normalized.append({
            "id": str(f.get("id") or f"F-{idx:03d}"),
            "type": f.get("type") or f.get("rule") or "Security Issue",
            "severity": severity,
            "file": f.get("file") or "unknown",
            "line": int(f.get("line") or 0),
            "scanner": f.get("scanner") or "pr-sentinel",
            "exploit_walkthrough": ai_result.get("exploit_walkthrough", ""),
            "original_code": f.get("original_code") or f.get("code") or "",
            "suggested_patch": ai_result.get("suggested_patch", ""),
        })
    return normalized


@app.on_event("startup")
def startup():
    init_db()


def verify_signature(payload: bytes, signature: str | None):
    if not WEBHOOK_SECRET:
        return  # Skip verification only if secret isn't set locally
    if not signature:
        raise HTTPException(status_code=401, detail="Missing X-Hub-Signature-256")
    mac = hmac.new(WEBHOOK_SECRET.encode(), msg=payload, digestmod=hashlib.sha256)
    expected = f"sha256={mac.hexdigest()}"
    if not hmac.compare_digest(expected, signature):
        raise HTTPException(status_code=401, detail="Invalid webhook signature")


@app.get("/")
def health():
    return {"status": "ok", "service": "PR-Sentinel"}


@app.get("/api/scans")
def list_scans():
    """Endpoint for Member 4's dashboard."""
    return {"scans": get_all_scans()}


@app.post("/webhook")
async def github_webhook(
    request: Request,
    x_github_event: str = Header(default=""),
    x_hub_signature_256: str | None = Header(default=None),
):
    raw_body = await request.body()
    verify_signature(raw_body, x_hub_signature_256)

    if x_github_event != "pull_request":
        return {"ignored": True, "event": x_github_event}

    payload = await request.json()
    action = payload.get("action")
    if action not in ("opened", "synchronize", "reopened"):
        return {"ignored": True, "action": action}

    repo = payload["repository"]["full_name"]
    pr_number = payload["pull_request"]["number"]
    pr_title = payload["pull_request"]["title"]

    # 1. Fetch diff from GitHub
    diff_text = await fetch_pr_diff(repo, pr_number)

    # 2. Run Member 2's scanners on the real diff
    raw_findings = run_all_scanners(diff_text)

    # 3. Run Member 3's AI module + normalize to the dashboard JSON schema
    findings = enrich_with_ai_and_normalize(raw_findings)

    # 4. Build the exact top-level scan record the dashboard expects
    status = "blocked" if len(findings) > 0 else "passed"
    security_score = calculate_security_score(findings)

    scan_record = {
        "status": status,
        "security_score": security_score,
        "pr_number": pr_number,
        "pr_title": pr_title,
        "repo": repo,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "findings": findings,
    }

    # 5. Save to SQLite
    save_scan(repo, pr_number, pr_title, findings)

    # 6. Post comment back on the PR
    if findings:
        comment = (
            f"### 🛡️ PR-Sentinel Scan Complete\n"
            f"Found **{len(findings)}** item(s) in PR #{pr_number} "
            f"(Score: **{security_score}/100**).\n\n"
            f"```text\n{findings[0]['exploit_walkthrough']}\n```"
        )
    else:
        comment = (
            f"### 🛡️ PR-Sentinel Scan Complete\n"
            f"No vulnerabilities found in PR #{pr_number}. Security score: **100/100**."
        )

    await post_pr_comment(repo, pr_number, comment)

    return {
        "status": status,
        "security_score": security_score,
        "repo": repo,
        "pr_number": pr_number,
        "findings_count": len(findings),
    }
