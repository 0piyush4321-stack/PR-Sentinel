import os
import hmac
import hashlib
from dotenv import load_dotenv
from fastapi import FastAPI, Request, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware

from db import init_db, save_scan, get_all_scans
from github_client import fetch_pr_diff, post_pr_comment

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

    # 2. TODO: Plug in Member 2's scanners here
    # findings = run_all_scanners(diff_text)
    findings = [
        {
            "file": "demo.py",
            "line": 1,
            "type": "Test Finding",
            "severity": "INFO",
            "snippet": diff_text[:120],
            "exploit_walkthrough": "Webhook received and diff fetched successfully.",
            "suggested_patch": "Replace this stub with Member 2 + Member 3 modules.",
        }
    ]

    # 3. Save to SQLite
    save_scan(repo, pr_number, pr_title, findings)

    # 4. Post comment back on the PR
    comment = (
        f"### 🛡️ PR-Sentinel Scan Complete\n"
        f"Found **{len(findings)}** item(s) in PR #{pr_number}.\n\n"
        f"```text\n{findings[0]['exploit_walkthrough']}\n```"
    )
    await post_pr_comment(repo, pr_number, comment)

    return {
        "status": "scanned",
        "repo": repo,
        "pr_number": pr_number,
        "findings_count": len(findings),
    }
