# 🛡️ PR-Sentinel

**Automated DevSecOps Auditing & AI Auto-Remediation for GitHub Pull Requests**

[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/Frontend-React-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![Gemini](https://img.shields.io/badge/AI-Google%20Gemini-4285F4?logo=google&logoColor=white)](https://ai.google.dev/)
[![Deploy](https://img.shields.io/badge/Live-Vercel%20%2B%20Render-000000)](https://pr-sentinel-git-main-0piyush4321-2713.vercel.app)

PR-Sentinel automatically intercepts GitHub Pull Requests via webhooks, parses added code diffs, scans for security vulnerabilities and known CVEs, generates plain-English exploit walkthroughs and drop-in patches using Google Gemini, posts a security report back to the PR, and logs everything to a live dashboard.

## Live Demo
- **React Dashboard (Vercel):** https://pr-sentinel-git-main-0piyush4321-2713.vercel.app
- **FastAPI Backend (Render):** https://pr-sentinel-ikj3.onrender.com

## Key Features
- **Zero-Touch PR Auditing:** Verifies `X-Hub-Signature-256` (HMAC-SHA256) and scans every `opened`, `synchronize`, or `reopened` PR automatically.
- **Dual-Engine Scanning:**
  - **AST Scanner (`ast_scanner.py`):** Catches Python code execution (`eval`/`exec`), shell injection, and dynamic SQL.
  - **CVE Scanner (`cve_scanner.py`):** Queries the OSV API for vulnerable dependencies in `requirements.txt` and `package.json`.
- **Resilient AI Auto-Remediation (`explainer.py`):** Uses Gemini (`gemini-2.5-flash` with `gemini-3.5-flash-lite` fallback) for severity ratings, plain-English exploit walkthroughs, and suggested patches.
- **Scoring & Blocking:** Computes a `0–100` security score, flags PRs as `PASSED` or `BLOCKED` (`< 70`), posts a summary comment on GitHub, and persists results in SQLite (`db.py`).

## Architecture Flow
```mermaid
flowchart LR
    GH[GitHub PR Webhook] -->|POST /webhook + HMAC| API[FastAPI on Render]
    API --> DIFF[Fetch PR Diff]
    DIFF --> SCAN[AST + OSV CVE Scanners]
    SCAN --> AI[Gemini AI Walkthrough & Patch]
    AI --> DB[(SQLite db.py)]
    AI --> COMMENT[Post GitHub PR Comment]
    DB -->|GET /api/scans| UI[React Dashboard on Vercel]