import sqlite3
import json
from datetime import datetime, timezone

DB_PATH = "pr_sentinel.db"


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            repo TEXT NOT NULL,
            pr_number INTEGER NOT NULL,
            pr_title TEXT,
            status TEXT DEFAULT 'passed',
            security_score INTEGER DEFAULT 100,
            findings_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    # Safely add columns if an older SQLite DB already exists
    for col, col_def in [
        ("status", "TEXT DEFAULT 'passed'"),
        ("security_score", "INTEGER DEFAULT 100"),
    ]:
        try:
            conn.execute(f"ALTER TABLE scans ADD COLUMN {col} {col_def}")
        except sqlite3.OperationalError:
            pass
    conn.commit()
    conn.close()


def save_scan(
    repo: str,
    pr_number: int,
    pr_title: str,
    findings: list,
    status: str = "passed",
    security_score: int = 100,
):
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        INSERT INTO scans (repo, pr_number, pr_title, status, security_score, findings_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            repo,
            pr_number,
            pr_title,
            status,
            security_score,
            json.dumps(findings),
            datetime.now(timezone.utc).isoformat(),
        ),
    )
    conn.commit()
    conn.close()


def get_all_scans():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()
    conn.close()
    return [
        {
            "id": r["id"],
            "repo": r["repo"],
            "pr_number": r["pr_number"],
            "pr_title": r["pr_title"],
            "status": r["status"],
            "security_score": r["security_score"],
            "score": r["security_score"],
            "findings": json.loads(r["findings_json"]),
            "created_at": r["created_at"],
            "timestamp": r["created_at"],
        }
        for r in rows
    ]