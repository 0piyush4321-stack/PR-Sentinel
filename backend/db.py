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
            findings_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

def save_scan(repo: str, pr_number: int, pr_title: str, findings: list):
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT INTO scans (repo, pr_number, pr_title, findings_json, created_at) VALUES (?, ?, ?, ?, ?)",
        (repo, pr_number, pr_title, json.dumps(findings), datetime.now(timezone.utc).isoformat()),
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
            "findings": json.loads(r["findings_json"]),
            "created_at": r["created_at"],
        }
        for r in rows
    ]
