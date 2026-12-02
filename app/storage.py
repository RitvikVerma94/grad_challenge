"""One SQLite record per assessment and a small directory for its exports."""
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from app.core import report_html


DATA = Path(os.getenv("VAPT_DATA_DIR", Path(__file__).resolve().parents[1] / "data"))


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def connection():
    DATA.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DATA / "assessments.db")
    try:
        with db:
            yield db
    finally:
        db.close()


def initialize():
    with connection() as db:
        db.execute("CREATE TABLE IF NOT EXISTS assessments (id TEXT PRIMARY KEY, document TEXT NOT NULL)")
        db.execute('''CREATE TABLE IF NOT EXISTS discovery_records (
            assessment_id TEXT NOT NULL, kind TEXT NOT NULL, id TEXT NOT NULL,
            document TEXT NOT NULL, PRIMARY KEY(assessment_id,kind,id))''')


def save(run):
    with connection() as db:
        db.execute("INSERT OR REPLACE INTO assessments VALUES (?, ?)",
                   (run["id"], json.dumps(run)))
        for kind, records in run.get('discovery_data', {}).items():
            if isinstance(records, list):
                for record in records:
                    if isinstance(record, dict) and 'id' in record:
                        db.execute('INSERT OR REPLACE INTO discovery_records VALUES (?,?,?,?)',
                                   (run['id'], kind, record['id'], json.dumps(record)))


def get(run_id):
    with connection() as db:
        row = db.execute("SELECT document FROM assessments WHERE id = ?", (run_id,)).fetchone()
    return json.loads(row[0]) if row else None


def recent():
    with connection() as db:
        rows = db.execute("SELECT document FROM assessments ORDER BY rowid DESC LIMIT 20").fetchall()
    return [json.loads(row[0]) for row in rows]


def export(run):
    folder = DATA / run["id"]
    folder.mkdir(exist_ok=True)
    (folder / "results.json").write_text(json.dumps(run, indent=2), encoding="utf-8")
    (folder / "report.html").write_text(report_html(run), encoding="utf-8")
