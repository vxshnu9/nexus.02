import os, sqlite3
from pathlib import Path
DB_PATH = Path(os.getenv('NEXUS_DB', Path(__file__).resolve().parents[2] / 'database' / 'nexus.sqlite3'))
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
def connect():
    c=sqlite3.connect(DB_PATH); c.row_factory=sqlite3.Row; return c
def init_db():
    with connect() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS url_scans(id INTEGER PRIMARY KEY, url TEXT NOT NULL, hostname TEXT, risk_score INTEGER, risk_category TEXT, result_json TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS code_scans(id INTEGER PRIMARY KEY, filename TEXT, findings_json TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, kind TEXT, severity TEXT, title TEXT, detail_json TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS feedback(id INTEGER PRIMARY KEY, event_id INTEGER, verdict TEXT NOT NULL, note TEXT DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS rules(id INTEGER PRIMARY KEY, version INTEGER NOT NULL, rule_id TEXT NOT NULL, proposal_json TEXT NOT NULL, status TEXT DEFAULT 'proposed', created_at TEXT DEFAULT CURRENT_TIMESTAMP, reviewed_at TEXT);
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS extension_heartbeat(id INTEGER PRIMARY KEY CHECK(id=1), last_seen TEXT, browser TEXT);
        ''')
