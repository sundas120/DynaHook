"""SQLite store for sessions/events (section 11)."""
from __future__ import annotations
import json, sqlite3, pathlib

class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(str(path))
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, data TEXT);
        CREATE TABLE IF NOT EXISTS events(session_id TEXT, seq INTEGER,
            module TEXT, api TEXT, data TEXT);
        """)
    def save_session(self, session, events):
        sid = session["session_id"]
        self.db.execute("INSERT OR REPLACE INTO sessions VALUES (?,?)",
                        (sid, json.dumps(session)))
        self.db.executemany("INSERT INTO events VALUES (?,?,?,?,?)",
            [(sid, e.seq, e.module, e.api, json.dumps(e.to_dict())) for e in events])
        self.db.commit()
    def sessions(self):
        return [json.loads(r[0]) for r in self.db.execute("SELECT data FROM sessions")]
    def events(self, sid):
        return [json.loads(r[0]) for r in self.db.execute(
            "SELECT data FROM events WHERE session_id=? ORDER BY seq", (sid,))]
