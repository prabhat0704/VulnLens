import json
import sqlite3
from pathlib import Path
from contextlib import closing
from datetime import datetime, timezone
from .models import Vulnerability

def now():
    return datetime.now(timezone.utc).isoformat()

class Store:
    def __init__(self, path):
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self.connect()) as con, con:
            con.executescript("""
            CREATE TABLE IF NOT EXISTS cache (cve TEXT PRIMARY KEY, payload TEXT NOT NULL, timestamp REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS search_cache (query TEXT PRIMARY KEY, payload TEXT NOT NULL, timestamp REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS history (id INTEGER PRIMARY KEY, question TEXT NOT NULL, answer TEXT NOT NULL, created TEXT NOT NULL);
            """)
    def connect(self):
        return sqlite3.connect(self.path, timeout=10)
    def get(self, cve, max_age=3600):
        import time
        with closing(self.connect()) as con:
            row = con.execute("SELECT payload, timestamp FROM cache WHERE cve=?", (cve,)).fetchone()
        if row and time.time()-row[1] < max_age:
            return Vulnerability.model_validate_json(row[0])
        return None
    def put(self, record):
        import time
        with closing(self.connect()) as con, con:
            con.execute("INSERT OR REPLACE INTO cache VALUES (?, ?, ?)", (record.cve, record.model_dump_json(), time.time()))
    def save_history(self, question, answer):
        with closing(self.connect()) as con, con:
            con.execute("INSERT INTO history(question,answer,created) VALUES (?,?,?)",
                        (question, json.dumps(answer), now()))
    def history(self, limit=20):
        with closing(self.connect()) as con:
            rows = con.execute("SELECT id,question,answer,created FROM history ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [{"id":r[0],"question":r[1],"answer":json.loads(r[2]),"created":r[3]} for r in rows]

    def get_search(self, query, max_age=300):
        import time
        with closing(self.connect()) as con:
            row=con.execute("SELECT payload,timestamp FROM search_cache WHERE query=?", (query,)).fetchone()
        return json.loads(row[0]) if row and time.time()-row[1]<max_age else None

    def put_search(self, query, payload):
        import time
        with closing(self.connect()) as con, con:
            con.execute("INSERT OR REPLACE INTO search_cache VALUES (?,?,?)",(query,json.dumps(payload),time.time()))
            con.execute("DELETE FROM search_cache WHERE query NOT IN (SELECT query FROM search_cache ORDER BY timestamp DESC LIMIT 128)")
