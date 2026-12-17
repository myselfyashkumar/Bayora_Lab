"""Append-only, hash-chained audit log stored in SQLite."""
import hashlib
import json
import sqlite3
import threading
import time

GENESIS = "00" * 32


def event_hash(prev_hex: str, body: str) -> str:
    return hashlib.sha256(bytes.fromhex(prev_hex) + body.encode()).hexdigest()


class Audit:
    def __init__(self, path: str, exp_id: str):
        self.exp_id = exp_id
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS events ("
            " seq INTEGER PRIMARY KEY, body TEXT NOT NULL,"
            " prev TEXT NOT NULL, hash TEXT NOT NULL)")
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS checkpoints ("
            " seq INTEGER PRIMARY KEY, head TEXT NOT NULL, sig TEXT NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self.db.commit()
        # One logbook belongs to exactly one experiment. A log left over from an
        # earlier experiment would be signed with an old notary key and could never
        # verify, so refuse to start instead of mixing the two.
        owner = self.get_meta("exp")
        if owner is None:
            self.set_meta("exp", exp_id)
        elif owner != exp_id:
            raise RuntimeError(f"audit log belongs to experiment {owner}, not {exp_id}; "
                               "start a fresh lab with `make demo`")

    def append(self, actor, action, decision, commit="", detail=None):
        with self.lock:
            row = self.db.execute(
                "SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
            seq, prev = (row[0] + 1, row[1]) if row else (0, GENESIS)
            event = {"seq": seq, "exp": self.exp_id, "ts": int(time.time()),
                     "actor": actor, "action": action,
                     "decision": decision, "commit": commit}
            if detail:
                event["detail"] = detail  # e.g. how many repeats were summarized
            body = json.dumps(event, sort_keys=True, separators=(",", ":"))
            h = event_hash(prev, body)
            self.db.execute("INSERT INTO events VALUES (?,?,?,?)", (seq, body, prev, h))
            self.db.commit()
            return seq, h

    def head(self):
        row = self.db.execute(
            "SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        return row if row else (-1, GENESIS)

    def events_after(self, after, limit=500):
        with self.lock:
            rows = self.db.execute(
                "SELECT body, hash FROM events WHERE seq > ? ORDER BY seq LIMIT ?",
                (after, limit)).fetchall()
        return [{**json.loads(b), "hash": h} for b, h in rows]

    def get_meta(self, key, default=None):
        row = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

    def set_meta(self, key, value):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (key, value))
            self.db.commit()

    def save_checkpoint(self, seq, head, sig):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO checkpoints VALUES (?,?,?)",
                            (seq, head, sig))
            self.db.commit()
