"""Optional local HTTP delivery controls. Never retry or cache response bodies."""

from contextlib import closing
from hashlib import sha256
import json
import re
import sqlite3
from threading import Lock
import time


class Delivery:
    def __init__(self, path, keys=False, breaker=False, clock=time.monotonic):
        self.path = path
        self.keys = keys
        self.breaker = breaker
        self.clock = clock
        self.lock = Lock()
        self.failures = 0
        self.until = None
        self.generation = 0
        if keys:
            with closing(sqlite3.connect(path)) as db, db:
                db.execute(
                    "CREATE TABLE IF NOT EXISTS delivery_keys (digest TEXT PRIMARY KEY, expires INTEGER NOT NULL)"
                )
                db.execute(
                    "CREATE INDEX IF NOT EXISTS delivery_expiry ON delivery_keys(expires)"
                )

    def reserve(self, subject, server, key):
        digest = sha256(
            json.dumps([subject, server, key], separators=(",", ":")).encode()
        ).hexdigest()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = int(time.time())
            db.execute("DELETE FROM delivery_keys WHERE expires<=?", (now,))
            if db.execute(
                "SELECT 1 FROM delivery_keys WHERE digest=?", (digest,)
            ).fetchone():
                return "duplicate_request"
            if db.execute("SELECT COUNT(*) FROM delivery_keys").fetchone()[0] >= 100000:
                return "key_capacity"
            db.execute("INSERT INTO delivery_keys VALUES (?,?)", (digest, now + 3600))

    def begin(self, subject, server, headers):
        with self.lock:
            if self.breaker and self.until is not None and self.clock() < self.until:
                return None, "upstream_circuit_open"
            if self.keys and headers is not None:
                if len(headers) != 1 or not re.fullmatch(
                    r"[A-Za-z0-9._:-]{8,128}", headers[0]
                ):
                    return None, "invalid_idempotency_key"
                try:
                    error = self.reserve(subject, server, headers[0])
                except sqlite3.Error:
                    return None, "key_storage_unavailable"
                if error:
                    return None, error
            if self.until is not None:
                self.until = float("inf")
            return self.generation, None

    def finish(self, ticket, success):
        if not self.breaker:
            return
        with self.lock:
            if ticket != self.generation:
                return
            if success:
                self.failures = 0
                self.until = None
            else:
                self.failures += 1
                if self.failures >= 3:
                    self.generation += 1
                    self.until = self.clock() + 30
