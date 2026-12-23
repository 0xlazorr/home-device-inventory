"""Thread-safe SQLite device inventory with IP tracking, labels, and weekly absence report."""

import sqlite3
import threading
import time
from pathlib import Path

from oui import normalize_mac


class InventoryDB:
    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    mac TEXT PRIMARY KEY,
                    last_ip TEXT NOT NULL DEFAULT '',
                    first_seen REAL NOT NULL,
                    last_seen REAL NOT NULL,
                    label TEXT NOT NULL DEFAULT '',
                    known INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            self.conn.commit()

    def record_seen(self, mac: str, ip: str = "", now: float | None = None) -> bool:
        """Record a device sighting. Returns True if this is a brand-new device."""
        ts = time.time() if now is None else now
        mac_norm = normalize_mac(mac)
        with self._lock:
            cur = self.conn.execute("SELECT mac FROM devices WHERE mac = ?", (mac_norm,))
            if cur.fetchone() is None:
                self.conn.execute(
                    "INSERT INTO devices (mac, last_ip, first_seen, last_seen, label, known) VALUES (?, ?, ?, ?, '', 0)",
                    (mac_norm, ip, ts, ts),
                )
                self.conn.commit()
                return True
            if ip:
                self.conn.execute(
                    "UPDATE devices SET last_seen = ?, last_ip = ? WHERE mac = ?",
                    (ts, ip, mac_norm),
                )
            else:
                self.conn.execute(
                    "UPDATE devices SET last_seen = ? WHERE mac = ?",
                    (ts, mac_norm),
                )
            self.conn.commit()
            return False

    def set_label(self, mac: str, label: str, known: bool = True) -> bool:
        mac_norm = normalize_mac(mac)
        with self._lock:
            cur = self.conn.execute(
                "UPDATE devices SET label = ?, known = ? WHERE mac = ?",
                (label, 1 if known else 0, mac_norm),
            )
            self.conn.commit()
            return cur.rowcount > 0

    def list_devices(self) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.conn.execute("SELECT * FROM devices ORDER BY last_seen DESC").fetchall()]

    def absent_devices(self, older_than_seconds: float = 7 * 86400.0, now: float | None = None) -> list[dict]:
        ts = time.time() if now is None else now
        cutoff = ts - older_than_seconds
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM devices WHERE last_seen < ? ORDER BY last_seen ASC",
                (cutoff,),
            ).fetchall()
            return [dict(r) for r in rows]
