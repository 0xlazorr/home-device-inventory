"""Thread-safe SQLite device inventory with explicit DeviceState FSM, IP tracking, labels, and absence reports."""

import sqlite3
import threading
import time
from enum import Enum
from pathlib import Path

from oui import normalize_mac


class DeviceState(Enum):
    NEW = "NEW"
    KNOWN = "KNOWN"
    ABSENT = "ABSENT"


DEVICE_TRANSITIONS: dict[DeviceState, frozenset[DeviceState]] = {
    DeviceState.NEW: frozenset({DeviceState.NEW, DeviceState.KNOWN, DeviceState.ABSENT}),
    DeviceState.KNOWN: frozenset({DeviceState.KNOWN, DeviceState.NEW, DeviceState.ABSENT}),
    DeviceState.ABSENT: frozenset({DeviceState.ABSENT, DeviceState.KNOWN, DeviceState.NEW}),
}


def _validate_transition(current: DeviceState, target: DeviceState) -> None:
    if target not in DEVICE_TRANSITIONS[current]:
        raise RuntimeError(f"Illegal DeviceState transition: {current.value} -> {target.value}")


class InventoryDB:
    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._lock = threading.Lock()
        self._closed = False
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
                    known INTEGER NOT NULL DEFAULT 0,
                    state TEXT NOT NULL DEFAULT 'NEW'
                )
                """
            )
            cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(devices)").fetchall()}
            if "state" not in cols:
                self.conn.execute("ALTER TABLE devices ADD COLUMN state TEXT NOT NULL DEFAULT 'NEW'")
            self.conn.commit()

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self.conn.close()

    def record_seen(self, mac: str, ip: str = "", now: float | None = None) -> bool:
        """Record a device sighting. Returns True if this is a brand-new device."""
        ts = time.time() if now is None else now
        mac_norm = normalize_mac(mac)
        with self._lock:
            row = self.conn.execute(
                "SELECT mac, last_seen, known, state FROM devices WHERE mac = ?",
                (mac_norm,),
            ).fetchone()
            if row is None:
                self.conn.execute(
                    "INSERT INTO devices (mac, last_ip, first_seen, last_seen, label, known, state) "
                    "VALUES (?, ?, ?, ?, '', 0, ?)",
                    (mac_norm, ip, ts, ts, DeviceState.NEW.value),
                )
                self.conn.commit()
                return True

            current = DeviceState(row["state"])
            target = DeviceState.KNOWN if int(row["known"]) else DeviceState.NEW
            _validate_transition(current, target)
            if ip:
                self.conn.execute(
                    "UPDATE devices SET last_seen = MAX(last_seen, ?), last_ip = ?, state = ? WHERE mac = ?",
                    (ts, ip, target.value, mac_norm),
                )
            else:
                self.conn.execute(
                    "UPDATE devices SET last_seen = MAX(last_seen, ?), state = ? WHERE mac = ?",
                    (ts, target.value, mac_norm),
                )
            self.conn.commit()
            return False

    def set_label(self, mac: str, label: str, known: bool = True) -> bool:
        mac_norm = normalize_mac(mac)
        with self._lock:
            row = self.conn.execute("SELECT state FROM devices WHERE mac = ?", (mac_norm,)).fetchone()
            if row is None:
                return False
            current = DeviceState(row["state"])
            target = DeviceState.KNOWN if known else DeviceState.NEW
            _validate_transition(current, target)
            cur = self.conn.execute(
                "UPDATE devices SET label = ?, known = ?, state = ? WHERE mac = ?",
                (label, 1 if known else 0, target.value, mac_norm),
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
            updated: list[dict] = []
            for r in rows:
                current = DeviceState(r["state"])
                _validate_transition(current, DeviceState.ABSENT)
                self.conn.execute(
                    "UPDATE devices SET state = ? WHERE mac = ?",
                    (DeviceState.ABSENT.value, r["mac"]),
                )
                d = dict(r)
                d["state"] = DeviceState.ABSENT.value
                updated.append(d)
            self.conn.commit()
            return updated
