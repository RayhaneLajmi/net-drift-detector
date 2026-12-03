"""SQLite history: config snapshots, per-device state, and a timeline of drift events.

Events are written only when a device's state *changes* (drift appears, changes, clears,
the device becomes unreachable, ...). Running a check every 5 minutes therefore produces a
readable timeline and one alert per incident instead of one per run.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

from .config import SEVERITIES, severity_rank

SCHEMA = """
CREATE TABLE IF NOT EXISTS snapshots (
    id           INTEGER PRIMARY KEY,
    device       TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    sha256       TEXT NOT NULL,
    config       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_snapshots_device ON snapshots (device, id);

CREATE TABLE IF NOT EXISTS device_state (
    device        TEXT PRIMARY KEY,
    status        TEXT NOT NULL,
    severity      TEXT NOT NULL,
    drift_hash    TEXT,
    last_checked  TEXT NOT NULL,
    last_event_id INTEGER
);

CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY,
    device     TEXT NOT NULL,
    ts         TEXT NOT NULL,
    kind       TEXT NOT NULL,
    severity   TEXT NOT NULL,
    summary    TEXT NOT NULL,
    diff       TEXT,
    changes    TEXT,
    drift_hash TEXT
);
CREATE INDEX IF NOT EXISTS ix_events_device_ts ON events (device, ts);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events (ts);
"""

EVENT_KINDS = (
    "monitoring_started",
    "drift_detected",
    "drift_changed",
    "drift_resolved",
    "error",
    "recovered",
    "baseline_accepted",
)

_FIXED_SUMMARIES = {
    "monitoring_started": "First check: running config matches the golden baseline",
    "drift_resolved": "Running config is back in sync with the golden baseline",
    "recovered": "Device reachable again; running config matches the golden baseline",
}


def transition(previous: sqlite3.Row | dict | None, status: str, drift_hash: str | None) -> str | None:
    """Which event (if any) a check result produces, given the device's previous state."""
    prev_status = previous["status"] if previous else None
    if status == "error":
        return None if prev_status == "error" else "error"
    if status == "clean":
        if prev_status is None:
            return "monitoring_started"
        if prev_status == "drift":
            return "drift_resolved"
        if prev_status == "error":
            return "recovered"
        return None
    if status == "drift":
        if prev_status == "drift":
            return None if previous["drift_hash"] == drift_hash else "drift_changed"
        return "drift_detected"
    raise ValueError(f"unknown status: {status}")


class Store:
    def __init__(self, path: str | Path):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).resolve().parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._conn:
            self._conn.executescript(SCHEMA)

    def close(self) -> None:
        self._conn.close()

    # --- writes ----------------------------------------------------------------------------

    def save_snapshot(self, device: str, sha256: str, config: str, ts: str) -> bool:
        """Store a (redacted) config snapshot unless it is identical to the previous one."""
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT sha256 FROM snapshots WHERE device = ? ORDER BY id DESC LIMIT 1", (device,)
            ).fetchone()
            if row and row["sha256"] == sha256:
                return False
            self._conn.execute(
                "INSERT INTO snapshots (device, collected_at, sha256, config) VALUES (?, ?, ?, ?)",
                (device, ts, sha256, config),
            )
            return True

    def record_check(
        self,
        device: str,
        status: str,
        ts: str,
        *,
        severity: str = "none",
        drift_hash: str | None = None,
        summary: str = "",
        diff: str | None = None,
        changes: list[dict] | None = None,
    ) -> dict | None:
        """Update the device's state; return the new event if the state changed."""
        with self._lock, self._conn:
            previous = self._conn.execute("SELECT * FROM device_state WHERE device = ?", (device,)).fetchone()
            kind = transition(previous, status, drift_hash)
            event_id = previous["last_event_id"] if previous else None
            if kind:
                event_severity = severity if status == "drift" else ("medium" if status == "error" else "none")
                cursor = self._conn.execute(
                    "INSERT INTO events (device, ts, kind, severity, summary, diff, changes, drift_hash)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        device,
                        ts,
                        kind,
                        event_severity,
                        _FIXED_SUMMARIES.get(kind, summary),
                        diff if status == "drift" else None,
                        json.dumps(changes) if status == "drift" and changes is not None else None,
                        drift_hash if status == "drift" else None,
                    ),
                )
                event_id = cursor.lastrowid
            self._upsert_state(
                device,
                status,
                severity if status == "drift" else "none",
                drift_hash if status == "drift" else None,
                ts,
                event_id,
            )
            new_event_id = event_id if kind else None
        return self.event(new_event_id) if new_event_id else None

    def record_baseline_accepted(self, device: str, ts: str, summary: str) -> dict:
        with self._lock, self._conn:
            cursor = self._conn.execute(
                "INSERT INTO events (device, ts, kind, severity, summary) VALUES (?, ?, 'baseline_accepted', 'none', ?)",
                (device, ts, summary),
            )
            self._upsert_state(device, "clean", "none", None, ts, cursor.lastrowid)
            event_id = cursor.lastrowid
        return self.event(event_id)  # type: ignore[return-value]

    def _upsert_state(self, device, status, severity, drift_hash, ts, event_id) -> None:
        self._conn.execute(
            """
            INSERT INTO device_state (device, status, severity, drift_hash, last_checked, last_event_id)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT (device) DO UPDATE SET
                status = excluded.status,
                severity = excluded.severity,
                drift_hash = excluded.drift_hash,
                last_checked = excluded.last_checked,
                last_event_id = excluded.last_event_id
            """,
            (device, status, severity, drift_hash, ts, event_id),
        )

    # --- reads -----------------------------------------------------------------------------

    def events(self, device: str | None = None, min_severity: str | None = None, limit: int = 200) -> list[dict]:
        sql = "SELECT id, device, ts, kind, severity, summary FROM events"
        where, params = [], []
        if device:
            where.append("device = ?")
            params.append(device)
        if min_severity and min_severity != "none":
            allowed = SEVERITIES[severity_rank(min_severity):]
            where.append(f"severity IN ({', '.join('?' * len(allowed))})")
            params.extend(allowed)
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY ts DESC, id DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def event(self, event_id: int) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
        if row is None:
            return None
        event = dict(row)
        event["changes"] = json.loads(event["changes"]) if event["changes"] else []
        return event

    def device_states(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT s.device, s.status, s.severity, s.last_checked,
                       e.kind AS last_event_kind, e.ts AS last_event_ts, e.summary AS last_event_summary
                FROM device_state s LEFT JOIN events e ON e.id = s.last_event_id
                ORDER BY s.device
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def snapshot_count(self, device: str | None = None) -> int:
        with self._lock:
            if device:
                return self._conn.execute("SELECT COUNT(*) FROM snapshots WHERE device = ?", (device,)).fetchone()[0]
            return self._conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
