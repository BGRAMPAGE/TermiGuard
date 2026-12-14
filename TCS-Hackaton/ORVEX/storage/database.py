"""SQLite storage for ORVEX alerts."""
from __future__ import annotations

import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config import DB_PATH, LOG_DIR


class AlertDatabase:
    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    alert_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    description TEXT NOT NULL,
                    details TEXT
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_alerts_src ON alerts(source_ip)"
            )
            self._conn.commit()

    def insert_alert(
        self,
        source_ip: str,
        alert_type: str,
        severity: str,
        description: str,
        details: str = "",
        timestamp: str | None = None,
    ) -> int:
        ts = timestamp or datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO alerts (timestamp, source_ip, alert_type, severity, description, details)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (ts, source_ip, alert_type, severity, description, details),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def recent_alerts(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM alerts ORDER BY id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [dict(r) for r in rows]

    def count_alerts(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS c FROM alerts").fetchone()
        return int(row["c"]) if row else 0

    def close(self) -> None:
        with self._lock:
            self._conn.close()
