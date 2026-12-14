"""Alert management: dedupe/cooldown, in-memory buffer, and DB persistence."""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, asdict
from datetime import datetime
from typing import Any

from config import ALERT_COOLDOWN_SECONDS, MAX_RECENT_ALERTS
from storage.database import AlertDatabase


@dataclass
class Alert:
    timestamp: str
    source_ip: str
    alert_type: str
    severity: str
    description: str
    details: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AlertManager:
    def __init__(self, db: AlertDatabase | None = None) -> None:
        self.db = db or AlertDatabase()
        self._lock = threading.Lock()
        self._recent: list[Alert] = []
        self._last_alert_at: dict[tuple[str, str], float] = {}
        self._total = 0
        self._total_logged = 0

    def emit(
        self,
        source_ip: str,
        alert_type: str,
        severity: str,
        description: str,
        details: str = "",
        force: bool = False,
        log_only: bool = False,
    ) -> Alert | None:
        """Create and store an alert.

        - Always stores to DB (so security events are captured).
        - Dashboard/in-memory recent list is rate-limited by cooldown unless force=True.
        Returns the Alert if shown in dashboard, or None if suppressed from dashboard (still logged).
        """
        key = (source_ip, alert_type)
        now = time.monotonic()
        with self._lock:
            last = self._last_alert_at.get(key)
            suppressed = (not force and not log_only and last is not None and (now - last) < ALERT_COOLDOWN_SECONDS)
            if not suppressed:
                self._last_alert_at[key] = now

        alert = Alert(
            timestamp=datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S"),
            source_ip=source_ip,
            alert_type=alert_type,
            severity=severity,
            description=description,
            details=details,
        )
        # Persist to DB (capture all security events).
        try:
            self.db.insert_alert(
                source_ip=alert.source_ip,
                alert_type=alert.alert_type,
                severity=alert.severity,
                description=alert.description,
                details=alert.details,
                timestamp=alert.timestamp,
            )
            with self._lock:
                self._total_logged += 1
        except Exception:
            pass

        if suppressed or log_only:
            return None

        with self._lock:
            self._recent.insert(0, alert)
            if len(self._recent) > MAX_RECENT_ALERTS:
                self._recent = self._recent[:MAX_RECENT_ALERTS]
            self._total += 1
        return alert

    def recent(self, limit: int = MAX_RECENT_ALERTS) -> list[Alert]:
        with self._lock:
            return list(self._recent[:limit])

    @property
    def total(self) -> int:
        with self._lock:
            return self._total

    @property
    def total_logged(self) -> int:
        with self._lock:
            return self._total_logged

    def prune_cooldowns(self, ttl_seconds: int = 300) -> None:
        cutoff = time.monotonic() - ttl_seconds
        with self._lock:
            stale = [k for k, v in self._last_alert_at.items() if v < cutoff]
            for k in stale:
                del self._last_alert_at[k]
