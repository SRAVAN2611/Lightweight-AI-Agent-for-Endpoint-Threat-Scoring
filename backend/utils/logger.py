from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any


class SecurityLogger:
    """Persists events to both JSON and SQLite for a lightweight SOC trail."""

    def __init__(self, json_path: str | Path, sqlite_path: str | Path) -> None:
        self.json_path = Path(json_path)
        self.sqlite_path = Path(sqlite_path)
        self._lock = threading.Lock()
        self.init_storage()

    def init_storage(self) -> None:
        self.json_path.parent.mkdir(parents=True, exist_ok=True)
        self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.json_path.exists():
            self.json_path.write_text("[]", encoding="utf-8")

        with sqlite3.connect(self.sqlite_path) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS threat_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    threat_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    score REAL NOT NULL,
                    confidence REAL NOT NULL,
                    action_summary TEXT NOT NULL,
                    payload TEXT NOT NULL
                )
                """
            )
            connection.commit()

    def log_event(self, event: dict[str, Any]) -> None:
        payload = json.dumps(event, ensure_ascii=True)
        with self._lock:
            records = self._read_json_records()
            records.append(event)
            records = records[-300:]
            self.json_path.write_text(json.dumps(records, indent=2), encoding="utf-8")

            with sqlite3.connect(self.sqlite_path) as connection:
                connection.execute(
                    """
                    INSERT INTO threat_events (
                        event_id, timestamp, source_ip, threat_type, severity,
                        score, confidence, action_summary, payload
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event["event_id"],
                        event["timestamp"],
                        event["source_ip"],
                        event["threat_type"],
                        event["severity"],
                        event["threat_score"],
                        event["explainability"]["confidence"],
                        event["response"]["summary"],
                        payload,
                    ),
                )
                connection.commit()

    def list_recent(self, limit: int = 25) -> list[dict[str, Any]]:
        with sqlite3.connect(self.sqlite_path) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(
                """
                SELECT payload
                FROM threat_events
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        return [json.loads(row["payload"]) for row in rows]

    def summary(self) -> dict[str, Any]:
        recent = self.list_recent(limit=50)
        if not recent:
            return {"total_events": 0, "critical_events": 0, "latest_severity": "info"}
        return {
            "total_events": len(recent),
            "critical_events": sum(1 for event in recent if event["severity"] == "critical"),
            "latest_severity": recent[0]["severity"],
        }

    def _read_json_records(self) -> list[dict[str, Any]]:
        try:
            return json.loads(self.json_path.read_text(encoding="utf-8"))
        except Exception:
            return []
