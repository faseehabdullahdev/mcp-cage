"""SQLite audit logger for mcp-cage security events."""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class AuditLogger:
    """Persistent SQLite logger for spawn, egress/SSRF, container, and tool-call events."""

    def __init__(self, db_path: str | os.PathLike[str] = "mcp-cage-audit.db") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn, conn:
            conn.execute(
                """
                    CREATE TABLE IF NOT EXISTS audit_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        server_id TEXT,
                        decision TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        target TEXT,
                        details_json TEXT NOT NULL
                    )
                    """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_event_type ON audit_events(event_type)"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_decision ON audit_events(decision)")

    def log_event(
        self,
        event_type: str,
        server_id: str | None = None,
        decision: str = "info",
        reason: str = "",
        target: str | None = None,
        details: Mapping[str, Any] | list[Any] | str | None = None,
        timestamp: str | None = None,
    ) -> int:
        """Record an audit event in SQLite and return its row id."""
        ts = timestamp or datetime.now(UTC).isoformat()
        if details is None:
            details_json = "{}"
        elif isinstance(details, str):
            details_json = details
        else:
            details_json = json.dumps(details, sort_keys=True, default=str)

        with contextlib.closing(sqlite3.connect(self.db_path)) as conn, conn:
            cursor = conn.execute(
                """
                    INSERT INTO audit_events (
                        timestamp, event_type, server_id, decision, reason, target, details_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                (ts, event_type, server_id, decision, reason, target, details_json),
            )
            return int(cursor.lastrowid or 0)

    def query_events(
        self,
        limit: int = 25,
        event_type: str | None = None,
        decision: str | None = None,
        server_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Query recent audit events ordered newest-first."""
        clauses: list[str] = []
        params: list[Any] = []

        if event_type is not None:
            clauses.append("event_type = ?")
            params.append(event_type)
        if decision is not None:
            clauses.append("decision = ?")
            params.append(decision)
        if server_id is not None:
            clauses.append("server_id = ?")
            params.append(server_id)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT id, timestamp, event_type, server_id, decision, reason, target, details_json
            FROM audit_events
            {where_sql}
            ORDER BY id DESC
            LIMIT ?
        """
        params.append(max(1, int(limit)))

        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(sql, params).fetchall()
            return [dict(row) for row in rows]
