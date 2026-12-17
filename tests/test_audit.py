"""Unit tests for mcp_cage.audit SQLite audit logger."""

from __future__ import annotations

import json

from mcp_cage.audit import AuditLogger


def test_audit_logger_records_and_queries_events(tmp_path) -> None:
    db_path = tmp_path / "nested" / "audit.db"
    logger = AuditLogger(db_path)

    id1 = logger.log_event(
        "spawn",
        server_id="fetch",
        decision="blocked",
        reason="forbidden shell binary",
        target="/bin/sh",
        details={"argv": ["/bin/sh", "-c", "id"]},
    )
    id2 = logger.log_event(
        "egress",
        server_id="fetch",
        decision="allowed",
        reason="allowlisted domain",
        target="https://api.example.com/v1",
        details={"pinned_ip": "93.184.216.34"},
    )
    assert id2 > id1

    all_events = logger.query_events(limit=25)
    assert len(all_events) == 2
    assert all_events[0]["id"] == id2
    assert all_events[1]["id"] == id1

    blocked = logger.query_events(event_type="spawn", decision="blocked")
    assert len(blocked) == 1
    assert blocked[0]["server_id"] == "fetch"
    assert blocked[0]["target"] == "/bin/sh"
    assert json.loads(blocked[0]["details_json"]) == {"argv": ["/bin/sh", "-c", "id"]}
