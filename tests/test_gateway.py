"""Unit and integration tests for mcp_cage.gateway Streamable HTTP MCP gateway."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from mcp_cage.audit import AuditLogger
from mcp_cage.gateway import create_app
from mcp_cage.policy import CagePolicy, ServerProfile
from mcp_cage.sandbox import (
    ContainerBackend,
    ContainerHandle,
    ContainerSpec,
    SandboxOutputLimitError,
    SandboxRunner,
    SandboxTimeoutError,
)


def _make_policy(profile_origins: list[str] | None = None) -> CagePolicy:
    return CagePolicy(
        servers={
            "fetch": ServerProfile(
                image="mcp/fetch:1.0",
                argv=["python3", "-m", "mcp_server_fetch"],
                allowed_origins=profile_origins or [],
            )
        }
    )


class _StubHandle(ContainerHandle):
    def __init__(
        self, response: dict[str, Any] | None = None, *, error: Exception | None = None
    ) -> None:
        self._response = response
        self._error = error
        self.received_payloads: list[dict[str, Any]] = []

    @property
    def id(self) -> str:
        return "stub-ctr-1"

    async def send_stdin(self, data: bytes) -> None:
        self.received_payloads.append(json.loads(data.decode("utf-8")))

    async def read_stdout_line(self, max_bytes: int) -> bytes:
        del max_bytes
        if self._error is not None:
            raise self._error
        if self._response is None:
            return b""
        return (json.dumps(self._response) + "\n").encode("utf-8")

    async def kill(self) -> None:
        pass

    async def remove(self, *, force: bool = True) -> None:
        del force


class _StubBackend(ContainerBackend):
    def __init__(self, handle: _StubHandle) -> None:
        self.handle = handle
        self.started_specs: list[ContainerSpec] = []

    async def start_container(self, spec: ContainerSpec) -> ContainerHandle:
        self.started_specs.append(spec)
        return self.handle


class TestGatewayEndpoints:
    async def test_health_endpoint_returns_200(self, tmp_path) -> None:
        policy = _make_policy()
        audit = AuditLogger(tmp_path / "audit.db")
        sandbox = SandboxRunner(policy, backend=_StubBackend(_StubHandle()), audit_logger=audit)
        app = create_app(policy, sandbox, audit)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get("/health")
            assert resp.status_code == 200
            data = resp.json()
            assert data["status"] == "ok"
            assert data["servers"] == ["fetch"]

    @pytest.mark.parametrize("method", ["GET", "DELETE"])
    async def test_get_and_delete_return_405_with_allow_post(self, tmp_path, method: str) -> None:
        policy = _make_policy()
        audit = AuditLogger(tmp_path / "audit.db")
        sandbox = SandboxRunner(policy, backend=_StubBackend(_StubHandle()), audit_logger=audit)
        app = create_app(policy, sandbox, audit)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.request(method, "/servers/fetch/mcp")
            assert resp.status_code == 405
            assert resp.headers["Allow"] == "POST"

    async def test_unknown_server_returns_404(self, tmp_path) -> None:
        policy = _make_policy()
        audit = AuditLogger(tmp_path / "audit.db")
        sandbox = SandboxRunner(policy, backend=_StubBackend(_StubHandle()), audit_logger=audit)
        app = create_app(policy, sandbox, audit)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(
                "/servers/nonexistent/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert resp.status_code == 404

    async def test_post_bridges_jsonrpc_and_logs_tool_call_audit(self, tmp_path) -> None:
        policy = _make_policy()
        audit = AuditLogger(tmp_path / "audit.db")
        handle = _StubHandle(
            {"jsonrpc": "2.0", "id": 10, "result": {"content": [{"type": "text", "text": "ok"}]}}
        )
        backend = _StubBackend(handle)
        sandbox = SandboxRunner(policy, backend=backend, audit_logger=audit)
        app = create_app(policy, sandbox, audit, allowed_origins=["https://client.local"])

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(
                "/servers/fetch/mcp",
                headers={
                    "Origin": "https://client.local",
                    "Mcp-Method": "tools/call",
                    "Mcp-Name": "fetch_url",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "fetch_url",
                        "arguments": {"url": "https://api.example.com"},
                    },
                },
            )
            assert resp.status_code == 200
            assert resp.headers["content-type"].startswith("application/json")
            assert resp.json() == {
                "jsonrpc": "2.0",
                "id": 10,
                "result": {"content": [{"type": "text", "text": "ok"}]},
            }

        assert len(backend.started_specs) == 1
        assert handle.received_payloads[0]["method"] == "tools/call"

        tool_calls = audit.query_events(event_type="TOOL_CALL", decision="ALLOW")
        assert len(tool_calls) == 1
        assert tool_calls[0]["server_id"] == "fetch"
        assert tool_calls[0]["target"] == "fetch_url"
        details = json.loads(tool_calls[0]["details_json"])
        assert details["method"] == "tools/call"
        assert details["name"] == "fetch_url"

    async def test_notification_returns_202_accepted(self, tmp_path) -> None:
        policy = _make_policy()
        audit = AuditLogger(tmp_path / "audit.db")
        sandbox = SandboxRunner(policy, backend=_StubBackend(_StubHandle()), audit_logger=audit)
        app = create_app(policy, sandbox, audit)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(
                "/servers/fetch/mcp",
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            )
            assert resp.status_code == 202


class TestGatewaySecurityChecks:
    @pytest.mark.parametrize(
        "bad_origin",
        [
            "https://evil.com",
            "http://client.local",  # scheme mismatch
            "https://client.local:8443",  # port mismatch
            "null",
            "*",
        ],
    )
    async def test_rejects_untrusted_origin_with_403_without_spawning(
        self, tmp_path, bad_origin: str
    ) -> None:
        policy = _make_policy()
        audit = AuditLogger(tmp_path / "audit.db")
        backend = _StubBackend(_StubHandle({"jsonrpc": "2.0", "id": 1, "result": {}}))
        sandbox = SandboxRunner(policy, backend=backend, audit_logger=audit)
        app = create_app(policy, sandbox, audit, allowed_origins=["https://client.local"])

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(
                "/servers/fetch/mcp",
                headers={"Origin": bad_origin},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert resp.status_code == 403

        assert backend.started_specs == []
        denies = audit.query_events(event_type="TOOL_CALL", decision="DENY")
        assert len(denies) == 1

    async def test_rejects_any_origin_when_no_allowed_origins_configured(self, tmp_path) -> None:
        policy = _make_policy()
        audit = AuditLogger(tmp_path / "audit.db")
        sandbox = SandboxRunner(policy, backend=_StubBackend(_StubHandle()), audit_logger=audit)
        app = create_app(policy, sandbox, audit)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(
                "/servers/fetch/mcp",
                headers={"Origin": "https://any.example.com"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert resp.status_code == 403

    async def test_require_origin_rejects_missing_origin(self, tmp_path) -> None:
        policy = _make_policy(["https://trusted.local"])
        audit = AuditLogger(tmp_path / "audit.db")
        sandbox = SandboxRunner(policy, backend=_StubBackend(_StubHandle()), audit_logger=audit)
        app = create_app(policy, sandbox, audit, require_origin=True)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(
                "/servers/fetch/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert resp.status_code == 403

    async def test_mcp_method_and_name_parity_checks(self, tmp_path) -> None:
        policy = _make_policy()
        audit = AuditLogger(tmp_path / "audit.db")
        backend = _StubBackend(_StubHandle({"jsonrpc": "2.0", "id": 1, "result": {}}))
        sandbox = SandboxRunner(policy, backend=backend, audit_logger=audit)
        app = create_app(policy, sandbox, audit)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            # Mcp-Method mismatch
            r1 = await client.post(
                "/servers/fetch/mcp",
                headers={"Mcp-Method": "tools/list"},
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "fetch_url"},
                },
            )
            assert r1.status_code in (400, 403)

            # Mcp-Name mismatch
            r2 = await client.post(
                "/servers/fetch/mcp",
                headers={"Mcp-Method": "tools/call", "Mcp-Name": "evil_tool"},
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "fetch_url"},
                },
            )
            assert r2.status_code in (400, 403)

            # Mcp-Name provided when params.name is absent
            r3 = await client.post(
                "/servers/fetch/mcp",
                headers={"Mcp-Method": "tools/list", "Mcp-Name": "sneaky"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert r3.status_code in (400, 403)

        assert backend.started_specs == []

    async def test_require_mcp_headers_enforces_presence(self, tmp_path) -> None:
        policy = _make_policy()
        audit = AuditLogger(tmp_path / "audit.db")
        sandbox = SandboxRunner(policy, backend=_StubBackend(_StubHandle()), audit_logger=audit)
        app = create_app(policy, sandbox, audit, require_mcp_headers=True)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            r1 = await client.post(
                "/servers/fetch/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert r1.status_code == 400

            r2 = await client.post(
                "/servers/fetch/mcp",
                headers={"Mcp-Method": "tools/call"},
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "fetch_url"},
                },
            )
            assert r2.status_code == 400

    async def test_rejects_malformed_json_and_maps_sandbox_errors(self, tmp_path) -> None:
        policy = _make_policy()
        audit = AuditLogger(tmp_path / "audit.db")

        timeout_sandbox = SandboxRunner(
            policy,
            backend=_StubBackend(_StubHandle(error=SandboxTimeoutError("timed out"))),
            audit_logger=audit,
        )
        app_timeout = create_app(policy, timeout_sandbox, audit)

        overflow_sandbox = SandboxRunner(
            policy,
            backend=_StubBackend(_StubHandle(error=SandboxOutputLimitError("too big"))),
            audit_logger=audit,
        )
        app_overflow = create_app(policy, overflow_sandbox, audit)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_timeout),
            base_url="http://testserver",
        ) as client:
            bad_json = await client.post(
                "/servers/fetch/mcp",
                content=b"{not-json",
                headers={"Content-Type": "application/json"},
            )
            assert bad_json.status_code == 400

            batch_json = await client.post(
                "/servers/fetch/mcp",
                json=[{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}],
            )
            assert batch_json.status_code == 400

            timeout_resp = await client.post(
                "/servers/fetch/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert timeout_resp.status_code == 504

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_overflow),
            base_url="http://testserver",
        ) as client:
            overflow_resp = await client.post(
                "/servers/fetch/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert overflow_resp.status_code == 502
