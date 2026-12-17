"""Unit tests for mcp_cage.sandbox hardened container orchestrator and stdio bridge."""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket
import struct
from unittest.mock import MagicMock

import pytest

from mcp_cage.audit import AuditLogger
from mcp_cage.policy import CagePolicy, PolicyViolationError, ResourceLimits, ServerProfile
from mcp_cage.sandbox import (
    ContainerBackend,
    ContainerHandle,
    ContainerSpec,
    DockerContainerBackend,
    SandboxError,
    SandboxOutputLimitError,
    SandboxRunner,
    SandboxTimeoutError,
)


def _make_policy() -> CagePolicy:
    return CagePolicy(
        servers={
            "fetch": ServerProfile(
                image="mcp/fetch:1.0",
                argv=["python3", "-m", "mcp_server_fetch"],
                env_allowlist={"LANG": "C.UTF-8"},
                resources=ResourceLimits(mem_limit="128m", nano_cpus=250_000_000, pids_limit=32),
            )
        }
    )


class _FakeDockerSocket:
    """Simulates a docker-py attach_socket returning multiplexed STDOUT frames."""

    def __init__(self, stdout_messages: list[bytes]) -> None:
        self.written: list[bytes] = []
        self.closed = False
        self._reader, self._writer = socket.socketpair()
        payload = b"".join(struct.pack(">BxxxL", 1, len(msg)) + msg for msg in stdout_messages)
        try:
            if payload:
                self._writer.sendall(payload)
            with contextlib.suppress(OSError):
                self._writer.shutdown(socket.SHUT_WR)
        finally:
            self._writer.close()

    def fileno(self) -> int:
        return self._reader.fileno()

    def sendall(self, data: bytes) -> None:
        self.written.append(data)

    def recv(self, n: int) -> bytes:
        return self._reader.recv(n)

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            self._reader.close()


class _FakeHandle(ContainerHandle):
    """In-memory ContainerHandle for deterministic timeout/error/teardown tests."""

    def __init__(
        self,
        *,
        lines: list[bytes] | None = None,
        delay_seconds: float = 0.0,
        fail_send: bool = False,
        fail_kill: bool = False,
    ) -> None:
        self._lines = list(lines or [])
        self._delay = delay_seconds
        self._fail_send = fail_send
        self._fail_kill = fail_kill
        self.sent: list[bytes] = []
        self.killed = False
        self.removed = False
        self.remove_force: bool | None = None

    @property
    def id(self) -> str:
        return "fake-container-1"

    async def send_stdin(self, data: bytes) -> None:
        if self._fail_send:
            raise RuntimeError("stdin pipe broken")
        self.sent.append(data)

    async def read_stdout_line(self, max_bytes: int) -> bytes:
        if self._delay > 0:
            await asyncio.sleep(self._delay)
        if not self._lines:
            return b""
        line = self._lines.pop(0)
        if len(line) > max_bytes:
            raise SandboxOutputLimitError(f"Line exceeded {max_bytes}")
        return line

    async def kill(self) -> None:
        self.killed = True
        if self._fail_kill:
            raise RuntimeError("kill failed")

    async def remove(self, *, force: bool = True) -> None:
        self.removed = True
        self.remove_force = force


class _FakeBackend(ContainerBackend):
    def __init__(self, handle: _FakeHandle) -> None:
        self.handle = handle
        self.specs: list[ContainerSpec] = []

    async def start_container(self, spec: ContainerSpec) -> ContainerHandle:
        self.specs.append(spec)
        return self.handle


class TestSandboxPolicyAndHardening:
    async def test_blocks_policy_violations_before_spawning_and_logs_blocked_spawn(
        self, tmp_path
    ) -> None:
        audit = AuditLogger(tmp_path / "audit.db")
        handle = _FakeHandle()
        backend = _FakeBackend(handle)
        runner = SandboxRunner(_make_policy(), backend=backend, audit_logger=audit)

        with pytest.raises(PolicyViolationError):
            await runner.call_jsonrpc(
                "fetch",
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                argv=["/bin/sh", "-c", "id"],
            )

        with pytest.raises(PolicyViolationError):
            await runner.call_jsonrpc(
                "fetch",
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                env={"LD_PRELOAD": "/tmp/evil.so"},
            )

        assert backend.specs == []
        blocked = audit.query_events(event_type="BLOCKED_SPAWN", decision="DENY")
        assert len(blocked) == 2

    async def test_docker_backend_enforces_all_hardened_controls_and_internal_network(
        self, tmp_path
    ) -> None:
        audit = AuditLogger(tmp_path / "audit.db")
        rpc_reply = (
            json.dumps({"jsonrpc": "2.0", "id": 42, "result": {"ok": True}}).encode() + b"\n"
        )
        fake_sock = _FakeDockerSocket([rpc_reply])
        try:
            mock_container = MagicMock()
            mock_container.id = "ctr-abc123"
            mock_container.attach_socket.return_value = fake_sock

            mock_client = MagicMock()
            mock_client.networks.list.return_value = []
            mock_client.containers.create.return_value = mock_container

            backend = DockerContainerBackend(client=mock_client, network_name="mcp-cage-internal")
            runner = SandboxRunner(
                _make_policy(),
                backend=backend,
                audit_logger=audit,
                proxy_host="host.docker.internal",
                proxy_port=9123,
                proxy_tokens={"fetch": "tok-xyz"},
            )

            result = await runner.call_jsonrpc(
                "fetch",
                {
                    "jsonrpc": "2.0",
                    "id": 42,
                    "method": "tools/call",
                    "params": {"name": "fetch_url"},
                },
            )
            assert result == {"jsonrpc": "2.0", "id": 42, "result": {"ok": True}}

            # Verify internal=True network creation
            mock_client.networks.create.assert_called_once_with(
                "mcp-cage-internal",
                driver="bridge",
                internal=True,
                check_duplicate=True,
            )

            # Verify every mandatory security control passed to docker.containers.create
            mock_client.containers.create.assert_called_once()
            kwargs = mock_client.containers.create.call_args.kwargs
            assert kwargs["image"] == "mcp/fetch:1.0"
            assert kwargs["command"] == ["python3", "-m", "mcp_server_fetch"]
            assert kwargs["read_only"] is True
            assert kwargs["cap_drop"] == ["ALL"]
            assert kwargs["security_opt"] == ["no-new-privileges:true"]
            assert kwargs["user"] == "65532:65532"
            assert kwargs["pids_limit"] == 32
            assert kwargs["mem_limit"] == "128m"
            assert kwargs["nano_cpus"] == 250_000_000
            assert kwargs["tmpfs"] == {"/tmp": "rw,noexec,nosuid,size=64m"}
            assert kwargs["network"] == "mcp-cage-internal"
            assert kwargs["stdin_open"] is True
            assert kwargs["tty"] is False

            env = kwargs["environment"]
            assert env["LANG"] == "C.UTF-8"
            assert env["HTTP_PROXY"] == "http://fetch:tok-xyz@host.docker.internal:9123"
            assert env["HTTPS_PROXY"] == "http://fetch:tok-xyz@host.docker.internal:9123"
            assert env["NO_PROXY"] == ""

            # Verify stdin received newline-delimited JSON-RPC and container teardown ran
            assert len(fake_sock.written) == 1
            assert json.loads(fake_sock.written[0].decode("utf-8"))["id"] == 42
            mock_container.start.assert_called_once()
            mock_container.kill.assert_called_once()
            mock_container.remove.assert_called_once_with(force=True)

            starts = audit.query_events(event_type="CONTAINER_START")
            stops = audit.query_events(event_type="CONTAINER_STOP")
            assert len(starts) == 1
            assert len(stops) == 1
        finally:
            if not fake_sock.closed:
                fake_sock.close()

    async def test_rejects_existing_non_internal_docker_network(self) -> None:
        mock_net = MagicMock()
        mock_net.attrs = {"Internal": False}
        mock_client = MagicMock()
        mock_client.networks.list.return_value = [mock_net]

        backend = DockerContainerBackend(client=mock_client, network_name="mcp-cage-internal")
        runner = SandboxRunner(_make_policy(), backend=backend)

        with pytest.raises(SandboxError, match="internal=True"):
            await runner.call_jsonrpc("fetch", {"jsonrpc": "2.0", "id": 1, "method": "ping"})


class TestSandboxStdioAndTeardown:
    async def test_guaranteed_kill_and_remove_on_timeout(self, tmp_path) -> None:
        audit = AuditLogger(tmp_path / "audit.db")
        handle = _FakeHandle(delay_seconds=5.0)
        backend = _FakeBackend(handle)
        runner = SandboxRunner(_make_policy(), backend=backend, audit_logger=audit)

        with pytest.raises(SandboxTimeoutError):
            await runner.call_jsonrpc(
                "fetch",
                {"jsonrpc": "2.0", "id": 7, "method": "tools/list"},
                timeout_seconds=0.05,
            )

        assert handle.killed is True
        assert handle.removed is True
        assert handle.remove_force is True

        timeouts = audit.query_events(event_type="CONTAINER_TIMEOUT", decision="DENY")
        stops = audit.query_events(event_type="CONTAINER_STOP")
        assert len(timeouts) == 1
        assert len(stops) == 1

    async def test_enforces_max_output_bytes_and_tears_down(self, tmp_path) -> None:
        audit = AuditLogger(tmp_path / "audit.db")
        oversized = json.dumps({"jsonrpc": "2.0", "id": 9, "result": "X" * 500}).encode() + b"\n"
        handle = _FakeHandle(lines=[oversized])
        backend = _FakeBackend(handle)
        runner = SandboxRunner(_make_policy(), backend=backend, audit_logger=audit)

        with pytest.raises(SandboxOutputLimitError):
            await runner.call_jsonrpc(
                "fetch",
                {"jsonrpc": "2.0", "id": 9, "method": "tools/call"},
                max_output_bytes=64,
            )

        assert handle.killed is True
        assert handle.removed is True
        assert handle.remove_force is True
        errors = audit.query_events(event_type="CONTAINER_ERROR", decision="DENY")
        assert len(errors) == 1

    async def test_remove_still_runs_when_send_and_kill_fail(self, tmp_path) -> None:
        audit = AuditLogger(tmp_path / "audit.db")
        handle = _FakeHandle(fail_send=True, fail_kill=True)
        backend = _FakeBackend(handle)
        runner = SandboxRunner(_make_policy(), backend=backend, audit_logger=audit)

        with pytest.raises(RuntimeError, match="stdin pipe broken"):
            await runner.call_jsonrpc("fetch", {"jsonrpc": "2.0", "id": 1, "method": "ping"})

        assert handle.killed is True
        assert handle.removed is True
        assert handle.remove_force is True

    async def test_skips_notifications_and_returns_matching_response_id(self) -> None:
        notif = json.dumps({"jsonrpc": "2.0", "method": "notifications/progress"}).encode() + b"\n"
        reply = (
            json.dumps({"jsonrpc": "2.0", "id": 5, "result": {"items": [1, 2]}}).encode() + b"\n"
        )
        handle = _FakeHandle(lines=[notif, reply])
        backend = _FakeBackend(handle)
        runner = SandboxRunner(_make_policy(), backend=backend)

        resp = await runner.call_jsonrpc(
            "fetch", {"jsonrpc": "2.0", "id": 5, "method": "tools/list"}
        )
        assert resp == {"jsonrpc": "2.0", "id": 5, "result": {"items": [1, 2]}}
        assert handle.killed is True
        assert handle.removed is True

    async def test_rejects_invalid_json_from_container(self) -> None:
        handle = _FakeHandle(lines=[b"not-valid-json\n"])
        backend = _FakeBackend(handle)
        runner = SandboxRunner(_make_policy(), backend=backend)

        with pytest.raises(SandboxError, match="Invalid JSON-RPC"):
            await runner.call_jsonrpc("fetch", {"jsonrpc": "2.0", "id": 1, "method": "ping"})

        assert handle.killed is True
        assert handle.removed is True
