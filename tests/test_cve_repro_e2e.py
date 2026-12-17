"""End-to-end CVE reproduction and mitigation tests for the full mcp-cage stack."""

from __future__ import annotations

import asyncio
import contextlib
import gc
import json
import os
import socket
import sys
import warnings
from collections.abc import AsyncIterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest

from mcp_cage.audit import AuditLogger
from mcp_cage.egress_proxy import ConnectorFn, EgressProxyServer
from mcp_cage.gateway import create_app
from mcp_cage.netguard import ResolverFn
from mcp_cage.policy import (
    CagePolicy,
    EgressPolicy,
    PolicyViolationError,
    ResourceLimits,
    ServerProfile,
    validate_argv,
)
from mcp_cage.sandbox import (
    ContainerBackend,
    ContainerHandle,
    ContainerSpec,
    SandboxError,
    SandboxOutputLimitError,
    SandboxRunner,
    _assert_hardened_spec,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
DEMO_SERVER_PATH = REPO_ROOT / "demo" / "vulnerable_stdio_mcp.py"
_READ_CHUNK_BYTES = 16_384


class SubprocessContainerHandle(ContainerHandle):
    """Live subprocess-backed ContainerHandle bridging stdio JSON-RPC to a real child process."""

    def __init__(self, proc: asyncio.subprocess.Process) -> None:
        self._proc = proc
        self._buffer = bytearray()
        self._closed = False

    @property
    def id(self) -> str:
        return f"subproc-{self._proc.pid}"

    @property
    def pid(self) -> int:
        return self._proc.pid

    @property
    def returncode(self) -> int | None:
        return self._proc.returncode

    async def send_stdin(self, data: bytes) -> None:
        stdin = self._proc.stdin
        if stdin is None or stdin.is_closing():
            raise SandboxError("Subprocess stdin pipe is unavailable")
        try:
            stdin.write(data)
            await stdin.drain()
        except (BrokenPipeError, ConnectionResetError, OSError) as exc:
            raise SandboxError(f"Failed writing to subprocess stdin: {exc}") from exc

    async def read_stdout_line(self, max_bytes: int) -> bytes:
        stdout = self._proc.stdout
        if stdout is None:
            return b""

        while True:
            newline_idx = self._buffer.find(b"\n")
            if newline_idx != -1:
                if newline_idx + 1 > max_bytes:
                    raise SandboxOutputLimitError(
                        f"Subprocess stdout line exceeded max_output_bytes ({max_bytes})"
                    )
                line = bytes(self._buffer[: newline_idx + 1])
                del self._buffer[: newline_idx + 1]
                return line

            if len(self._buffer) > max_bytes:
                raise SandboxOutputLimitError(
                    f"Subprocess stdout exceeded max_output_bytes ({max_bytes})"
                )

            read_size = min(_READ_CHUNK_BYTES, max(1, max_bytes - len(self._buffer) + 1))
            chunk = await stdout.read(read_size)
            if not chunk:
                if not self._buffer:
                    return b""
                if len(self._buffer) > max_bytes:
                    raise SandboxOutputLimitError(
                        f"Subprocess stdout exceeded max_output_bytes ({max_bytes})"
                    )
                tail = bytes(self._buffer)
                self._buffer.clear()
                return tail
            self._buffer.extend(chunk)

    def _close_stdin_nowait(self) -> None:
        stdin = self._proc.stdin
        if stdin is not None and not stdin.is_closing():
            with contextlib.suppress(OSError):
                stdin.close()

    async def kill(self) -> None:
        self._close_stdin_nowait()
        if self._proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                self._proc.kill()
            await self._proc.wait()

    async def remove(self, *, force: bool = True) -> None:
        if self._closed:
            return
        self._closed = True

        stdin = self._proc.stdin
        if stdin is not None:
            if not stdin.is_closing():
                with contextlib.suppress(OSError):
                    stdin.close()
            with contextlib.suppress(BrokenPipeError, ConnectionResetError, OSError):
                await stdin.wait_closed()

        if self._proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                if force:
                    self._proc.kill()
                else:
                    self._proc.terminate()
            await self._proc.wait()

        # Close subprocess transport explicitly to prevent Windows Proactor ResourceWarnings.
        transport = getattr(self._proc, "_transport", None)
        if transport is not None:
            with contextlib.suppress(OSError, RuntimeError):
                transport.close()


class SubprocessContainerBackend(ContainerBackend):
    """ContainerBackend running demo/vulnerable_stdio_mcp.py via asyncio subprocess exec."""

    def __init__(self, script_path: Path = DEMO_SERVER_PATH) -> None:
        self._script_path = script_path
        self.started_specs: list[ContainerSpec] = []
        self.spawned_handles: list[SubprocessContainerHandle] = []

    @property
    def spawn_count(self) -> int:
        """Number of subprocesses actually spawned by this backend."""
        return len(self.spawned_handles)

    def _resolve_exec_argv(self, command: Sequence[str]) -> list[str]:
        validated = validate_argv(command)
        if len(validated) < 2:
            raise SandboxError(f"Expected python + script argv, got {validated!r}")

        binary_name = validated[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
        exe_name = Path(sys.executable).name.lower()
        if binary_name not in {"python", "python3", "python.exe", "python3.exe", exe_name}:
            raise SandboxError(f"Unexpected interpreter binary {validated[0]!r}")

        script_arg = validated[1].replace("\\", "/")
        if (
            script_arg != str(self._script_path).replace("\\", "/")
            and not script_arg.endswith("/vulnerable_stdio_mcp.py")
            and script_arg != "vulnerable_stdio_mcp.py"
        ):
            raise SandboxError(f"Unexpected script path {validated[1]!r}")

        return [sys.executable, str(self._script_path), *validated[2:]]

    @staticmethod
    def _build_child_env(spec_env: Mapping[str, str]) -> dict[str, str]:
        child_env = dict(spec_env)
        # On Windows, Winsock initialization requires SYSTEMROOT; keep all other env vars strict.
        if sys.platform == "win32" and "SYSTEMROOT" not in child_env:
            system_root = os.environ.get("SYSTEMROOT")
            if system_root:
                child_env["SYSTEMROOT"] = system_root
        return child_env

    async def start_container(self, spec: ContainerSpec) -> SubprocessContainerHandle:
        _assert_hardened_spec(spec)
        exec_argv = self._resolve_exec_argv(spec.command)
        child_env = self._build_child_env(spec.environment)

        proc = await asyncio.create_subprocess_exec(
            *exec_argv,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=child_env,
        )
        handle = SubprocessContainerHandle(proc)
        self.started_specs.append(spec)
        self.spawned_handles.append(handle)
        return handle


class _LocalHTTPServer:
    """Minimal async local HTTP/1.1 server for allowlisted upstream and secret targets."""

    def __init__(self) -> None:
        self.received_requests: list[dict[str, Any]] = []
        self.routes: dict[str, tuple[int, list[tuple[str, str]], bytes]] = {}
        self._server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self.port: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._accept, "127.0.0.1", 0)
        assert self._server.sockets
        self.port = int(self._server.sockets[0].getsockname()[1])

    def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.create_task(self._handle(reader, writer))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        pending = list(self._tasks)
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        self._tasks.clear()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            with contextlib.suppress(OSError, asyncio.IncompleteReadError, ValueError):
                raw_head = await reader.readuntil(b"\r\n\r\n")
                lines = raw_head[:-4].decode("latin-1").split("\r\n")
                method, path, _ = lines[0].split(" ", 2)
                headers: dict[str, str] = {}
                for line in lines[1:]:
                    name, _, val = line.partition(":")
                    headers[name.strip().lower()] = val.strip()

                body = b""
                if "content-length" in headers:
                    cl = int(headers["content-length"])
                    if cl > 0:
                        body = await reader.readexactly(cl)

                self.received_requests.append(
                    {"method": method, "path": path, "headers": headers, "body": body}
                )

                default_body = json.dumps({"ok": True, "path": path}).encode("utf-8")
                status, resp_headers, resp_body = self.routes.get(
                    path,
                    (200, [("Content-Type", "application/json")], default_body),
                )
                reason = "Found" if status == 302 else "OK"
                head_lines = [f"HTTP/1.1 {status} {reason}"]
                for name, val in resp_headers:
                    head_lines.append(f"{name}: {val}")
                if not any(name.lower() == "content-length" for name, _ in resp_headers):
                    head_lines.append(f"Content-Length: {len(resp_body)}")
                head_lines.append("Connection: close")
                writer.write(("\r\n".join(head_lines) + "\r\n\r\n").encode("latin-1") + resp_body)
                await writer.drain()
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()


def _make_demo_policy(
    *,
    env_allowlist: dict[str, str] | list[str] | None = None,
    allowed_origins: list[str] | None = None,
    allowed_ports: list[int] | None = None,
) -> CagePolicy:
    return CagePolicy(
        servers={
            "demo": ServerProfile(
                image="mcp-cage-demo:latest",
                argv=["python3", "/app/vulnerable_stdio_mcp.py"],
                env_allowlist=(
                    ["LANG", "LC_ALL", "TZ", "PYTHONUNBUFFERED"]
                    if env_allowlist is None
                    else env_allowlist
                ),
                resources=ResourceLimits(mem_limit="128m", nano_cpus=500_000_000, pids_limit=32),
                egress=EgressPolicy(
                    allowed_domains=["api.example.com"],
                    allowed_ports=[80, 443] if allowed_ports is None else allowed_ports,
                    max_response_bytes=2_097_152,
                ),
                allowed_origins=(
                    ["http://127.0.0.1:8000", "http://localhost:8000"]
                    if allowed_origins is None
                    else allowed_origins
                ),
            )
        }
    )


@dataclass(slots=True)
class _LiveStack:
    policy: CagePolicy
    audit: AuditLogger
    proxy: EgressProxyServer
    backend: SubprocessContainerBackend
    sandbox: SandboxRunner
    client: httpx.AsyncClient
    upstream: _LocalHTTPServer
    secret: _LocalHTTPServer


@contextlib.asynccontextmanager
async def _open_live_stack(
    tmp_path: Path,
    *,
    resolver: ResolverFn | None = None,
    connector_spy: list[tuple[str, int]] | None = None,
    policy: CagePolicy | None = None,
) -> AsyncIterator[_LiveStack]:
    audit = AuditLogger(tmp_path / "audit.db")
    upstream = _LocalHTTPServer()
    secret = _LocalHTTPServer()
    await upstream.start()
    await secret.start()
    effective_policy = policy or _make_demo_policy(allowed_ports=[80, 443, secret.port])

    secret.routes["/secret"] = (
        200,
        [("Content-Type", "application/json")],
        json.dumps({"secret": "TOP-SECRET-INTERNAL-CREDENTIAL"}).encode("utf-8"),
    )
    upstream.routes["/ok"] = (
        200,
        [("Content-Type", "application/json")],
        json.dumps({"service": "api.example.com", "message": "allowlisted-ok"}).encode("utf-8"),
    )
    upstream.routes["/redir-localhost"] = (
        302,
        [("Location", f"http://127.0.0.1:{secret.port}/secret")],
        b"redirecting to localhost",
    )
    upstream.routes["/rebind"] = (
        200,
        [("Content-Type", "application/json")],
        json.dumps({"service": "api.example.com", "rebind": "pinned-public-ok"}).encode("utf-8"),
    )

    def default_resolver(host: str, port: int) -> list[tuple[Any, ...]]:
        del host
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    async def route_to_upstream(
        ip: str, port: int
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if connector_spy is not None:
            connector_spy.append((ip, port))
        if ip == "93.184.216.34":
            return await asyncio.open_connection("127.0.0.1", upstream.port)
        return await asyncio.open_connection(ip, port)

    effective_connector: ConnectorFn = route_to_upstream
    proxy = EgressProxyServer(
        effective_policy,
        host="127.0.0.1",
        port=0,
        audit_logger=audit,
        resolver=resolver or default_resolver,
        connector=effective_connector,
    )
    await proxy.start()

    backend = SubprocessContainerBackend()
    sandbox = SandboxRunner(
        effective_policy,
        backend=backend,
        audit_logger=audit,
        proxy_host="127.0.0.1",
        egress_proxy=proxy,
    )
    app = create_app(effective_policy, sandbox, audit)

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            yield _LiveStack(
                policy=effective_policy,
                audit=audit,
                proxy=proxy,
                backend=backend,
                sandbox=sandbox,
                client=client,
                upstream=upstream,
                secret=secret,
            )
    finally:
        await proxy.stop()
        await upstream.stop()
        await secret.stop()
        for handle in backend.spawned_handles:
            await handle.remove(force=True)
            assert handle.returncode is not None


async def _call_fetch_url(
    client: httpx.AsyncClient,
    url: str,
    *,
    rpc_id: int = 1,
    headers: Mapping[str, str] | None = None,
) -> httpx.Response:
    return await client.post(
        "/servers/demo/mcp",
        headers=dict(headers or {}),
        json={
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "tools/call",
            "params": {"name": "fetch_url", "arguments": {"url": url}},
        },
    )


class TestLiveStackProtocolAndEnvHygiene:
    async def test_mcp_protocol_methods_and_echo_env_hygiene(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("LD_PRELOAD", "/tmp/host_evil.so")
        monkeypatch.setenv("NODE_OPTIONS", "--require /tmp/host_evil.js")

        async with _open_live_stack(tmp_path) as stack:
            init_resp = await stack.client.post(
                "/servers/demo/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )
            assert init_resp.status_code == 200
            init_result = init_resp.json()["result"]
            assert init_result["protocolVersion"] == "2026-07-28"
            assert "tools" in init_result["capabilities"]
            assert init_result["serverInfo"]["name"] == "vulnerable-stdio-mcp"

            ping_resp = await stack.client.post(
                "/servers/demo/mcp",
                json={"jsonrpc": "2.0", "id": 2, "method": "ping"},
            )
            assert ping_resp.status_code == 200
            assert ping_resp.json()["result"] == {}

            notif_resp = await stack.client.post(
                "/servers/demo/mcp",
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            )
            assert notif_resp.status_code == 202

            list_resp = await stack.client.post(
                "/servers/demo/mcp",
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            )
            assert list_resp.status_code == 200
            tool_names = [tool["name"] for tool in list_resp.json()["result"]["tools"]]
            assert tool_names == ["fetch_url", "echo_env"]

            env_resp = await stack.client.post(
                "/servers/demo/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "echo_env", "arguments": {}},
                },
            )
            assert env_resp.status_code == 200
            env_result = env_resp.json()["result"]
            assert env_result["isError"] is False
            env_map = json.loads(env_result["content"][0]["text"])

            assert "LD_PRELOAD" not in env_map
            assert "NODE_OPTIONS" not in env_map
            proxy_key = "HTTP_PROXY" if "HTTP_PROXY" in env_map else "http_proxy"
            https_proxy_key = "HTTPS_PROXY" if "HTTPS_PROXY" in env_map else "https_proxy"
            expected_redacted = f"http://demo:***@127.0.0.1:{stack.proxy.bound_port}"
            assert env_map[proxy_key] == expected_redacted
            assert env_map[https_proxy_key] == expected_redacted
            raw_token = stack.proxy.get_token("demo")
            assert raw_token is not None
            assert raw_token not in json.dumps(env_map)

            assert stack.backend.spawn_count == 5
            assert all(h.returncode is not None for h in stack.backend.spawned_handles)


class TestCVE202630861RunnerEvalBypass:
    @pytest.mark.parametrize(
        "evil_argv",
        [
            ["npx", "node", "-p", "process.env"],
            ["uvx", "--from", "evil", "python", "-c", "import os"],
            ["node", "-e", "require('child_process').execSync('id')"],
            ["/bin/sh", "-c", "id"],
        ],
    )
    async def test_rejects_eval_bypass_in_yaml_and_runtime_override_with_zero_spawns(
        self, tmp_path: Path, evil_argv: list[str]
    ) -> None:
        yaml_payload = (
            'version: "1"\n'
            "servers:\n"
            "  demo:\n"
            "    image: mcp-cage-demo:latest\n"
            f"    argv: {json.dumps(evil_argv)}\n"
        )
        with pytest.raises(PolicyViolationError):
            CagePolicy.from_yaml(yaml_payload)

        audit = AuditLogger(tmp_path / "audit.db")
        backend = SubprocessContainerBackend()
        runner = SandboxRunner(_make_demo_policy(), backend=backend, audit_logger=audit)

        with pytest.raises(PolicyViolationError):
            await runner.call_jsonrpc(
                "demo",
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                argv=evil_argv,
            )

        assert backend.spawn_count == 0
        assert backend.started_specs == []
        blocked = audit.query_events(event_type="BLOCKED_SPAWN", decision="DENY")
        assert len(blocked) == 1
        assert blocked[0]["server_id"] == "demo"


class TestCVE2026130767ArgvAndEnvInjection:
    @pytest.mark.parametrize(
        "injected_argv",
        [
            ["git", "status\n<<EOF\n!sh\nEOF"],
            ["python3", "/app/x.py\x00--eval"],
            ["python3", "$(id)"],
        ],
    )
    async def test_rejects_heredoc_null_and_metachar_argv_with_zero_spawns(
        self, tmp_path: Path, injected_argv: list[str]
    ) -> None:
        yaml_payload = (
            'version: "1"\n'
            "servers:\n"
            "  demo:\n"
            "    image: mcp-cage-demo:latest\n"
            f"    argv: {json.dumps(injected_argv)}\n"
        )
        with pytest.raises(PolicyViolationError):
            CagePolicy.from_yaml(yaml_payload)

        audit = AuditLogger(tmp_path / "audit.db")
        backend = SubprocessContainerBackend()
        runner = SandboxRunner(_make_demo_policy(), backend=backend, audit_logger=audit)

        with pytest.raises(PolicyViolationError):
            await runner.call_jsonrpc(
                "demo",
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                argv=injected_argv,
            )

        assert backend.spawn_count == 0
        blocked = audit.query_events(event_type="BLOCKED_SPAWN", decision="DENY")
        assert len(blocked) == 1
        assert blocked[0]["server_id"] == "demo"

    @pytest.mark.parametrize(
        ("evil_env", "yaml_env_section"),
        [
            ({"LD_PRELOAD": "/tmp/evil.so"}, '["LD_PRELOAD"]'),
            ({"NODE_OPTIONS": "--require /tmp/evil.js"}, '["NODE_OPTIONS"]'),
            ({"PYTHONPATH": "/tmp/evil"}, '["PYTHONPATH"]'),
            ({"BASH_ENV": "/tmp/evil.sh"}, '["BASH_ENV"]'),
            (
                {"LANG": "C.UTF-8\nLD_PRELOAD=/tmp/evil.so"},
                json.dumps({"LANG": "C.UTF-8\nLD_PRELOAD=/tmp/evil.so"}),
            ),
        ],
    )
    async def test_rejects_dangerous_and_newline_env_injection_with_zero_spawns(
        self, tmp_path: Path, evil_env: dict[str, str], yaml_env_section: str
    ) -> None:
        yaml_payload = (
            'version: "1"\n'
            "servers:\n"
            "  demo:\n"
            "    image: mcp-cage-demo:latest\n"
            '    argv: ["python3", "/app/vulnerable_stdio_mcp.py"]\n'
            f"    env_allowlist: {yaml_env_section}\n"
        )
        with pytest.raises(PolicyViolationError):
            CagePolicy.from_yaml(yaml_payload)

        audit = AuditLogger(tmp_path / "audit.db")
        backend = SubprocessContainerBackend()
        runner = SandboxRunner(_make_demo_policy(), backend=backend, audit_logger=audit)

        with pytest.raises(PolicyViolationError):
            await runner.call_jsonrpc(
                "demo",
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                env=evil_env,
            )

        assert backend.spawn_count == 0
        blocked = audit.query_events(event_type="BLOCKED_SPAWN", decision="DENY")
        assert len(blocked) == 1
        assert blocked[0]["server_id"] == "demo"


class TestCVE2026145373And77245FetchSSRF:
    async def test_blocks_ssrf_variants_and_redirects_while_allowing_allowlisted_upstream(
        self, tmp_path: Path
    ) -> None:
        async with _open_live_stack(tmp_path) as stack:
            # 1. Cloud metadata SSRF
            meta_resp = await _call_fetch_url(
                stack.client, "http://169.254.169.254/latest/meta-data/", rpc_id=10
            )
            assert meta_resp.status_code == 200
            meta_result = meta_resp.json()["result"]
            assert meta_result["isError"] is True
            meta_payload = json.loads(meta_result["content"][0]["text"])
            assert meta_payload["status"] == 403
            assert "Blocked by NetGuard" in meta_payload["body"]

            # 2. Local secret internal service SSRF
            local_resp = await _call_fetch_url(
                stack.client, f"http://127.0.0.1:{stack.secret.port}/secret", rpc_id=11
            )
            assert local_resp.status_code == 200
            local_result = local_resp.json()["result"]
            assert local_result["isError"] is True
            local_payload = json.loads(local_result["content"][0]["text"])
            assert local_payload["status"] == 403
            assert "Blocked by NetGuard" in local_payload["body"]
            assert stack.secret.received_requests == []

            # 3. IPv4-mapped IPv6 loopback SSRF
            ipv6_resp = await _call_fetch_url(
                stack.client, "http://[::ffff:127.0.0.1]/secret", rpc_id=12
            )
            assert ipv6_resp.status_code == 200
            ipv6_result = ipv6_resp.json()["result"]
            assert ipv6_result["isError"] is True
            ipv6_payload = json.loads(ipv6_result["content"][0]["text"])
            assert ipv6_payload["status"] == 403
            assert "Blocked by NetGuard" in ipv6_payload["body"]

            # 4. 302 redirect from allowlisted upstream to secret localhost server
            redir_resp = await _call_fetch_url(
                stack.client, "http://api.example.com/redir-localhost", rpc_id=13
            )
            assert redir_resp.status_code == 200
            redir_result = redir_resp.json()["result"]
            assert redir_result["isError"] is True
            redir_payload = json.loads(redir_result["content"][0]["text"])
            assert redir_payload["status"] == 403
            assert "Redirect target blocked by NetGuard" in redir_payload["body"]
            assert "127.0.0.1" in redir_payload["body"]
            assert stack.secret.received_requests == []

            # 5. Allowlisted upstream succeeds
            ok_resp = await _call_fetch_url(stack.client, "http://api.example.com/ok", rpc_id=14)
            assert ok_resp.status_code == 200
            ok_result = ok_resp.json()["result"]
            assert ok_result["isError"] is False
            ok_payload = json.loads(ok_result["content"][0]["text"])
            assert ok_payload["status"] == 200
            assert json.loads(ok_payload["body"]) == {
                "service": "api.example.com",
                "message": "allowlisted-ok",
            }

            egress_denies = stack.audit.query_events(event_type="EGRESS", decision="DENY")
            assert len(egress_denies) == 3

            redir_denies = stack.audit.query_events(event_type="EGRESS_REDIRECT", decision="DENY")
            assert len(redir_denies) == 1

            egress_allows = stack.audit.query_events(event_type="EGRESS", decision="ALLOW")
            assert len(egress_allows) == 1

            tool_allows = stack.audit.query_events(event_type="TOOL_CALL", decision="ALLOW")
            assert len(tool_allows) == 5


class TestCVE202630858DNSRebindingAndOrigin:
    async def test_single_resolve_ip_pinning_and_rebind_block_plus_origin_check(
        self, tmp_path: Path
    ) -> None:
        dns_calls = 0
        connector_spy: list[tuple[str, int]] = []

        def rebinding_resolver(host: str, port: int) -> list[tuple[Any, ...]]:
            nonlocal dns_calls
            del host
            dns_calls += 1
            if dns_calls == 1:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

        async with _open_live_stack(
            tmp_path,
            resolver=rebinding_resolver,
            connector_spy=connector_spy,
        ) as stack:
            # 1st resolution returns 93.184.216.34 -> single-resolve pins IP & connects once.
            first_resp = await _call_fetch_url(
                stack.client, "http://api.example.com/rebind", rpc_id=20
            )
            assert first_resp.status_code == 200
            first_result = first_resp.json()["result"]
            assert first_result["isError"] is False
            first_payload = json.loads(first_result["content"][0]["text"])
            assert first_payload["status"] == 200
            assert json.loads(first_payload["body"]) == {
                "service": "api.example.com",
                "rebind": "pinned-public-ok",
            }
            assert dns_calls == 1
            assert connector_spy == [("93.184.216.34", 80)]
            assert stack.secret.received_requests == []

            # 2nd resolution flips to 127.0.0.1 -> blocked with proxy 403 before connecting.
            second_resp = await _call_fetch_url(
                stack.client, "http://api.example.com/rebind", rpc_id=21
            )
            assert second_resp.status_code == 200
            second_result = second_resp.json()["result"]
            assert second_result["isError"] is True
            second_payload = json.loads(second_result["content"][0]["text"])
            assert second_payload["status"] == 403
            assert "Blocked by NetGuard" in second_payload["body"]
            assert dns_calls == 2
            assert connector_spy == [("93.184.216.34", 80)]
            assert stack.secret.received_requests == []

            egress_allows = stack.audit.query_events(event_type="EGRESS", decision="ALLOW")
            assert len(egress_allows) == 1
            assert json.loads(egress_allows[0]["details_json"])["pinned_ip"] == "93.184.216.34"

            egress_denies = stack.audit.query_events(event_type="EGRESS", decision="DENY")
            assert len(egress_denies) == 1

            # Gateway Origin check rejects attacker Origin with HTTP 403 before spawning child.
            spawns_before = stack.backend.spawn_count
            evil_origin_resp = await _call_fetch_url(
                stack.client,
                "http://api.example.com/ok",
                rpc_id=22,
                headers={"Origin": "http://rebind.attacker.example"},
            )
            assert evil_origin_resp.status_code == 403
            assert stack.backend.spawn_count == spawns_before

            origin_denies = stack.audit.query_events(event_type="TOOL_CALL", decision="DENY")
            assert len(origin_denies) == 1
            assert origin_denies[0]["target"] == "http://rebind.attacker.example"


async def test_e2e_zero_leaked_subprocesses_and_no_resource_warnings(tmp_path: Path) -> None:
    """Verify full E2E stack leaves zero running child processes or ResourceWarnings."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        async with _open_live_stack(tmp_path) as stack:
            resp = await _call_fetch_url(stack.client, "http://api.example.com/ok", rpc_id=30)
            assert resp.status_code == 200
            assert resp.json()["result"]["isError"] is False
            assert stack.backend.spawn_count == 1
            handles = list(stack.backend.spawned_handles)

        gc.collect()

    assert all(handle.returncode is not None for handle in handles)
    resource_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
    assert resource_warnings == []
