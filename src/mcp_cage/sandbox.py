"""Hardened ephemeral container orchestrator and JSON-RPC 2.0 stdio bridge."""

from __future__ import annotations

import asyncio
import contextlib
import json
import secrets
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import docker
import docker.errors
from docker.utils.socket import STDOUT, frames_iter

from mcp_cage.audit import AuditLogger
from mcp_cage.policy import (
    CagePolicy,
    PolicyViolationError,
    ServerProfile,
    validate_argv,
    validate_spawn_request,
)

if TYPE_CHECKING:
    from mcp_cage.egress_proxy import EgressProxyServer

DEFAULT_SANDBOX_USER = "65532:65532"
DEFAULT_SANDBOX_TMPFS: dict[str, str] = {"/tmp": "rw,noexec,nosuid,size=64m"}
DEFAULT_SANDBOX_NETWORK = "mcp-cage-internal"


class SandboxError(Exception):
    """Base error raised for container runtime or stdio bridge failures."""


class SandboxTimeoutError(TimeoutError, SandboxError):
    """Raised when a sandboxed container exceeds timeout_seconds."""


class SandboxOutputLimitError(SandboxError):
    """Raised when container stdout exceeds max_output_bytes."""


class UnknownServerError(SandboxError, KeyError):
    """Raised when a requested server_id is not registered in policy."""


@dataclass(frozen=True, slots=True)
class ContainerSpec:
    """Immutable hardened container specification derived from ServerProfile."""

    server_id: str
    image: str
    command: list[str]
    environment: dict[str, str]
    user: str = DEFAULT_SANDBOX_USER
    read_only: bool = True
    cap_drop: list[str] = field(default_factory=lambda: ["ALL"])
    security_opt: list[str] = field(default_factory=lambda: ["no-new-privileges:true"])
    pids_limit: int = 64
    mem_limit: str = "256m"
    nano_cpus: int = 500_000_000
    tmpfs: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_SANDBOX_TMPFS))
    network_name: str = DEFAULT_SANDBOX_NETWORK
    network_internal: bool = True
    stdin_open: bool = True
    tty: bool = False


class ContainerHandle(ABC):
    """Abstract handle to a running ephemeral container and its stdio stream."""

    @property
    @abstractmethod
    def id(self) -> str:
        """Unique container identifier."""

    @abstractmethod
    async def send_stdin(self, data: bytes) -> None:
        """Write raw bytes to container stdin."""

    @abstractmethod
    async def read_stdout_line(self, max_bytes: int) -> bytes:
        """Read one newline-terminated line from stdout, enforcing max_bytes."""

    @abstractmethod
    async def kill(self) -> None:
        """Force-kill the running container."""

    @abstractmethod
    async def remove(self, *, force: bool = True) -> None:
        """Remove the container and release any attached stream resources."""


class ContainerBackend(ABC):
    """Abstract container backend interface enabling unit testing without Docker daemon."""

    @abstractmethod
    async def start_container(self, spec: ContainerSpec) -> ContainerHandle:
        """Create and start a container matching the hardened ContainerSpec."""


def _assert_hardened_spec(spec: ContainerSpec) -> None:
    """Defense-in-depth invariant check verifying mandatory hardening controls on ContainerSpec."""
    validate_argv(spec.command)
    if spec.read_only is not True:
        raise PolicyViolationError("ContainerSpec must enforce read_only=True", code="unsafe_spec")
    if "ALL" not in spec.cap_drop:
        raise PolicyViolationError(
            "ContainerSpec must enforce cap_drop=['ALL']", code="unsafe_spec"
        )
    if "no-new-privileges:true" not in spec.security_opt:
        raise PolicyViolationError(
            "ContainerSpec must enforce security_opt=['no-new-privileges:true']",
            code="unsafe_spec",
        )
    if not spec.user or spec.user.startswith("0:") or spec.user == "0" or spec.user == "root":
        raise PolicyViolationError("ContainerSpec must enforce non-root user", code="unsafe_spec")
    if spec.network_internal is not True:
        raise PolicyViolationError(
            "ContainerSpec must use an internal=True Docker network", code="unsafe_spec"
        )


def build_container_spec(
    server_id: str,
    profile: ServerProfile,
    *,
    argv: Sequence[str] | None = None,
    env: Mapping[str, str] | None = None,
    proxy_url: str,
    network_name: str = DEFAULT_SANDBOX_NETWORK,
) -> ContainerSpec:
    """Validate spawn request against policy and construct a hardened ContainerSpec."""
    approved_argv, approved_env = validate_spawn_request(profile, argv=argv, env=env)

    # Cage-enforced proxy settings always override any allowlisted keys so egress cannot bypass proxy.
    container_env = dict(approved_env)
    container_env["HTTP_PROXY"] = proxy_url
    container_env["HTTPS_PROXY"] = proxy_url
    container_env["NO_PROXY"] = ""
    container_env["http_proxy"] = proxy_url
    container_env["https_proxy"] = proxy_url
    container_env["no_proxy"] = ""

    spec = ContainerSpec(
        server_id=server_id,
        image=profile.image,
        command=list(approved_argv),
        environment=container_env,
        user=DEFAULT_SANDBOX_USER,
        read_only=True,
        cap_drop=["ALL"],
        security_opt=["no-new-privileges:true"],
        pids_limit=profile.resources.pids_limit,
        mem_limit=profile.resources.mem_limit,
        nano_cpus=profile.resources.nano_cpus,
        tmpfs=dict(DEFAULT_SANDBOX_TMPFS),
        network_name=network_name,
        network_internal=True,
        stdin_open=True,
        tty=False,
    )
    _assert_hardened_spec(spec)
    return spec


def _write_socket_bytes(sock: Any, data: bytes) -> None:
    """Write bytes to a docker-py SocketIO, NpipeSocket, or raw socket object."""
    raw_sock = getattr(sock, "_sock", None)
    if raw_sock is not None and hasattr(raw_sock, "sendall"):
        raw_sock.sendall(data)
        return
    if hasattr(sock, "sendall"):
        sock.sendall(data)
        return
    if hasattr(sock, "write"):
        sock.write(data)
        if hasattr(sock, "flush"):
            sock.flush()
        return
    raise SandboxError("Docker attach socket does not support writing")


class DockerContainerHandle(ContainerHandle):
    """Live Docker container handle backed by docker-py."""

    def __init__(self, container: Any, sock: Any) -> None:
        self._container = container
        self._sock = sock
        self._buffer = bytearray()
        self._frames: Iterator[tuple[int, bytes]] | None = None
        self._eof = False

    @property
    def id(self) -> str:
        return str(getattr(self._container, "id", "unknown"))

    async def send_stdin(self, data: bytes) -> None:
        await asyncio.to_thread(_write_socket_bytes, self._sock, data)

    def _read_stdout_line_sync(self, max_bytes: int) -> bytes:
        newline_idx = self._buffer.find(b"\n")
        if newline_idx != -1:
            if newline_idx + 1 > max_bytes:
                raise SandboxOutputLimitError(
                    f"Container stdout line exceeded max_output_bytes ({max_bytes})"
                )
            line = bytes(self._buffer[: newline_idx + 1])
            del self._buffer[: newline_idx + 1]
            return line

        if self._eof:
            if not self._buffer:
                return b""
            if len(self._buffer) > max_bytes:
                raise SandboxOutputLimitError(
                    f"Container stdout exceeded max_output_bytes ({max_bytes})"
                )
            tail = bytes(self._buffer)
            self._buffer.clear()
            return tail

        if self._frames is None:
            self._frames = frames_iter(self._sock, tty=False)

        for stream_id, payload in self._frames:
            if stream_id != STDOUT:
                continue
            self._buffer.extend(payload)
            nl = self._buffer.find(b"\n")
            if nl != -1:
                if nl + 1 > max_bytes:
                    raise SandboxOutputLimitError(
                        f"Container stdout line exceeded max_output_bytes ({max_bytes})"
                    )
                line = bytes(self._buffer[: nl + 1])
                del self._buffer[: nl + 1]
                return line
            if len(self._buffer) > max_bytes:
                raise SandboxOutputLimitError(
                    f"Container stdout exceeded max_output_bytes ({max_bytes})"
                )

        self._eof = True
        if not self._buffer:
            return b""
        tail = bytes(self._buffer)
        self._buffer.clear()
        return tail

    async def read_stdout_line(self, max_bytes: int) -> bytes:
        return await asyncio.to_thread(self._read_stdout_line_sync, max_bytes)

    def _close_sock(self) -> None:
        if self._sock is not None:
            with contextlib.suppress(Exception):
                self._sock.close()

    async def kill(self) -> None:
        self._close_sock()
        try:
            await asyncio.to_thread(self._container.kill)
        except docker.errors.NotFound:
            return
        except docker.errors.APIError as exc:
            # 409 Conflict occurs when container already exited before kill.
            if getattr(exc, "status_code", None) == 409:
                return
            raise

    async def remove(self, *, force: bool = True) -> None:
        self._close_sock()
        try:
            await asyncio.to_thread(self._container.remove, force=force)
        except docker.errors.NotFound:
            return


class DockerContainerBackend(ContainerBackend):
    """Hardened Docker container backend powered by docker-py."""

    def __init__(
        self,
        client: Any | None = None,
        *,
        network_name: str = DEFAULT_SANDBOX_NETWORK,
    ) -> None:
        self._client = client
        self._default_network_name = network_name

    def _get_client(self) -> Any:
        if self._client is None:
            self._client = docker.from_env()
        return self._client

    @staticmethod
    def build_create_kwargs(spec: ContainerSpec) -> dict[str, Any]:
        """Translate ContainerSpec into exact docker-py containers.create() kwargs."""
        _assert_hardened_spec(spec)
        return {
            "image": spec.image,
            "command": list(spec.command),
            "environment": dict(spec.environment),
            "stdin_open": spec.stdin_open,
            "tty": spec.tty,
            "user": spec.user,
            "read_only": spec.read_only,
            "cap_drop": list(spec.cap_drop),
            "security_opt": list(spec.security_opt),
            "pids_limit": spec.pids_limit,
            "mem_limit": spec.mem_limit,
            "nano_cpus": spec.nano_cpus,
            "tmpfs": dict(spec.tmpfs),
            "network": spec.network_name,
        }

    @staticmethod
    def _ensure_internal_network_sync(client: Any, network_name: str, *, internal: bool) -> None:
        if not internal:
            raise PolicyViolationError(
                "Docker network must enforce internal=True", code="unsafe_network"
            )

        existing = client.networks.list(names=[network_name])
        if existing:
            attrs = getattr(existing[0], "attrs", None)
            if isinstance(attrs, dict) and attrs.get("Internal") is False:
                raise SandboxError(
                    f"Existing Docker network {network_name!r} is not configured with internal=True"
                )
            return

        client.networks.create(
            network_name,
            driver="bridge",
            internal=True,
            check_duplicate=True,
        )

    def _start_container_sync(self, spec: ContainerSpec) -> DockerContainerHandle:
        _assert_hardened_spec(spec)
        client = self._get_client()
        self._ensure_internal_network_sync(
            client, spec.network_name, internal=spec.network_internal
        )
        create_kwargs = self.build_create_kwargs(spec)
        container = client.containers.create(**create_kwargs)
        sock = None
        try:
            sock = container.attach_socket(
                params={"stdin": 1, "stdout": 1, "stderr": 1, "stream": 1}
            )
            container.start()
        except Exception:
            if sock is not None:
                with contextlib.suppress(Exception):
                    sock.close()
            with contextlib.suppress(Exception):
                container.remove(force=True)
            raise
        return DockerContainerHandle(container, sock)

    async def start_container(self, spec: ContainerSpec) -> ContainerHandle:
        return await asyncio.to_thread(self._start_container_sync, spec)


async def _run_teardown_step(step: Callable[[], Awaitable[Any]]) -> bool:
    """Run an async teardown step to completion even if CancelledError arrives."""
    cancelled = False
    with contextlib.suppress(Exception):
        try:
            task = asyncio.ensure_future(step())
        except asyncio.CancelledError:
            return True

        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                cancelled = True

        if task.cancelled():
            cancelled = True
        else:
            task.result()
        return cancelled
    return cancelled


class SandboxRunner:
    """Orchestrates ephemeral hardened MCP containers and JSON-RPC 2.0 stdio transport."""

    def __init__(
        self,
        policy: CagePolicy,
        *,
        backend: ContainerBackend | None = None,
        audit_logger: AuditLogger | None = None,
        proxy_host: str = "host.docker.internal",
        proxy_port: int = 8080,
        proxy_tokens: Mapping[str, str] | None = None,
        egress_proxy: EgressProxyServer | None = None,
        network_name: str = DEFAULT_SANDBOX_NETWORK,
        timeout_seconds: float = 30.0,
        max_output_bytes: int = 1_048_576,
    ) -> None:
        self.policy = policy
        self.backend: ContainerBackend = backend or DockerContainerBackend(
            network_name=network_name
        )
        self.audit = audit_logger
        self._proxy_host = proxy_host
        self._proxy_port = proxy_port
        self._proxy_tokens: dict[str, str] = dict(proxy_tokens) if proxy_tokens is not None else {}
        self._egress_proxy = egress_proxy
        self._network_name = network_name
        self.default_timeout_seconds = timeout_seconds
        self.default_max_output_bytes = max_output_bytes

        for server_id in policy.servers:
            if server_id not in self._proxy_tokens:
                if egress_proxy is not None and egress_proxy.get_token(server_id):
                    tok = egress_proxy.get_token(server_id)
                    assert tok is not None
                    self._proxy_tokens[server_id] = tok
                else:
                    self._proxy_tokens[server_id] = secrets.token_urlsafe(24)

    def _resolve_proxy_url(self, server_id: str) -> str:
        if self._egress_proxy is not None:
            tok = self._egress_proxy.get_token(server_id)
            if tok:
                port = self._egress_proxy.bound_port
                return f"http://{server_id}:{tok}@{self._proxy_host}:{port}"
        token = self._proxy_tokens.setdefault(server_id, secrets.token_urlsafe(24))
        return f"http://{server_id}:{token}@{self._proxy_host}:{self._proxy_port}"

    def _log_audit(
        self,
        event_type: str,
        *,
        server_id: str,
        decision: str,
        reason: str,
        target: str | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        if self.audit is not None:
            self.audit.log_event(
                event_type,
                server_id=server_id,
                decision=decision,
                reason=reason,
                target=target,
                details=details,
            )

    def build_spec(
        self,
        server_id: str,
        *,
        argv: Sequence[str] | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ContainerSpec:
        """Validate spawn policy and return the hardened ContainerSpec for server_id."""
        profile = self.policy.servers.get(server_id)
        if profile is None:
            raise UnknownServerError(f"Unknown server_id {server_id!r}")

        try:
            return build_container_spec(
                server_id,
                profile,
                argv=argv,
                env=env,
                proxy_url=self._resolve_proxy_url(server_id),
                network_name=self._network_name,
            )
        except PolicyViolationError as exc:
            target_cmd = (
                " ".join(str(x) for x in argv)
                if isinstance(argv, Sequence) and not isinstance(argv, (str, bytes))
                else str(argv or profile.argv)
            )
            self._log_audit(
                "BLOCKED_SPAWN",
                server_id=server_id,
                decision="DENY",
                reason=str(exc),
                target=target_cmd,
                details={"code": exc.code},
            )
            raise

    async def call_jsonrpc(
        self,
        server_id: str,
        request: Mapping[str, Any],
        *,
        argv: Sequence[str] | None = None,
        env: Mapping[str, str] | None = None,
        timeout_seconds: float | None = None,
        max_output_bytes: int | None = None,
    ) -> dict[str, Any] | None:
        """Spawn an ephemeral hardened container, exchange one JSON-RPC message over stdio, and tear down."""
        spec = self.build_spec(server_id, argv=argv, env=env)
        timeout = self.default_timeout_seconds if timeout_seconds is None else timeout_seconds
        max_bytes = self.default_max_output_bytes if max_output_bytes is None else max_output_bytes

        payload_bytes = (json.dumps(dict(request), separators=(",", ":")) + "\n").encode("utf-8")
        has_id = "id" in request and request["id"] is not None
        expected_id = request.get("id")

        handle: ContainerHandle | None = None
        container_id = "uncreated"
        try:
            handle = await self.backend.start_container(spec)
            container_id = handle.id
            self._log_audit(
                "CONTAINER_START",
                server_id=server_id,
                decision="ALLOW",
                reason="container started",
                target=spec.image,
                details={"container_id": container_id, "command": spec.command},
            )

            async with asyncio.timeout(timeout):
                await handle.send_stdin(payload_bytes)
                if not has_id:
                    return None

                total_read = 0
                while True:
                    remaining_budget = max_bytes - total_read
                    if remaining_budget <= 0:
                        raise SandboxOutputLimitError(
                            f"Container stdout exceeded max_output_bytes ({max_bytes})"
                        )
                    line = await handle.read_stdout_line(remaining_budget)
                    if not line:
                        raise SandboxError(
                            "Container stdout closed before returning JSON-RPC response"
                        )

                    total_read += len(line)
                    if total_read > max_bytes:
                        raise SandboxOutputLimitError(
                            f"Container stdout exceeded max_output_bytes ({max_bytes})"
                        )

                    stripped = line.strip()
                    if not stripped:
                        continue

                    try:
                        parsed = json.loads(stripped.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        raise SandboxError(
                            f"Invalid JSON-RPC output from container: {exc}"
                        ) from exc

                    if not isinstance(parsed, dict):
                        raise SandboxError("Container JSON-RPC output must be a JSON object")

                    # Ignore JSON-RPC server notifications lacking an id while waiting for our response id.
                    if "id" not in parsed:
                        continue
                    if parsed["id"] == expected_id or parsed["id"] is None:
                        return parsed

        except TimeoutError as exc:
            self._log_audit(
                "CONTAINER_TIMEOUT",
                server_id=server_id,
                decision="DENY",
                reason=f"Container timed out after {timeout}s",
                target=spec.image,
                details={"container_id": container_id, "timeout_seconds": timeout},
            )
            raise SandboxTimeoutError(
                f"Container {container_id} timed out after {timeout}s"
            ) from exc
        except SandboxOutputLimitError as exc:
            self._log_audit(
                "CONTAINER_ERROR",
                server_id=server_id,
                decision="DENY",
                reason=str(exc),
                target=spec.image,
                details={"container_id": container_id, "max_output_bytes": max_bytes},
            )
            raise
        except Exception as exc:
            self._log_audit(
                "CONTAINER_ERROR",
                server_id=server_id,
                decision="DENY",
                reason=str(exc),
                target=spec.image,
                details={"container_id": container_id, "error_type": type(exc).__name__},
            )
            raise
        finally:
            if handle is not None:
                kill_cancelled = await _run_teardown_step(handle.kill)
                remove_cancelled = await _run_teardown_step(lambda: handle.remove(force=True))
                self._log_audit(
                    "CONTAINER_STOP",
                    server_id=server_id,
                    decision="INFO",
                    reason="container stopped and removed",
                    target=spec.image,
                    details={"container_id": container_id},
                )
                if kill_cancelled or remove_cancelled:
                    raise asyncio.CancelledError
