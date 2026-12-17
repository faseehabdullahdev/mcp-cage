"""Hardened async HTTP + HTTPS CONNECT egress proxy with anti-SSRF and IP pinning."""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import hmac
import inspect
import ipaddress
import json
import re
import secrets
import ssl
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, Self
from urllib.parse import urljoin, urlsplit

from mcp_cage.audit import AuditLogger
from mcp_cage.netguard import NetGuard, ResolverFn, SSRFBlockedError, ValidatedTarget
from mcp_cage.policy import CagePolicy, ServerProfile

ConnectorFn = Callable[..., Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]]

_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_METHOD_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_DIGITS_RE = re.compile(r"^[0-9]+$")
_HTTP_VERSIONS = frozenset({"HTTP/1.0", "HTTP/1.1"})
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_NO_BODY_STATUSES = frozenset({204, 304})
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
_PROXY_AUTH_HEADERS = frozenset(
    {
        "proxy-authorization",
        "x-mcp-cage-server",
        "x-mcp-cage-token",
    }
)

_MAX_LINE_BYTES = 16 * 1024
_MAX_HEADER_BYTES = 64 * 1024
_MAX_HEADERS = 128
_MAX_REQUEST_BODY_BYTES = 10 * 1024 * 1024
_TUNNEL_CHUNK_SIZE = 16 * 1024


class _HTTPParseError(Exception):
    """Raised when an incoming HTTP request or response violates strict HTTP/1.1 framing."""


class _ProxyAuthError(Exception):
    """Raised when proxy client authentication is missing or invalid."""

    def __init__(self, status_code: int, message: str, *, reason: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.reason = reason


class _ResponseTooLargeError(Exception):
    """Raised when an upstream response exceeds EgressPolicy.max_response_bytes."""


@dataclass(frozen=True, slots=True)
class _ParsedHTTPRequest:
    method: str
    target: str
    version: str
    headers: list[tuple[str, str]]
    content_length: int | None
    is_chunked: bool


@dataclass(frozen=True, slots=True)
class _ParsedHTTPResponseHead:
    version: str
    status_code: int
    reason_phrase: str
    headers: list[tuple[str, str]]
    content_length: int | None
    is_chunked: bool


async def _close_writer(writer: asyncio.StreamWriter | None) -> None:
    """Close an asyncio StreamWriter cleanly without raising on teardown."""
    if writer is None:
        return
    with contextlib.suppress(Exception):
        if not writer.is_closing():
            writer.close()
        await writer.wait_closed()


def _has_forbidden_ctl(value: str, *, allow_tab: bool = True) -> bool:
    """Return True if value contains null bytes, CR/LF, or disallowed control characters."""
    for ch in value:
        code = ord(ch)
        if code == 0 or ch in ("\r", "\n") or code == 0x7F:
            return True
        if code < 0x20 and not (allow_tab and ch == "\t"):
            return True
    return False


async def _read_raw_line(
    reader: asyncio.StreamReader, max_bytes: int = _MAX_LINE_BYTES
) -> bytes | None:
    """Read one CRLF-terminated line efficiently via readuntil, validating strict CRLF."""
    try:
        raw = await reader.readuntil(b"\n")
    except asyncio.IncompleteReadError as exc:
        if not exc.partial:
            return None
        raise _HTTPParseError("Unexpected EOF while reading HTTP line") from exc
    except asyncio.LimitOverrunError as exc:
        raise _HTTPParseError("HTTP line exceeds stream buffer limit") from exc

    if len(raw) > max_bytes:
        raise _HTTPParseError("HTTP line exceeds maximum length")
    if len(raw) < 2 or not raw.endswith(b"\r\n"):
        raise _HTTPParseError("Bare LF without CR is forbidden in HTTP/1.1")
    line = raw[:-2]
    if b"\r" in line or b"\x00" in line:
        raise _HTTPParseError("Bare CR or null byte is forbidden in HTTP line")
    return line


def _parse_header_lines(raw_lines: list[bytes]) -> list[tuple[str, str]]:
    """Parse raw HTTP header lines with strict RFC 9112 anti-smuggling checks."""
    if len(raw_lines) > _MAX_HEADERS:
        raise _HTTPParseError("Too many HTTP headers")

    headers: list[tuple[str, str]] = []
    for raw in raw_lines:
        try:
            text = raw.decode("latin-1")
        except UnicodeDecodeError as exc:
            raise _HTTPParseError("Header encoding error") from exc

        if text.startswith((" ", "\t")):
            raise _HTTPParseError("Obsolete header line folding is forbidden")
        if ":" not in text:
            raise _HTTPParseError("Malformed HTTP header missing colon")

        name, raw_value = text.split(":", 1)
        if not name or not _HEADER_NAME_RE.match(name):
            raise _HTTPParseError(f"Invalid HTTP header name {name!r}")

        value = raw_value.strip(" \t")
        if _has_forbidden_ctl(value, allow_tab=True):
            raise _HTTPParseError(f"Header {name!r} contains forbidden control characters")

        headers.append((name, value))
    return headers


def _validate_request_framing(
    method: str, headers: list[tuple[str, str]]
) -> tuple[int | None, bool]:
    """Enforce strict Content-Length / Transfer-Encoding / Host smuggling rules."""
    content_lengths: list[int] = []
    transfer_encodings: list[str] = []
    host_headers: list[str] = []

    for name, value in headers:
        lname = name.lower()
        if lname == "content-length":
            if not _DIGITS_RE.match(value):
                raise _HTTPParseError("Malformed non-numeric Content-Length header")
            content_lengths.append(int(value))
        elif lname == "transfer-encoding":
            transfer_encodings.append(value.lower())
        elif lname == "host":
            host_headers.append(value)

    if len(host_headers) > 1:
        raise _HTTPParseError("Multiple Host headers are forbidden")
    if host_headers and not host_headers[0].strip():
        raise _HTTPParseError("Empty Host header is forbidden")

    if transfer_encodings and content_lengths:
        raise _HTTPParseError("Both Transfer-Encoding and Content-Length present")

    if len(set(content_lengths)) > 1:
        raise _HTTPParseError("Conflicting duplicate Content-Length headers")

    if len(content_lengths) > 1:
        raise _HTTPParseError("Duplicate Content-Length headers are forbidden")

    if len(transfer_encodings) > 1:
        raise _HTTPParseError("Duplicate Transfer-Encoding headers are forbidden")

    is_chunked = False
    if transfer_encodings:
        if transfer_encodings[0] != "chunked":
            raise _HTTPParseError("Unsupported or obfuscated Transfer-Encoding header")
        is_chunked = True

    content_length = content_lengths[0] if content_lengths else None

    if method == "CONNECT" and (content_length is not None or is_chunked):
        raise _HTTPParseError("CONNECT requests must not contain a message body")

    return content_length, is_chunked


async def _parse_http_request(reader: asyncio.StreamReader) -> _ParsedHTTPRequest | None:
    """Read and strictly validate an HTTP/1.x request head from the client stream."""
    request_line_bytes = await _read_raw_line(reader)
    if request_line_bytes is None:
        return None

    try:
        request_line = request_line_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise _HTTPParseError("Non-ASCII request line") from exc

    if _has_forbidden_ctl(request_line, allow_tab=False):
        raise _HTTPParseError("Control characters in request line")

    parts = request_line.split(" ")
    if len(parts) != 3:
        raise _HTTPParseError("Malformed HTTP request line")

    method, target, version = parts
    if not method or not _METHOD_RE.match(method):
        raise _HTTPParseError("Invalid HTTP method")
    if not target or any(ch.isspace() for ch in target):
        raise _HTTPParseError("Invalid HTTP request target")
    if version not in _HTTP_VERSIONS:
        raise _HTTPParseError(f"Unsupported HTTP version {version!r}")

    raw_header_lines: list[bytes] = []
    total_bytes = len(request_line_bytes) + 2
    while True:
        line = await _read_raw_line(reader)
        if line is None:
            raise _HTTPParseError("Unexpected EOF inside HTTP headers")
        total_bytes += len(line) + 2
        if total_bytes > _MAX_HEADER_BYTES:
            raise _HTTPParseError("HTTP header block exceeds maximum size")
        if line == b"":
            break
        raw_header_lines.append(line)

    headers = _parse_header_lines(raw_header_lines)
    content_length, is_chunked = _validate_request_framing(method, headers)
    return _ParsedHTTPRequest(
        method=method,
        target=target,
        version=version,
        headers=headers,
        content_length=content_length,
        is_chunked=is_chunked,
    )


async def _parse_http_response_head(reader: asyncio.StreamReader) -> _ParsedHTTPResponseHead:
    """Read and parse an upstream HTTP/1.x response status line and headers."""
    status_line_bytes = await _read_raw_line(reader)
    if status_line_bytes is None:
        raise _HTTPParseError("Upstream closed connection before sending HTTP status line")

    try:
        status_line = status_line_bytes.decode("latin-1")
    except UnicodeDecodeError as exc:
        raise _HTTPParseError("Invalid upstream status line encoding") from exc

    parts = status_line.split(" ", 2)
    if len(parts) < 2 or parts[0] not in _HTTP_VERSIONS or not parts[1].isdigit():
        raise _HTTPParseError(f"Malformed upstream status line {status_line!r}")

    version = parts[0]
    status_code = int(parts[1])
    if not (100 <= status_code <= 599):
        raise _HTTPParseError(f"Invalid HTTP status code {status_code}")
    reason_phrase = parts[2] if len(parts) == 3 else ""

    raw_header_lines: list[bytes] = []
    total_bytes = len(status_line_bytes) + 2
    while True:
        line = await _read_raw_line(reader)
        if line is None:
            raise _HTTPParseError("Upstream closed connection inside response headers")
        total_bytes += len(line) + 2
        if total_bytes > _MAX_HEADER_BYTES:
            raise _HTTPParseError("Upstream header block exceeds maximum size")
        if line == b"":
            break
        raw_header_lines.append(line)

    headers = _parse_header_lines(raw_header_lines)
    content_lengths: list[int] = []
    transfer_encodings: list[str] = []
    for name, value in headers:
        lname = name.lower()
        if lname == "content-length":
            if not _DIGITS_RE.match(value):
                raise _HTTPParseError("Malformed upstream Content-Length header")
            content_lengths.append(int(value))
        elif lname == "transfer-encoding":
            transfer_encodings.append(value.lower())

    if transfer_encodings and content_lengths:
        raise _HTTPParseError("Upstream sent both Transfer-Encoding and Content-Length")
    if len(set(content_lengths)) > 1:
        raise _HTTPParseError("Upstream sent conflicting Content-Length headers")

    is_chunked = False
    if transfer_encodings:
        if any(te != "chunked" for te in transfer_encodings):
            raise _HTTPParseError("Unsupported upstream Transfer-Encoding")
        is_chunked = True

    content_length = content_lengths[0] if content_lengths else None
    return _ParsedHTTPResponseHead(
        version=version,
        status_code=status_code,
        reason_phrase=reason_phrase,
        headers=headers,
        content_length=content_length,
        is_chunked=is_chunked,
    )


async def _read_exact_with_limit(
    reader: asyncio.StreamReader,
    length: int,
    max_bytes: int,
    *,
    is_response: bool,
) -> bytes:
    """Read an exact Content-Length body while enforcing byte limits."""
    if length > max_bytes:
        if is_response:
            raise _ResponseTooLargeError(
                f"Content-Length {length} exceeds max_response_bytes {max_bytes}"
            )
        raise _HTTPParseError(f"Request Content-Length {length} exceeds limit {max_bytes}")

    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        piece = await reader.read(min(remaining, _TUNNEL_CHUNK_SIZE))
        if not piece:
            raise _HTTPParseError("Unexpected EOF while reading fixed-length HTTP body")
        chunks.append(piece)
        remaining -= len(piece)
    return b"".join(chunks)


async def _read_chunked_with_limit(
    reader: asyncio.StreamReader,
    max_bytes: int,
    *,
    is_response: bool,
) -> bytes:
    """Read an HTTP/1.1 chunked body while enforcing byte limits."""
    chunks: list[bytes] = []
    total = 0

    while True:
        size_line = await _read_raw_line(reader)
        if size_line is None:
            raise _HTTPParseError("Unexpected EOF in chunked body")
        size_token = size_line.split(b";", 1)[0].strip()
        if not size_token:
            raise _HTTPParseError("Missing chunk size")
        try:
            chunk_size = int(size_token.decode("ascii"), 16)
        except (UnicodeDecodeError, ValueError) as exc:
            raise _HTTPParseError("Invalid chunk size") from exc
        if chunk_size < 0:
            raise _HTTPParseError("Negative chunk size")

        if chunk_size == 0:
            # Consume optional trailer headers until final empty CRLF line.
            while True:
                trailer = await _read_raw_line(reader)
                if trailer is None:
                    raise _HTTPParseError("Unexpected EOF in chunked trailers")
                if trailer == b"":
                    break
            break

        if total + chunk_size > max_bytes:
            if is_response:
                raise _ResponseTooLargeError(
                    f"Chunked response size exceeds max_response_bytes {max_bytes}"
                )
            raise _HTTPParseError(f"Chunked request size exceeds limit {max_bytes}")

        try:
            data = await reader.readexactly(chunk_size)
            crlf = await reader.readexactly(2)
        except asyncio.IncompleteReadError as exc:
            raise _HTTPParseError("Incomplete chunk payload") from exc

        if crlf != b"\r\n":
            raise _HTTPParseError("Missing CRLF after chunk payload")
        chunks.append(data)
        total += chunk_size

    return b"".join(chunks)


async def _read_eof_with_limit(reader: asyncio.StreamReader, max_bytes: int) -> bytes:
    """Read close-delimited upstream response body up to max_bytes."""
    chunks: list[bytes] = []
    total = 0
    while True:
        piece = await reader.read(_TUNNEL_CHUNK_SIZE)
        if not piece:
            break
        total += len(piece)
        if total > max_bytes:
            raise _ResponseTooLargeError(f"Response size exceeds max_response_bytes {max_bytes}")
        chunks.append(piece)
    return b"".join(chunks)


def _strip_hop_by_hop_headers(
    headers: list[tuple[str, str]],
    *,
    preserve_content_length: bool = True,
) -> list[tuple[str, str]]:
    """Strip proxy auth and RFC 9110 hop-by-hop headers (plus Connection-nominated headers)."""
    nominated: set[str] = set()
    for name, value in headers:
        if name.lower() == "connection":
            for token in value.split(","):
                cleaned = token.strip().lower()
                if cleaned:
                    nominated.add(cleaned)

    blocked = _HOP_BY_HOP_HEADERS | _PROXY_AUTH_HEADERS | nominated
    filtered: list[tuple[str, str]] = []
    for name, value in headers:
        lname = name.lower()
        if lname in blocked or lname.startswith("x-mcp-cage-"):
            continue
        if not preserve_content_length and lname == "content-length":
            continue
        filtered.append((name, value))
    return filtered


def _parse_port_str(port_str: str, *, context: str) -> int:
    """Validate and parse a decimal TCP port string in [1, 65535]."""
    if not port_str or not _DIGITS_RE.match(port_str):
        raise _HTTPParseError(f"Invalid port in {context}")
    port = int(port_str)
    if not (1 <= port <= 65535):
        raise _HTTPParseError(f"{context} port out of range")
    return port


def _parse_connect_authority(target: str) -> tuple[str, int]:
    """Parse strict host:port authority-form target for CONNECT requests."""
    if any(ch in target for ch in ("/", "?", "#", "@", "\\")):
        raise _HTTPParseError("Invalid CONNECT target authority")

    if target.startswith("["):
        end_bracket = target.find("]")
        if end_bracket == -1 or end_bracket + 1 >= len(target) or target[end_bracket + 1] != ":":
            raise _HTTPParseError("Malformed IPv6 CONNECT authority")
        host_inner = target[1:end_bracket]
        if not host_inner or any(ch.isspace() for ch in host_inner):
            raise _HTTPParseError("Empty or invalid IPv6 host in CONNECT authority")
        try:
            ipaddress.IPv6Address(host_inner)
        except ValueError as exc:
            raise _HTTPParseError("Invalid IPv6 literal in CONNECT authority") from exc
        host = target[: end_bracket + 1]
        port_str = target[end_bracket + 2 :]
    else:
        if "]" in target:
            raise _HTTPParseError("Malformed CONNECT authority")
        if ":" not in target:
            raise _HTTPParseError("CONNECT authority must include :port")
        host, port_str = target.rsplit(":", 1)
        if ":" in host:
            raise _HTTPParseError("Extra colons in non-bracketed CONNECT authority")

    if not host:
        raise _HTTPParseError("Invalid host or port in CONNECT authority")
    port = _parse_port_str(port_str, context="CONNECT authority")
    return host, port


def _extract_host_and_port(host_header: str) -> tuple[str, int | None]:
    """Extract normalized hostname (without IPv6 brackets) and optional port from a Host header."""
    raw = host_header.strip()
    if not raw:
        raise _HTTPParseError("Empty Host header")

    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            raise _HTTPParseError("Malformed IPv6 Host header")
        host_inner = raw[1:end]
        if not host_inner or any(ch.isspace() for ch in host_inner):
            raise _HTTPParseError("Empty or invalid IPv6 host in Host header")
        try:
            ipaddress.IPv6Address(host_inner)
        except ValueError as exc:
            raise _HTTPParseError("Invalid IPv6 literal in Host header") from exc
        rest = raw[end + 1 :]
        if not rest:
            return host_inner.lower(), None
        if not rest.startswith(":"):
            raise _HTTPParseError("Invalid trailing characters in IPv6 Host header")
        port = _parse_port_str(rest[1:], context="Host header")
        return host_inner.lower(), port

    if "]" in raw:
        raise _HTTPParseError("Malformed Host header")

    colon_count = raw.count(":")
    if colon_count > 1:
        raise _HTTPParseError("Extra colons in non-bracketed Host header")

    if colon_count == 1:
        host_part, port_str = raw.split(":", 1)
        host = host_part.rstrip(".").lower()
        if not host or any(ch.isspace() for ch in host):
            raise _HTTPParseError("Empty or invalid host in Host header")
        port = _parse_port_str(port_str, context="Host header")
        return host, port

    host = raw.rstrip(".").lower()
    if not host or any(ch.isspace() for ch in host):
        raise _HTTPParseError("Empty or invalid host in Host header")
    return host, None


def _normalize_policy_servers(
    policy: CagePolicy | Mapping[str, ServerProfile] | None,
) -> dict[str, ServerProfile]:
    """Convert CagePolicy or mapping into a mutable server profile registry."""
    if policy is None:
        return {}
    if isinstance(policy, CagePolicy):
        return dict(policy.servers)
    if isinstance(policy, Mapping):
        return dict(policy)
    raise TypeError(f"Expected CagePolicy or mapping of ServerProfile, got {type(policy).__name__}")


class EgressProxyServer:
    """Async HTTP + HTTPS CONNECT egress proxy enforcing NetGuard SSRF and IP pinning."""

    def __init__(
        self,
        policy: CagePolicy | Mapping[str, ServerProfile] | None = None,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        server_tokens: Mapping[str, str] | None = None,
        audit_logger: AuditLogger | None = None,
        netguard: NetGuard | None = None,
        resolver: ResolverFn | None = None,
        connect_timeout: float = 10.0,
        request_timeout: float = 30.0,
        connector: ConnectorFn | None = None,
    ) -> None:
        self._host = host
        self._port = port
        self._profiles: dict[str, ServerProfile] = _normalize_policy_servers(policy)
        self._tokens: dict[str, str] = {}
        provided_tokens = dict(server_tokens) if server_tokens is not None else {}

        for server_id in self._profiles:
            tok = provided_tokens.get(server_id)
            if tok is not None:
                self._tokens[server_id] = tok
            elif server_tokens is None:
                self._tokens[server_id] = secrets.token_urlsafe(24)

        for server_id, tok in provided_tokens.items():
            if server_id in self._profiles:
                self._tokens[server_id] = tok

        self._audit = audit_logger
        self._netguard = netguard if netguard is not None else NetGuard(resolver=resolver)
        self._connect_timeout = connect_timeout
        self._request_timeout = request_timeout
        self._connector = connector

        self._server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task[Any]] = set()
        self._bound_port: int | None = None

    @property
    def host(self) -> str:
        """Configured bind host."""
        return self._host

    @property
    def bound_port(self) -> int:
        """Actual listening TCP port (resolves ephemeral port=0 after start())."""
        if self._bound_port is not None:
            return self._bound_port
        return self._port

    @property
    def server_tokens(self) -> dict[str, str]:
        """Return a shallow copy of registered server proxy tokens."""
        return dict(self._tokens)

    def get_token(self, server_id: str) -> str | None:
        """Return the proxy authentication token for a registered server_id."""
        return self._tokens.get(server_id)

    def register_server(
        self,
        server_id: str,
        profile: ServerProfile,
        *,
        token: str | None = None,
    ) -> str:
        """Register or update a server profile and return its proxy token."""
        assigned = token if token is not None else secrets.token_urlsafe(24)
        self._profiles[server_id] = profile
        self._tokens[server_id] = assigned
        return assigned

    def proxy_url_for(self, server_id: str, *, connect_host: str | None = None) -> str:
        """Build an authenticated HTTP_PROXY/HTTPS_PROXY URL for a registered server."""
        if server_id not in self._profiles:
            raise KeyError(f"Unknown server_id {server_id!r}")
        token = self._tokens.get(server_id)
        if not token:
            raise ValueError(f"No proxy token registered for server_id {server_id!r}")
        host = connect_host or ("127.0.0.1" if self._host == "0.0.0.0" else self._host)
        return f"http://{server_id}:{token}@{host}:{self.bound_port}"

    async def start(self) -> None:
        """Bind and start the async proxy server."""
        if self._server is not None:
            return
        self._server = await asyncio.start_server(
            self._accept_client,
            host=self._host,
            port=self._port,
        )
        sockets = self._server.sockets
        if sockets:
            self._bound_port = int(sockets[0].getsockname()[1])

    async def stop(self) -> None:
        """Gracefully stop the server and cancel all active client connection tasks."""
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
        self._bound_port = None

    async def __aenter__(self) -> Self:
        await self.start()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.stop()

    def _accept_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        """Spawn and track a handler task for each accepted TCP client."""
        task = asyncio.create_task(self._handle_client(reader, writer))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _log_audit(
        self,
        event_type: str,
        *,
        server_id: str | None,
        decision: str,
        reason: str,
        target: str | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        if self._audit is not None:
            self._audit.log_event(
                event_type,
                server_id=server_id,
                decision=decision,
                reason=reason,
                target=target,
                details=details,
            )

    def _authenticate(self, headers: list[tuple[str, str]]) -> tuple[str, ServerProfile]:
        """Authenticate Proxy-Authorization (Basic) or X-MCP-Cage-Server + token headers."""
        proxy_auth_vals = [v for k, v in headers if k.lower() == "proxy-authorization"]
        header_servers = [v for k, v in headers if k.lower() == "x-mcp-cage-server"]
        header_tokens = [v for k, v in headers if k.lower() == "x-mcp-cage-token"]

        if len(proxy_auth_vals) > 1 or len(header_servers) > 1 or len(header_tokens) > 1:
            raise _ProxyAuthError(
                407, "Duplicate proxy authentication headers", reason="duplicate_auth_headers"
            )

        basic_server: str | None = None
        basic_token: str | None = None
        bearer_token: str | None = None

        if proxy_auth_vals:
            raw_auth = proxy_auth_vals[0].strip()
            scheme, _, credential = raw_auth.partition(" ")
            scheme_lower = scheme.lower()
            credential = credential.strip()
            if scheme_lower == "basic" and credential:
                try:
                    decoded = base64.b64decode(credential.encode("ascii"), validate=True).decode(
                        "utf-8"
                    )
                except (binascii.Error, UnicodeDecodeError, ValueError) as exc:
                    raise _ProxyAuthError(
                        407,
                        "Malformed Proxy-Authorization Basic credentials",
                        reason="malformed_basic_auth",
                    ) from exc
                if ":" not in decoded:
                    raise _ProxyAuthError(
                        407,
                        "Proxy-Authorization Basic credentials must contain server_id:token",
                        reason="missing_colon_in_basic_auth",
                    )
                basic_server, _, basic_token = decoded.partition(":")
            elif scheme_lower == "bearer" and credential:
                bearer_token = credential
            else:
                raise _ProxyAuthError(
                    407,
                    "Unsupported Proxy-Authorization scheme",
                    reason="unsupported_auth_scheme",
                )

        if header_servers:
            server_id = header_servers[0].strip()
            token = header_tokens[0].strip() if header_tokens else bearer_token
            if basic_server is not None and basic_server != server_id:
                raise _ProxyAuthError(
                    403,
                    "Mismatched X-MCP-Cage-Server and Proxy-Authorization server_id",
                    reason="server_id_mismatch",
                )
            if token is None and basic_token is not None:
                token = basic_token
        elif basic_server is not None:
            server_id = basic_server
            token = header_tokens[0].strip() if header_tokens else basic_token
        else:
            raise _ProxyAuthError(
                407,
                "Missing Proxy-Authorization credentials",
                reason="missing_credentials",
            )

        if not server_id or not token:
            raise _ProxyAuthError(407, "Empty proxy credentials", reason="empty_credentials")

        profile = self._profiles.get(server_id)
        expected_token = self._tokens.get(server_id)
        if profile is None or not expected_token or not hmac.compare_digest(token, expected_token):
            raise _ProxyAuthError(
                403 if header_servers else 407,
                f"Invalid proxy credentials for server {server_id!r}",
                reason="invalid_credentials",
            )

        return server_id, profile

    async def _open_upstream(
        self,
        target: ValidatedTarget,
        *,
        use_tls: bool = False,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Connect directly to target.pinned_ip without re-resolving DNS."""
        if self._connector is not None:
            sig = inspect.signature(self._connector)
            params = list(sig.parameters.values())
            accepts_kwargs = any(p.kind == p.VAR_KEYWORD for p in params)
            if accepts_kwargs or "use_tls" in sig.parameters:
                return await asyncio.wait_for(
                    self._connector(
                        target.pinned_ip,
                        target.port,
                        use_tls=use_tls,
                        server_hostname=target.hostname if use_tls else None,
                    ),
                    timeout=self._connect_timeout,
                )
            return await asyncio.wait_for(
                self._connector(target.pinned_ip, target.port),
                timeout=self._connect_timeout,
            )

        ssl_ctx = ssl.create_default_context() if use_tls else None
        return await asyncio.wait_for(
            asyncio.open_connection(
                target.pinned_ip,
                target.port,
                ssl=ssl_ctx,
                server_hostname=target.hostname if use_tls else None,
            ),
            timeout=self._connect_timeout,
        )

    async def _send_error(
        self,
        writer: asyncio.StreamWriter,
        status_code: int,
        reason_phrase: str,
        message: str,
        *,
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        """Send an HTTP error response with Connection: close."""
        payload = json.dumps({"error": message, "status": status_code}).encode("utf-8")
        lines = [
            f"HTTP/1.1 {status_code} {reason_phrase}",
            "Content-Type: application/json",
            f"Content-Length: {len(payload)}",
            "Connection: close",
        ]
        if extra_headers:
            for k, v in extra_headers.items():
                lines.append(f"{k}: {v}")
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
        with contextlib.suppress(Exception):
            writer.write(head + payload)
            await writer.drain()

    async def _handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        """Process a single proxy request or CONNECT tunnel and clean up sockets."""
        upstream_writer: asyncio.StreamWriter | None = None
        server_id: str | None = None
        try:
            try:
                req = await asyncio.wait_for(
                    _parse_http_request(client_reader),
                    timeout=self._request_timeout,
                )
            except _HTTPParseError as exc:
                self._log_audit(
                    "EGRESS_PARSE",
                    server_id=None,
                    decision="DENY",
                    reason=str(exc),
                )
                await self._send_error(client_writer, 400, "Bad Request", str(exc))
                return
            except TimeoutError:
                await self._send_error(client_writer, 408, "Request Timeout", "Request timed out")
                return

            if req is None:
                return

            try:
                server_id, profile = self._authenticate(req.headers)
            except _ProxyAuthError as exc:
                self._log_audit(
                    "EGRESS_AUTH",
                    server_id=None,
                    decision="DENY",
                    reason=exc.reason,
                    target=req.target,
                )
                extra = (
                    {"Proxy-Authenticate": 'Basic realm="mcp-cage"'}
                    if exc.status_code == 407
                    else None
                )
                phrase = "Proxy Authentication Required" if exc.status_code == 407 else "Forbidden"
                await self._send_error(
                    client_writer, exc.status_code, phrase, str(exc), extra_headers=extra
                )
                return

            if req.method == "CONNECT":
                upstream_writer = await self._handle_connect(
                    req, server_id, profile, client_reader, client_writer
                )
            else:
                upstream_writer = await self._handle_http(
                    req, server_id, profile, client_reader, client_writer
                )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001  # pragma: no cover - defensive fallback
            self._log_audit(
                "EGRESS_ERROR",
                server_id=server_id,
                decision="DENY",
                reason=str(exc),
            )
            await self._send_error(client_writer, 502, "Bad Gateway", "Internal proxy error")
        finally:
            await _close_writer(upstream_writer)
            await _close_writer(client_writer)

    async def _handle_connect(
        self,
        req: _ParsedHTTPRequest,
        server_id: str,
        profile: ServerProfile,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> asyncio.StreamWriter | None:
        """Handle HTTPS CONNECT tunnel after NetGuard validation and IP pinning."""
        try:
            host, port = _parse_connect_authority(req.target)
        except _HTTPParseError as exc:
            self._log_audit(
                "EGRESS_CONNECT",
                server_id=server_id,
                decision="DENY",
                reason=str(exc),
                target=req.target,
            )
            await self._send_error(client_writer, 400, "Bad Request", str(exc))
            return None

        host_headers = [v for k, v in req.headers if k.lower() == "host"]
        if host_headers:
            try:
                host_only, host_port = _extract_host_and_port(host_headers[0])
            except _HTTPParseError as exc:
                self._log_audit(
                    "EGRESS_PARSE",
                    server_id=server_id,
                    decision="DENY",
                    reason=str(exc),
                    target=req.target,
                )
                await self._send_error(client_writer, 400, "Bad Request", str(exc))
                return None

            connect_host = host[1:-1] if host.startswith("[") and host.endswith("]") else host
            connect_host = connect_host.rstrip(".").lower()
            if host_only != connect_host or (host_port is not None and host_port != port):
                self._log_audit(
                    "EGRESS_PARSE",
                    server_id=server_id,
                    decision="DENY",
                    reason="Host header mismatch against CONNECT target",
                    target=req.target,
                )
                await self._send_error(
                    client_writer,
                    400,
                    "Bad Request",
                    "Host header does not match CONNECT authority",
                )
                return None

        synthetic_url = f"https://{host}:{port}/"
        try:
            validated = self._netguard.validate_url(synthetic_url, profile)
        except SSRFBlockedError as exc:
            self._log_audit(
                "EGRESS_CONNECT",
                server_id=server_id,
                decision="DENY",
                reason=str(exc),
                target=req.target,
                details={"code": exc.code, "method": "CONNECT"},
            )
            await self._send_error(client_writer, 403, "Forbidden", f"Blocked by NetGuard: {exc}")
            return None

        try:
            upstream_reader, upstream_writer = await self._open_upstream(validated, use_tls=False)
        except (OSError, TimeoutError, ssl.SSLError, RuntimeError) as exc:
            self._log_audit(
                "EGRESS_CONNECT",
                server_id=server_id,
                decision="DENY",
                reason=f"Upstream connect failed: {exc}",
                target=req.target,
                details={"pinned_ip": validated.pinned_ip, "port": validated.port},
            )
            await self._send_error(
                client_writer, 502, "Bad Gateway", f"Upstream connection failed: {exc}"
            )
            return None

        self._log_audit(
            "EGRESS_CONNECT",
            server_id=server_id,
            decision="ALLOW",
            reason="allowed",
            target=req.target,
            details={"pinned_ip": validated.pinned_ip, "port": validated.port},
        )
        client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await client_writer.drain()

        await self._relay_tunnel(
            client_reader=client_reader,
            client_writer=client_writer,
            upstream_reader=upstream_reader,
            upstream_writer=upstream_writer,
            max_response_bytes=profile.egress.max_response_bytes,
        )
        return upstream_writer

    async def _relay_tunnel(
        self,
        *,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
        max_response_bytes: int,
    ) -> None:
        """Pump bidirectional CONNECT tunnel traffic and terminate cleanly when either side closes."""

        async def pump(
            src: asyncio.StreamReader,
            dst: asyncio.StreamWriter,
            *,
            byte_limit: int | None = None,
        ) -> None:
            total = 0
            while True:
                data = await src.read(_TUNNEL_CHUNK_SIZE)
                if not data:
                    break
                if byte_limit is not None:
                    total += len(data)
                    if total > byte_limit:
                        break
                dst.write(data)
                await dst.drain()

        t_up = asyncio.create_task(pump(client_reader, upstream_writer))
        t_down = asyncio.create_task(
            pump(upstream_reader, client_writer, byte_limit=max_response_bytes)
        )
        done, pending = await asyncio.wait(
            {t_up, t_down},
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, *done, return_exceptions=True)

    async def _handle_http(
        self,
        req: _ParsedHTTPRequest,
        server_id: str,
        profile: ServerProfile,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> asyncio.StreamWriter | None:
        """Handle forward HTTP request with NetGuard validation, IP pinning, and redirect guard."""
        host_headers = [v for k, v in req.headers if k.lower() == "host"]
        raw_host_header = host_headers[0] if host_headers else None

        parsed_host_header: tuple[str, int | None] | None = None
        if raw_host_header is not None:
            try:
                parsed_host_header = _extract_host_and_port(raw_host_header)
            except _HTTPParseError as exc:
                self._log_audit(
                    "EGRESS_PARSE",
                    server_id=server_id,
                    decision="DENY",
                    reason=str(exc),
                    target=req.target,
                )
                await self._send_error(client_writer, 400, "Bad Request", str(exc))
                return None

        if req.target.startswith("/"):
            if raw_host_header is None:
                self._log_audit(
                    "EGRESS_PARSE",
                    server_id=server_id,
                    decision="DENY",
                    reason="Origin-form request missing Host header",
                    target=req.target,
                )
                await self._send_error(
                    client_writer,
                    400,
                    "Bad Request",
                    "Origin-form request missing Host header",
                )
                return None
            target_url = f"http://{raw_host_header}{req.target}"
        else:
            target_url = req.target

        try:
            validated = self._netguard.validate_url(target_url, profile)
        except SSRFBlockedError as exc:
            self._log_audit(
                "EGRESS",
                server_id=server_id,
                decision="DENY",
                reason=str(exc),
                target=target_url,
                details={"code": exc.code, "method": req.method},
            )
            await self._send_error(client_writer, 403, "Forbidden", f"Blocked by NetGuard: {exc}")
            return None

        if parsed_host_header is not None:
            host_only, host_port = parsed_host_header
            if host_only != validated.hostname or (
                host_port is not None and host_port != validated.port
            ):
                self._log_audit(
                    "EGRESS_PARSE",
                    server_id=server_id,
                    decision="DENY",
                    reason="Host header mismatch against request URL",
                    target=target_url,
                )
                await self._send_error(
                    client_writer,
                    400,
                    "Bad Request",
                    "Host header does not match request URL",
                )
                return None

        try:
            if req.is_chunked:
                req_body = await _read_chunked_with_limit(
                    client_reader,
                    _MAX_REQUEST_BODY_BYTES,
                    is_response=False,
                )
            elif req.content_length is not None and req.content_length > 0:
                req_body = await _read_exact_with_limit(
                    client_reader,
                    req.content_length,
                    _MAX_REQUEST_BODY_BYTES,
                    is_response=False,
                )
            else:
                req_body = b""
        except _HTTPParseError as exc:
            self._log_audit(
                "EGRESS_PARSE",
                server_id=server_id,
                decision="DENY",
                reason=str(exc),
                target=validated.url,
            )
            await self._send_error(client_writer, 400, "Bad Request", str(exc))
            return None

        try:
            upstream_reader, upstream_writer = await self._open_upstream(
                validated,
                use_tls=(validated.scheme == "https"),
            )
        except (OSError, TimeoutError, ssl.SSLError, RuntimeError) as exc:
            self._log_audit(
                "EGRESS",
                server_id=server_id,
                decision="DENY",
                reason=f"Upstream connect failed: {exc}",
                target=validated.url,
                details={"pinned_ip": validated.pinned_ip, "port": validated.port},
            )
            await self._send_error(
                client_writer, 502, "Bad Gateway", f"Upstream connection failed: {exc}"
            )
            return None

        # Build outbound request with canonical Host header and strip auth/hop-by-hop/client Host headers.
        clean_headers = [
            (k, v)
            for k, v in _strip_hop_by_hop_headers(req.headers, preserve_content_length=False)
            if k.lower() != "host"
        ]
        default_port = 80 if validated.scheme == "http" else 443
        host_label = f"[{validated.hostname}]" if ":" in validated.hostname else validated.hostname
        host_val = (
            host_label if validated.port == default_port else f"{host_label}:{validated.port}"
        )
        clean_headers.insert(0, ("Host", host_val))

        if req_body or req.content_length == 0 or req.is_chunked:
            clean_headers.append(("Content-Length", str(len(req_body))))
        clean_headers.append(("Connection", "close"))

        header_lines = [f"{req.method} {validated.path} HTTP/1.1"]
        header_lines.extend(f"{k}: {v}" for k, v in clean_headers)
        outbound_head = ("\r\n".join(header_lines) + "\r\n\r\n").encode("latin-1")

        try:
            upstream_writer.write(outbound_head + req_body)
            await upstream_writer.drain()

            resp_head = await asyncio.wait_for(
                _parse_http_response_head(upstream_reader),
                timeout=self._request_timeout,
            )
        except (_HTTPParseError, TimeoutError, OSError) as exc:
            self._log_audit(
                "EGRESS",
                server_id=server_id,
                decision="DENY",
                reason=f"Upstream response error: {exc}",
                target=validated.url,
            )
            await self._send_error(
                client_writer, 502, "Bad Gateway", f"Upstream response error: {exc}"
            )
            return upstream_writer

        # Redirect-to-private-IP / disallowed domain / disallowed scheme defense
        if resp_head.status_code in _REDIRECT_STATUSES:
            locations = [v for k, v in resp_head.headers if k.lower() == "location"]
            if len(locations) > 1:
                self._log_audit(
                    "EGRESS_REDIRECT",
                    server_id=server_id,
                    decision="DENY",
                    reason="Multiple Location headers in redirect response",
                    target=validated.url,
                    details={"status": resp_head.status_code},
                )
                await self._send_error(
                    client_writer, 403, "Forbidden", "Ambiguous redirect blocked"
                )
                return upstream_writer

            if locations:
                raw_location = locations[0]
                if not raw_location:
                    self._log_audit(
                        "EGRESS_REDIRECT",
                        server_id=server_id,
                        decision="DENY",
                        reason="Empty Location header in redirect response",
                        target=validated.url,
                        details={"status": resp_head.status_code},
                    )
                    await self._send_error(
                        client_writer, 403, "Forbidden", "Empty redirect target blocked"
                    )
                    return upstream_writer

                # Strip fragment before validation; NetGuard forbids whitespace/control chars/credentials.
                resolved_target = urljoin(validated.url, raw_location)
                # Ensure urlsplit doesn't mask a bad redirect with a fragment or scheme trick.
                split_redirect = urlsplit(resolved_target)
                check_url = (
                    resolved_target.split("#", 1)[0]
                    if split_redirect.scheme in ("http", "https")
                    else resolved_target
                )
                try:
                    self._netguard.validate_url(check_url, profile)
                except SSRFBlockedError as exc:
                    self._log_audit(
                        "EGRESS_REDIRECT",
                        server_id=server_id,
                        decision="DENY",
                        reason=str(exc),
                        target=check_url,
                        details={
                            "code": exc.code,
                            "redirect_from": validated.url,
                            "status": resp_head.status_code,
                            "location": raw_location,
                        },
                    )
                    await self._send_error(
                        client_writer,
                        403,
                        "Forbidden",
                        f"Redirect target blocked by NetGuard: {exc}",
                    )
                    return upstream_writer

        max_resp = profile.egress.max_response_bytes
        try:
            if (
                req.method == "HEAD"
                or resp_head.status_code in _NO_BODY_STATUSES
                or (100 <= resp_head.status_code < 200)
            ):
                resp_body = b""
            elif resp_head.is_chunked:
                resp_body = await _read_chunked_with_limit(
                    upstream_reader, max_resp, is_response=True
                )
            elif resp_head.content_length is not None:
                resp_body = await _read_exact_with_limit(
                    upstream_reader,
                    resp_head.content_length,
                    max_resp,
                    is_response=True,
                )
            else:
                resp_body = await _read_eof_with_limit(upstream_reader, max_resp)
        except _ResponseTooLargeError as exc:
            self._log_audit(
                "EGRESS_SIZE_LIMIT",
                server_id=server_id,
                decision="DENY",
                reason=str(exc),
                target=validated.url,
                details={"max_response_bytes": max_resp, "status": resp_head.status_code},
            )
            await self._send_error(client_writer, 502, "Bad Gateway", str(exc))
            return upstream_writer
        except (_HTTPParseError, TimeoutError, OSError) as exc:
            self._log_audit(
                "EGRESS",
                server_id=server_id,
                decision="DENY",
                reason=f"Upstream body error: {exc}",
                target=validated.url,
            )
            await self._send_error(client_writer, 502, "Bad Gateway", f"Upstream body error: {exc}")
            return upstream_writer

        self._log_audit(
            "EGRESS",
            server_id=server_id,
            decision="ALLOW",
            reason="allowed",
            target=validated.url,
            details={
                "method": req.method,
                "pinned_ip": validated.pinned_ip,
                "port": validated.port,
                "status": resp_head.status_code,
                "bytes": len(resp_body),
            },
        )

        clean_resp_headers = _strip_hop_by_hop_headers(
            resp_head.headers, preserve_content_length=False
        )
        if req.method != "HEAD" and resp_head.status_code not in _NO_BODY_STATUSES:
            clean_resp_headers.append(("Content-Length", str(len(resp_body))))
        clean_resp_headers.append(("Connection", "close"))

        status_line = f"{resp_head.version} {resp_head.status_code}"
        if resp_head.reason_phrase:
            status_line = f"{status_line} {resp_head.reason_phrase}"
        resp_lines = [status_line, *(f"{k}: {v}" for k, v in clean_resp_headers)]
        resp_head_bytes = ("\r\n".join(resp_lines) + "\r\n\r\n").encode("latin-1")

        client_writer.write(resp_head_bytes + resp_body)
        await client_writer.drain()
        return upstream_writer
