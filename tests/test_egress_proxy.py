"""Unit and integration tests for mcp_cage.egress_proxy."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import socket
import warnings
from typing import Any

import httpx
import pytest

from mcp_cage.audit import AuditLogger
from mcp_cage.egress_proxy import EgressProxyServer
from mcp_cage.policy import CagePolicy, EgressPolicy, ServerProfile


def _basic_auth(server_id: str, token: str) -> str:
    encoded = base64.b64encode(f"{server_id}:{token}".encode()).decode("ascii")
    return f"Basic {encoded}"


async def _send_raw_http(host: str, port: int, payload: bytes) -> tuple[int, dict[str, str], bytes]:
    """Send raw HTTP bytes to the proxy and parse the response status, headers, and body."""
    reader, writer = await asyncio.open_connection(host, port)
    try:
        writer.write(payload)
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(65536), timeout=5.0)
    finally:
        writer.close()
        await writer.wait_closed()

    head_bytes, _, body = raw.partition(b"\r\n\r\n")
    lines = head_bytes.decode("latin-1").split("\r\n")
    status_code = int(lines[0].split(" ", 2)[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, _, val = line.partition(":")
        headers[name.strip().lower()] = val.strip()
    return status_code, headers, body


class _MockUpstreamServer:
    """Minimal async local HTTP server for testing proxy forwarding, redirects, and limits."""

    def __init__(self) -> None:
        self.received_requests: list[dict[str, Any]] = []
        self.routes: dict[str, tuple[int, list[tuple[str, str]], bytes]] = {}
        self._server: asyncio.Server | None = None
        self.port: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        assert self._server.sockets
        self.port = int(self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            with contextlib.suppress(OSError, asyncio.IncompleteReadError, ValueError):
                raw_head = await reader.readuntil(b"\r\n\r\n")
                lines = raw_head[:-4].decode("latin-1").split("\r\n")
                method, path, _ = lines[0].split(" ", 2)
                headers: dict[str, str] = {}
                for line in lines[1:]:
                    k, _, v = line.partition(":")
                    headers[k.strip().lower()] = v.strip()

                body = b""
                if "content-length" in headers:
                    cl = int(headers["content-length"])
                    if cl > 0:
                        body = await reader.readexactly(cl)

                self.received_requests.append(
                    {
                        "method": method,
                        "path": path,
                        "headers": headers,
                        "body": body,
                    }
                )

                status, resp_headers, resp_body = self.routes.get(
                    path,
                    (
                        200,
                        [("Content-Type", "application/json")],
                        json.dumps({"ok": True, "path": path}).encode(),
                    ),
                )
                head_lines = [f"HTTP/1.1 {status} OK"]
                has_te = any(k.lower() == "transfer-encoding" for k, _ in resp_headers)
                for k, v in resp_headers:
                    head_lines.append(f"{k}: {v}")
                if not has_te and not any(k.lower() == "content-length" for k, _ in resp_headers):
                    head_lines.append(f"Content-Length: {len(resp_body)}")
                head_lines.append("Connection: close")
                writer.write(("\r\n".join(head_lines) + "\r\n\r\n").encode("latin-1") + resp_body)
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()


def _make_policy(max_response_bytes: int = 2_097_152) -> CagePolicy:
    return CagePolicy(
        servers={
            "fetch": ServerProfile(
                image="mcp/fetch:1.0",
                argv=["python3", "-m", "mcp_server_fetch"],
                egress=EgressPolicy(
                    allowed_domains=["api.example.com", "*.trusted.example"],
                    allowed_ports=[80, 443],
                    max_response_bytes=max_response_bytes,
                ),
            )
        }
    )


class TestEgressProxyAuthAndSmuggling:
    async def test_rejects_missing_and_invalid_proxy_credentials(self, tmp_path) -> None:
        audit = AuditLogger(tmp_path / "audit.db")
        proxy = EgressProxyServer(
            _make_policy(),
            server_tokens={"fetch": "secret-token-123"},
            audit_logger=audit,
            resolver=lambda h, p: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))
            ],
        )
        await proxy.start()
        try:
            # Missing auth -> 407
            status, headers, _ = await _send_raw_http(
                "127.0.0.1",
                proxy.bound_port,
                b"GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
            )
            assert status == 407
            assert "proxy-authenticate" in headers

            # Wrong token -> 407
            bad_auth = _basic_auth("fetch", "wrong-token")
            status, _, _ = await _send_raw_http(
                "127.0.0.1",
                proxy.bound_port,
                f"GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\nProxy-Authorization: {bad_auth}\r\n\r\n".encode(),
            )
            assert status == 407

            # Unknown server via X-MCP-Cage-Server -> 403
            status, _, _ = await _send_raw_http(
                "127.0.0.1",
                proxy.bound_port,
                b"GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\nX-MCP-Cage-Server: unknown\r\nX-MCP-Cage-Token: tok\r\n\r\n",
            )
            assert status == 403

            denies = audit.query_events(event_type="EGRESS_AUTH", decision="DENY")
            assert len(denies) == 3
        finally:
            await proxy.stop()

    @pytest.mark.parametrize(
        "malformed_payload",
        [
            # Both Transfer-Encoding and Content-Length (TE.CL smuggling)
            (
                b"POST http://api.example.com/ HTTP/1.1\r\n"
                b"Host: api.example.com\r\n"
                b"Content-Length: 4\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"\r\n"
                b"0\r\n\r\n"
            ),
            # Conflicting Content-Length headers
            (
                b"POST http://api.example.com/ HTTP/1.1\r\n"
                b"Host: api.example.com\r\n"
                b"Content-Length: 5\r\n"
                b"Content-Length: 10\r\n"
                b"\r\nhello"
            ),
            # Malformed request line
            b"BADREQUESTLINE\r\n\r\n",
            # Unsupported HTTP version
            b"GET http://api.example.com/ HTTP/2.0\r\nHost: api.example.com\r\n\r\n",
            # Bare LF injection (missing CR)
            b"GET http://api.example.com/ HTTP/1.1\nHost: api.example.com\n\n",
            # Null byte in header value
            b"GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\nX-Evil: a\x00b\r\n\r\n",
            # Whitespace before colon (RFC 9112 smuggling)
            b"GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\nX-Test : val\r\n\r\n",
            # Obfuscated Transfer-Encoding
            b"POST http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n",
        ],
    )
    async def test_rejects_http_smuggling_and_malformed_requests_with_400(
        self, malformed_payload: bytes
    ) -> None:
        proxy = EgressProxyServer(_make_policy(), server_tokens={"fetch": "tok"})
        await proxy.start()
        try:
            status, _, _ = await _send_raw_http("127.0.0.1", proxy.bound_port, malformed_payload)
            assert status == 400
        finally:
            await proxy.stop()


class TestEgressProxySSRFAndPinning:
    @pytest.mark.parametrize(
        "blocked_url",
        [
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1/admin",
            "http://127.0.0.1:8080/health",
            "http://[::1]/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://10.0.0.1/internal",
            "http://evil.com/secret",
            "http://api.example.com:8443/admin",
            "file:///etc/passwd",
        ],
    )
    async def test_blocks_ssrf_and_disallowed_targets_with_403_and_audit(
        self, tmp_path, blocked_url: str
    ) -> None:
        audit = AuditLogger(tmp_path / "audit.db")
        proxy = EgressProxyServer(
            _make_policy(),
            server_tokens={"fetch": "tok"},
            audit_logger=audit,
            resolver=lambda h, p: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))
            ],
        )
        await proxy.start()
        try:
            auth = _basic_auth("fetch", "tok")
            raw = (f"GET {blocked_url} HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n").encode()
            status, _, body = await _send_raw_http("127.0.0.1", proxy.bound_port, raw)
            assert status == 403
            assert b"Blocked by NetGuard" in body

            denies = audit.query_events(event_type="EGRESS", decision="DENY")
            assert len(denies) == 1
            assert denies[0]["server_id"] == "fetch"
        finally:
            await proxy.stop()

    @pytest.mark.parametrize(
        "connect_target",
        [
            "169.254.169.254:443",
            "127.0.0.1:443",
            "evil.com:443",
            "api.example.com:8443",
        ],
    )
    async def test_blocks_connect_ssrf_with_403(self, tmp_path, connect_target: str) -> None:
        audit = AuditLogger(tmp_path / "audit.db")
        proxy = EgressProxyServer(
            _make_policy(),
            server_tokens={"fetch": "tok"},
            audit_logger=audit,
            resolver=lambda h, p: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))
            ],
        )
        await proxy.start()
        try:
            auth = _basic_auth("fetch", "tok")
            raw = (
                f"CONNECT {connect_target} HTTP/1.1\r\n"
                f"Host: {connect_target}\r\n"
                f"Proxy-Authorization: {auth}\r\n\r\n"
            ).encode()
            status, _, _ = await _send_raw_http("127.0.0.1", proxy.bound_port, raw)
            assert status == 403
            denies = audit.query_events(event_type="EGRESS_CONNECT", decision="DENY")
            assert len(denies) == 1
        finally:
            await proxy.stop()

    async def test_allowlisted_http_uses_pinned_ip_strips_hop_headers_and_logs_allow(
        self, tmp_path
    ) -> None:
        upstream = _MockUpstreamServer()
        await upstream.start()
        audit = AuditLogger(tmp_path / "audit.db")

        dns_calls = 0
        pinned_connections: list[tuple[str, int]] = []

        def rebinding_resolver(host: str, port: int) -> list[tuple]:
            nonlocal dns_calls
            dns_calls += 1
            if dns_calls == 1:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

        async def test_connector(
            ip: str, port: int
        ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            pinned_connections.append((ip, port))
            return await asyncio.open_connection("127.0.0.1", upstream.port)

        proxy = EgressProxyServer(
            _make_policy(),
            server_tokens={"fetch": "tok"},
            audit_logger=audit,
            resolver=rebinding_resolver,
            connector=test_connector,
        )
        await proxy.start()
        try:
            auth = _basic_auth("fetch", "tok")
            raw = (
                "GET http://api.example.com/v1/data?x=1 HTTP/1.1\r\n"
                "Host: api.example.com\r\n"
                f"Proxy-Authorization: {auth}\r\n"
                "Proxy-Connection: keep-alive\r\n"
                "Connection: keep-alive, X-Hop-Secret\r\n"
                "X-Hop-Secret: drop-me\r\n"
                "Keep-Alive: timeout=5\r\n"
                "TE: trailers\r\n"
                "Upgrade: h2c\r\n"
                "X-Forward-Me: preserved\r\n"
                "\r\n"
            ).encode()
            status, _, body = await _send_raw_http("127.0.0.1", proxy.bound_port, raw)
            assert status == 200
            assert json.loads(body) == {"ok": True, "path": "/v1/data?x=1"}

            assert dns_calls == 1
            assert pinned_connections == [("93.184.216.34", 80)]
            assert len(upstream.received_requests) == 1
            seen_headers = upstream.received_requests[0]["headers"]
            assert seen_headers["host"] == "api.example.com"
            assert seen_headers["x-forward-me"] == "preserved"
            for stripped in (
                "proxy-authorization",
                "proxy-connection",
                "keep-alive",
                "te",
                "upgrade",
                "x-hop-secret",
            ):
                assert stripped not in seen_headers

            allows = audit.query_events(event_type="EGRESS", decision="ALLOW")
            assert len(allows) == 1
            assert allows[0]["server_id"] == "fetch"
            assert json.loads(allows[0]["details_json"])["pinned_ip"] == "93.184.216.34"
        finally:
            await proxy.stop()
            await upstream.stop()

    async def test_httpx_client_through_proxy_with_allowlisted_domain(self, tmp_path) -> None:
        upstream = _MockUpstreamServer()
        await upstream.start()
        audit = AuditLogger(tmp_path / "audit.db")

        async def test_connector(
            ip: str, port: int
        ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            assert ip == "93.184.216.34"
            assert port == 80
            return await asyncio.open_connection("127.0.0.1", upstream.port)

        proxy = EgressProxyServer(
            _make_policy(),
            server_tokens={"fetch": "tok"},
            audit_logger=audit,
            resolver=lambda h, p: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))
            ],
            connector=test_connector,
        )
        await proxy.start()
        try:
            proxy_url = proxy.proxy_url_for("fetch")
            async with httpx.AsyncClient(proxy=proxy_url) as client:
                ok_resp = await client.get("http://api.example.com/ping")
                assert ok_resp.status_code == 200
                assert ok_resp.json() == {"ok": True, "path": "/ping"}

                blocked_resp = await client.get("http://169.254.169.254/latest/meta-data/")
                assert blocked_resp.status_code == 403
        finally:
            await proxy.stop()
            await upstream.stop()

    async def test_connect_tunnel_to_allowlisted_domain_relays_traffic(self, tmp_path) -> None:
        echo_server = await asyncio.start_server(
            lambda r, w: _echo_handler(r, w),
            "127.0.0.1",
            0,
        )
        echo_port = int(echo_server.sockets[0].getsockname()[1])
        audit = AuditLogger(tmp_path / "audit.db")

        async def test_connector(
            ip: str, port: int
        ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            assert ip == "93.184.216.34"
            assert port == 443
            return await asyncio.open_connection("127.0.0.1", echo_port)

        proxy = EgressProxyServer(
            _make_policy(),
            server_tokens={"fetch": "tok"},
            audit_logger=audit,
            resolver=lambda h, p: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))
            ],
            connector=test_connector,
        )
        await proxy.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy.bound_port)
            try:
                auth = _basic_auth("fetch", "tok")
                writer.write(
                    f"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nProxy-Authorization: {auth}\r\n\r\n".encode()
                )
                await writer.drain()
                head = await reader.readuntil(b"\r\n\r\n")
                assert head.startswith(b"HTTP/1.1 200")
                writer.write(b"ping-tunnel")
                await writer.drain()
                echoed = await asyncio.wait_for(reader.readexactly(11), timeout=3.0)
                assert echoed == b"ping-tunnel"
            finally:
                writer.close()
                await writer.wait_closed()

            allows = audit.query_events(event_type="EGRESS_CONNECT", decision="ALLOW")
            assert len(allows) == 1
        finally:
            await proxy.stop()
            echo_server.close()
            await echo_server.wait_closed()


async def _echo_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        data = await reader.read(1024)
        if data:
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()


class TestEgressProxyRedirectsAndSizeLimits:
    @pytest.mark.parametrize(
        ("status_code", "location"),
        [
            (302, "http://127.0.0.1/admin"),
            (302, "http://169.254.169.254/latest/meta-data/"),
            (301, "//169.254.169.254/latest/meta-data/"),
            (307, "//127.0.0.1:80/secret"),
            (308, "http://evil.com/exfil"),
            (303, "file:///etc/passwd"),
        ],
    )
    async def test_blocks_redirects_to_private_ips_disallowed_domains_or_schemes(
        self, tmp_path, status_code: int, location: str
    ) -> None:
        upstream = _MockUpstreamServer()
        upstream.routes["/redir"] = (status_code, [("Location", location)], b"redirecting")
        await upstream.start()
        audit = AuditLogger(tmp_path / "audit.db")

        async def test_connector(
            ip: str, port: int
        ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            return await asyncio.open_connection("127.0.0.1", upstream.port)

        proxy = EgressProxyServer(
            _make_policy(),
            server_tokens={"fetch": "tok"},
            audit_logger=audit,
            resolver=lambda h, p: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))
            ],
            connector=test_connector,
        )
        await proxy.start()
        try:
            async with httpx.AsyncClient(proxy=proxy.proxy_url_for("fetch")) as client:
                resp = await client.get("http://api.example.com/redir", follow_redirects=False)
                assert resp.status_code == 403

            denies = audit.query_events(event_type="EGRESS_REDIRECT", decision="DENY")
            assert len(denies) == 1
        finally:
            await proxy.stop()
            await upstream.stop()

    async def test_allows_safe_relative_redirect(self, tmp_path) -> None:
        upstream = _MockUpstreamServer()
        upstream.routes["/start"] = (302, [("Location", "/safe-next")], b"")
        await upstream.start()
        audit = AuditLogger(tmp_path / "audit.db")

        async def test_connector(
            ip: str, port: int
        ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            return await asyncio.open_connection("127.0.0.1", upstream.port)

        proxy = EgressProxyServer(
            _make_policy(),
            server_tokens={"fetch": "tok"},
            audit_logger=audit,
            resolver=lambda h, p: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))
            ],
            connector=test_connector,
        )
        await proxy.start()
        try:
            async with httpx.AsyncClient(proxy=proxy.proxy_url_for("fetch")) as client:
                resp = await client.get("http://api.example.com/start", follow_redirects=True)
                assert resp.status_code == 200
                assert resp.json() == {"ok": True, "path": "/safe-next"}
        finally:
            await proxy.stop()
            await upstream.stop()

    async def test_enforces_max_response_bytes_for_content_length_and_chunked(
        self, tmp_path
    ) -> None:
        upstream = _MockUpstreamServer()
        upstream.routes["/big"] = (200, [("Content-Type", "text/plain")], b"A" * 200)
        chunked_payload = b"64\r\n" + (b"B" * 100) + b"\r\n0\r\n\r\n"
        upstream.routes["/big-chunked"] = (
            200,
            [("Transfer-Encoding", "chunked"), ("Content-Type", "text/plain")],
            chunked_payload,
        )
        await upstream.start()
        audit = AuditLogger(tmp_path / "audit.db")

        async def test_connector(
            ip: str, port: int
        ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            return await asyncio.open_connection("127.0.0.1", upstream.port)

        proxy = EgressProxyServer(
            _make_policy(max_response_bytes=64),
            server_tokens={"fetch": "tok"},
            audit_logger=audit,
            resolver=lambda h, p: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))
            ],
            connector=test_connector,
        )
        await proxy.start()
        try:
            async with httpx.AsyncClient(proxy=proxy.proxy_url_for("fetch")) as client:
                r1 = await client.get("http://api.example.com/big")
                assert r1.status_code == 502

                r2 = await client.get("http://api.example.com/big-chunked")
                assert r2.status_code == 502

            size_denies = audit.query_events(event_type="EGRESS_SIZE_LIMIT", decision="DENY")
            assert len(size_denies) == 2
        finally:
            await proxy.stop()
            await upstream.stop()

    async def test_clean_start_stop_emits_no_resource_warnings(self) -> None:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            async with EgressProxyServer(_make_policy(), server_tokens={"fetch": "tok"}) as proxy:
                assert proxy.bound_port > 0
                status, _, _ = await _send_raw_http(
                    "127.0.0.1",
                    proxy.bound_port,
                    b"GET http://127.0.0.1/ HTTP/1.1\r\n\r\n",
                )
                assert status == 407

        resource_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
        assert resource_warnings == []
