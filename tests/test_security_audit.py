"""Comprehensive Phase 6 security audit tests covering SSRF, redirects, smuggling, and teardown."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import socket
from typing import Any
from unittest.mock import MagicMock

import docker.errors
import httpx
import pytest

from mcp_cage.audit import AuditLogger
from mcp_cage.egress_proxy import EgressProxyServer, _extract_host_and_port, _HTTPParseError
from mcp_cage.netguard import NetGuard, SSRFBlockedError
from mcp_cage.policy import CagePolicy, EgressPolicy, ResourceLimits, ServerProfile
from mcp_cage.sandbox import (
    ContainerBackend,
    ContainerHandle,
    ContainerSpec,
    DockerContainerBackend,
    SandboxRunner,
    SandboxTimeoutError,
)

_IPV4_IN_IPV6_VECTORS: tuple[str, ...] = (
    "::ffff:127.0.0.1",
    "::ffff:7f00:1",
    "0:0:0:0:0:ffff:127.0.0.1",
    "::ffff:169.254.169.254",
    "::127.0.0.1",
    "64:ff9b::127.0.0.1",
    "64:ff9b::169.254.169.254",
    "::ffff:0:127.0.0.1",
    "64:ff9b:1::127.0.0.1",
    "100::1",
    "2001:db8::1",
)


def _basic_auth(server_id: str, token: str) -> str:
    encoded = base64.b64encode(f"{server_id}:{token}".encode()).decode("ascii")
    return f"Basic {encoded}"


def _make_profile(
    allowed_domains: list[str] | None = None,
    allowed_ports: list[int] | None = None,
) -> ServerProfile:
    return ServerProfile(
        image="mcp/fetch:1.0",
        argv=["python3", "-m", "mcp_server_fetch"],
        env_allowlist={"LANG": "C.UTF-8"},
        resources=ResourceLimits(mem_limit="128m", nano_cpus=250_000_000, pids_limit=32),
        egress=EgressPolicy(
            allowed_domains=allowed_domains if allowed_domains is not None else ["api.example.com"],
            allowed_ports=allowed_ports if allowed_ports is not None else [80, 443],
        ),
    )


def _make_policy(
    allowed_domains: list[str] | None = None,
    allowed_ports: list[int] | None = None,
) -> CagePolicy:
    return CagePolicy(
        servers={
            "fetch": _make_profile(
                allowed_domains=allowed_domains,
                allowed_ports=allowed_ports,
            )
        }
    )


async def _send_raw_http(host: str, port: int, payload: bytes) -> tuple[int, dict[str, str], bytes]:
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
    """Minimal local HTTP server recording received requests and serving configured routes."""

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
                raw_headers: list[tuple[str, str]] = []
                headers: dict[str, str] = {}
                for line in lines[1:]:
                    k, _, v = line.partition(":")
                    raw_headers.append((k.strip(), v.strip()))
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
                        "raw_headers": raw_headers,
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
                for k, v in resp_headers:
                    head_lines.append(f"{k}: {v}")
                if not any(k.lower() == "content-length" for k, _ in resp_headers):
                    head_lines.append(f"Content-Length: {len(resp_body)}")
                head_lines.append("Connection: close")
                writer.write(("\r\n".join(head_lines) + "\r\n\r\n").encode("latin-1") + resp_body)
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()


class TestIPv4InIPv6SSRFHardening:
    @pytest.mark.parametrize("ipv6_addr", _IPV4_IN_IPV6_VECTORS)
    def test_netguard_blocks_ipv4_in_ipv6_literals_even_if_allowlisted(
        self, ipv6_addr: str
    ) -> None:
        profile = _make_profile(
            allowed_domains=[ipv6_addr, f"[{ipv6_addr}]", "api.example.com"],
            allowed_ports=[80, 443],
        )
        guard = NetGuard(
            profile,
            resolver=lambda h, p: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))
            ],
        )
        with pytest.raises(SSRFBlockedError) as exc_info:
            guard.validate_url(f"http://[{ipv6_addr}]/latest/meta-data/")
        assert exc_info.value.code == "blocked_ip_range"

    @pytest.mark.parametrize("ipv6_addr", _IPV4_IN_IPV6_VECTORS)
    def test_netguard_blocks_ipv4_in_ipv6_from_dns_resolution(self, ipv6_addr: str) -> None:
        profile = _make_profile(allowed_domains=["api.example.com"], allowed_ports=[80, 443])
        guard = NetGuard(
            profile,
            resolver=lambda h, p: [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ipv6_addr, p, 0, 0))
            ],
        )
        with pytest.raises(SSRFBlockedError) as exc_info:
            guard.validate_url("https://api.example.com/data")
        assert exc_info.value.code == "blocked_ip_range"

    def test_netguard_still_allows_public_ipv6(self) -> None:
        public_v6 = "2606:4700:4700::1111"
        profile = _make_profile(
            allowed_domains=[public_v6, "api.example.com"],
            allowed_ports=[80, 443],
        )
        guard = NetGuard(
            profile,
            resolver=lambda h, p: [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (public_v6, p, 0, 0))
            ],
        )
        t1 = guard.validate_url(f"https://[{public_v6}]/dns-query")
        assert t1.pinned_ip == public_v6
        t2 = guard.validate_url("https://api.example.com/dns-query")
        assert t2.pinned_ip == public_v6

    @pytest.mark.parametrize("ipv6_addr", _IPV4_IN_IPV6_VECTORS)
    async def test_proxy_blocks_ipv4_in_ipv6_via_http_get_literal_and_dns(
        self, tmp_path, ipv6_addr: str
    ) -> None:
        audit = AuditLogger(tmp_path / "audit.db")
        connect_calls: list[tuple[str, int]] = []

        async def test_connector(
            ip: str, port: int
        ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            connect_calls.append((ip, port))
            raise AssertionError("Connector must not be called for blocked IPv4-in-IPv6 targets")

        proxy = EgressProxyServer(
            _make_policy(allowed_domains=[ipv6_addr, "api.example.com"]),
            server_tokens={"fetch": "tok"},
            audit_logger=audit,
            resolver=lambda h, p: [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ipv6_addr, p, 0, 0))
            ],
            connector=test_connector,
        )
        async with proxy:
            auth = _basic_auth("fetch", "tok")
            for target_url in (f"http://[{ipv6_addr}]/secret", "http://api.example.com/secret"):
                raw = (f"GET {target_url} HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n").encode()
                status, _, body = await _send_raw_http("127.0.0.1", proxy.bound_port, raw)
                assert status == 403
                assert b"Blocked by NetGuard" in body

        assert connect_calls == []
        assert len(audit.query_events(event_type="EGRESS", decision="DENY")) == 2

    @pytest.mark.parametrize("ipv6_addr", _IPV4_IN_IPV6_VECTORS)
    async def test_proxy_blocks_ipv4_in_ipv6_via_connect(self, tmp_path, ipv6_addr: str) -> None:
        audit = AuditLogger(tmp_path / "audit.db")
        connect_calls: list[tuple[str, int]] = []

        async def test_connector(
            ip: str, port: int
        ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            connect_calls.append((ip, port))
            raise AssertionError("Connector must not be called for blocked IPv4-in-IPv6 CONNECT")

        proxy = EgressProxyServer(
            _make_policy(allowed_domains=[ipv6_addr, "api.example.com"]),
            server_tokens={"fetch": "tok"},
            audit_logger=audit,
            resolver=lambda h, p: [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ipv6_addr, p, 0, 0))
            ],
            connector=test_connector,
        )
        async with proxy:
            auth = _basic_auth("fetch", "tok")
            for target in (f"[{ipv6_addr}]:443", "api.example.com:443"):
                raw = (
                    f"CONNECT {target} HTTP/1.1\r\n"
                    f"Host: {target}\r\n"
                    f"Proxy-Authorization: {auth}\r\n\r\n"
                ).encode()
                status, _, _ = await _send_raw_http("127.0.0.1", proxy.bound_port, raw)
                assert status == 403

        assert connect_calls == []
        assert len(audit.query_events(event_type="EGRESS_CONNECT", decision="DENY")) == 2

    @pytest.mark.parametrize("ipv6_addr", _IPV4_IN_IPV6_VECTORS)
    async def test_proxy_blocks_ipv4_in_ipv6_via_302_redirect(
        self, tmp_path, ipv6_addr: str
    ) -> None:
        upstream = _MockUpstreamServer()
        upstream.routes["/redir-lit"] = (302, [("Location", f"http://[{ipv6_addr}]/admin")], b"")
        upstream.routes["/redir-dns"] = (
            302,
            [("Location", "http://rebind.trusted.example/admin")],
            b"",
        )
        await upstream.start()
        audit = AuditLogger(tmp_path / "audit.db")

        def resolver(host: str, port: int) -> list[tuple[Any, ...]]:
            if host == "rebind.trusted.example":
                return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ipv6_addr, port, 0, 0))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        async def test_connector(
            ip: str, port: int
        ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            return await asyncio.open_connection("127.0.0.1", upstream.port)

        proxy = EgressProxyServer(
            _make_policy(allowed_domains=["api.example.com", "rebind.trusted.example", ipv6_addr]),
            server_tokens={"fetch": "tok"},
            audit_logger=audit,
            resolver=resolver,
            connector=test_connector,
        )
        try:
            async with proxy, httpx.AsyncClient(proxy=proxy.proxy_url_for("fetch")) as client:
                r1 = await client.get("http://api.example.com/redir-lit", follow_redirects=False)
                assert r1.status_code == 403
                r2 = await client.get("http://api.example.com/redir-dns", follow_redirects=False)
                assert r2.status_code == 403

            assert len(audit.query_events(event_type="EGRESS_REDIRECT", decision="DENY")) == 2
        finally:
            await upstream.stop()


class TestRedirectToLocalhostGuards:
    @pytest.mark.parametrize(
        ("status_code", "location"),
        [
            (301, "http://127.0.0.1/"),
            (302, "http://127.0.0.1/"),
            (303, "http://127.0.0.1/"),
            (307, "http://127.0.0.1/"),
            (308, "http://127.0.0.1/"),
            (302, "//127.0.0.1/"),
            (301, "//127.0.0.1/secret"),
            (302, "http://[::1]/"),
            (307, "http://[::ffff:127.0.0.1]/"),
            (302, "http://127.0.0.1/#fragment-bypass"),
            (302, "http://user:pass@api.example.com/credentials"),
            (302, "http://user@127.0.0.1/credentials"),
        ],
    )
    async def test_blocks_redirects_to_localhost_variants_and_credentials(
        self, tmp_path, status_code: int, location: str
    ) -> None:
        upstream = _MockUpstreamServer()
        upstream.routes["/redir"] = (status_code, [("Location", location)], b"redirect")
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
        try:
            async with proxy, httpx.AsyncClient(proxy=proxy.proxy_url_for("fetch")) as client:
                resp = await client.get("http://api.example.com/redir", follow_redirects=False)
                assert resp.status_code == 403

            denies = audit.query_events(event_type="EGRESS_REDIRECT", decision="DENY")
            assert len(denies) == 1
        finally:
            await upstream.stop()

    @pytest.mark.parametrize("allow_localhost_domain", [False, True])
    async def test_blocks_redirect_to_localhost_resolved_to_127_0_0_1(
        self, tmp_path, allow_localhost_domain: bool
    ) -> None:
        upstream = _MockUpstreamServer()
        upstream.routes["/redir-localhost"] = (302, [("Location", "http://localhost/")], b"")
        await upstream.start()
        audit = AuditLogger(tmp_path / "audit.db")

        def resolver(host: str, port: int) -> list[tuple[Any, ...]]:
            if host == "localhost":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        async def test_connector(
            ip: str, port: int
        ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            return await asyncio.open_connection("127.0.0.1", upstream.port)

        domains = (
            ["api.example.com", "localhost"] if allow_localhost_domain else ["api.example.com"]
        )
        proxy = EgressProxyServer(
            _make_policy(allowed_domains=domains),
            server_tokens={"fetch": "tok"},
            audit_logger=audit,
            resolver=resolver,
            connector=test_connector,
        )
        try:
            async with proxy, httpx.AsyncClient(proxy=proxy.proxy_url_for("fetch")) as client:
                resp = await client.get(
                    "http://api.example.com/redir-localhost", follow_redirects=False
                )
                assert resp.status_code == 403

            denies = audit.query_events(event_type="EGRESS_REDIRECT", decision="DENY")
            assert len(denies) == 1
        finally:
            await upstream.stop()

    async def test_blocks_multiple_and_empty_location_headers(self, tmp_path) -> None:
        upstream = _MockUpstreamServer()
        upstream.routes["/multi"] = (
            302,
            [("Location", "http://api.example.com/safe"), ("Location", "http://127.0.0.1/")],
            b"",
        )
        upstream.routes["/empty"] = (302, [("Location", "")], b"")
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
        try:
            async with proxy, httpx.AsyncClient(proxy=proxy.proxy_url_for("fetch")) as client:
                r_multi = await client.get("http://api.example.com/multi", follow_redirects=False)
                assert r_multi.status_code == 403
                r_empty = await client.get("http://api.example.com/empty", follow_redirects=False)
                assert r_empty.status_code == 403

            denies = audit.query_events(event_type="EGRESS_REDIRECT", decision="DENY")
            assert len(denies) == 2
        finally:
            await upstream.stop()


class TestProxyHeaderSmugglingAndHostParity:
    @pytest.mark.parametrize(
        ("raw_host", "expected"),
        [
            ("[2001:db8::1]", ("2001:db8::1", None)),
            ("[2001:DB8::1]:8080", ("2001:db8::1", 8080)),
            ("api.example.com", ("api.example.com", None)),
            ("API.EXAMPLE.COM.:443", ("api.example.com", 443)),
        ],
    )
    def test_extract_host_and_port_valid(
        self, raw_host: str, expected: tuple[str, int | None]
    ) -> None:
        assert _extract_host_and_port(raw_host) == expected

    @pytest.mark.parametrize(
        "bad_host",
        [
            "",
            "   ",
            "[]",
            "[2001:db8::1",
            "[2001:db8::1]trailing",
            "[2001:db8::1]:",
            "[2001:db8::1]:abc",
            "[2001:db8::1]:0",
            "[2001:db8::1]:65536",
            "[not-an-ip]",
            "2001:db8::1",
            "api.example.com:80:443",
            "api.example.com:",
            ":80",
            "api.example.com:0",
            "api.example.com:65536",
            "api.example.com:abc",
            ".",
        ],
    )
    def test_extract_host_and_port_rejects_malformed(self, bad_host: str) -> None:
        with pytest.raises(_HTTPParseError):
            _extract_host_and_port(bad_host)

    @pytest.mark.parametrize(
        "smuggled_payload",
        [
            # TE + CL
            (
                b"POST http://api.example.com/ HTTP/1.1\r\n"
                b"Host: api.example.com\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Content-Length: 4\r\n"
                b"\r\n0\r\n\r\n"
            ),
            # CL + CL (conflicting)
            (
                b"POST http://api.example.com/ HTTP/1.1\r\n"
                b"Host: api.example.com\r\n"
                b"Content-Length: 5\r\n"
                b"Content-Length: 10\r\n"
                b"\r\nhello"
            ),
            # CL + CL (identical duplicate)
            (
                b"POST http://api.example.com/ HTTP/1.1\r\n"
                b"Host: api.example.com\r\n"
                b"Content-Length: 5\r\n"
                b"Content-Length: 5\r\n"
                b"\r\nhello"
            ),
            # TE + TE
            (
                b"POST http://api.example.com/ HTTP/1.1\r\n"
                b"Host: api.example.com\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"\r\n0\r\n\r\n"
            ),
            # Obfuscated TE
            (
                b"POST http://api.example.com/ HTTP/1.1\r\n"
                b"Host: api.example.com\r\n"
                b"Transfer-Encoding: xchunked\r\n"
                b"\r\n0\r\n\r\n"
            ),
            (
                b"POST http://api.example.com/ HTTP/1.1\r\n"
                b"Host: api.example.com\r\n"
                b"Transfer-Encoding: gzip, chunked\r\n"
                b"\r\n0\r\n\r\n"
            ),
            # Bare LF
            b"GET http://api.example.com/ HTTP/1.1\nHost: api.example.com\n\n",
            # Bare CR in request line and inside header value
            b"GET http://api.example.com/ HTTP/1.1\rHost: api.example.com\r\n\r\n",
            b"GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\nX-Evil: a\rb\r\n\r\n",
            # Obs-fold
            (
                b"GET http://api.example.com/ HTTP/1.1\r\n"
                b"Host: api.example.com\r\n"
                b"X-Folded: line1\r\n line2\r\n"
                b"\r\n"
            ),
            # Whitespace before colon
            b"GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\nX-Bad : val\r\n\r\n",
            # Null byte
            b"GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\nX-Bad: a\x00b\r\n\r\n",
            # Multiple Host headers
            (
                b"GET http://api.example.com/ HTTP/1.1\r\n"
                b"Host: api.example.com\r\n"
                b"Host: evil.com\r\n"
                b"\r\n"
            ),
            # Empty Host header
            b"GET http://api.example.com/ HTTP/1.1\r\nHost: \r\n\r\n",
        ],
    )
    async def test_rejects_smuggling_headers_and_framing_with_400(
        self, tmp_path, smuggled_payload: bytes
    ) -> None:
        audit = AuditLogger(tmp_path / "audit.db")
        proxy = EgressProxyServer(
            _make_policy(), server_tokens={"fetch": "tok"}, audit_logger=audit
        )
        async with proxy:
            status, _, _ = await _send_raw_http("127.0.0.1", proxy.bound_port, smuggled_payload)
            assert status == 400
            assert len(audit.query_events(event_type="EGRESS_PARSE", decision="DENY")) == 1

    @pytest.mark.parametrize(
        "request_template",
        [
            # Host host-mismatch
            "GET http://api.example.com/ HTTP/1.1\r\nHost: evil.com\r\nProxy-Authorization: {auth}\r\n\r\n",
            # Host port-mismatch
            "GET http://api.example.com:80/ HTTP/1.1\r\nHost: api.example.com:8080\r\nProxy-Authorization: {auth}\r\n\r\n",
            "GET https://api.example.com/ HTTP/1.1\r\nHost: api.example.com:80\r\nProxy-Authorization: {auth}\r\n\r\n",
            # Empty Host (authenticated)
            "GET http://api.example.com/ HTTP/1.1\r\nHost: \r\nProxy-Authorization: {auth}\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: \r\nProxy-Authorization: {auth}\r\n\r\n",
            # Malformed IPv6 Host
            "GET http://api.example.com/ HTTP/1.1\r\nHost: [2001:db8::1]bad\r\nProxy-Authorization: {auth}\r\n\r\n",
            # CONNECT Host mismatches and body smuggling
            "CONNECT api.example.com:443 HTTP/1.1\r\nHost: evil.com:443\r\nProxy-Authorization: {auth}\r\n\r\n",
            "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:8443\r\nProxy-Authorization: {auth}\r\n\r\n",
            "CONNECT api.example.com:443 HTTP/1.1\r\nHost: [2001:db8::1]trailing\r\nProxy-Authorization: {auth}\r\n\r\n",
            "CONNECT [2606:4700:4700::1111]:443 HTTP/1.1\r\nHost: [2606:4700:4700::2222]:443\r\nProxy-Authorization: {auth}\r\n\r\n",
            "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nContent-Length: 5\r\nProxy-Authorization: {auth}\r\n\r\nhello",
            "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nTransfer-Encoding: chunked\r\nProxy-Authorization: {auth}\r\n\r\n0\r\n\r\n",
        ],
    )
    async def test_rejects_host_mismatch_port_mismatch_and_connect_smuggling(
        self, tmp_path, request_template: str
    ) -> None:
        audit = AuditLogger(tmp_path / "audit.db")
        connect_calls: list[tuple[str, int]] = []

        async def test_connector(
            ip: str, port: int
        ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            connect_calls.append((ip, port))
            raise AssertionError("Connector must not be called on Host mismatch or CONNECT body")

        proxy = EgressProxyServer(
            _make_policy(allowed_domains=["api.example.com", "2606:4700:4700::1111"]),
            server_tokens={"fetch": "tok"},
            audit_logger=audit,
            resolver=lambda h, p: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))
            ],
            connector=test_connector,
        )
        async with proxy:
            auth = _basic_auth("fetch", "tok")
            raw = request_template.format(auth=auth).encode()
            status, _, _ = await _send_raw_http("127.0.0.1", proxy.bound_port, raw)
            assert status == 400
            assert len(audit.query_events(event_type="EGRESS_PARSE", decision="DENY")) == 1
        assert connect_calls == []

    async def test_canonical_host_emitted_and_auth_headers_never_leak_upstream(
        self, tmp_path
    ) -> None:
        upstream = _MockUpstreamServer()
        await upstream.start()
        audit = AuditLogger(tmp_path / "audit.db")

        async def test_connector(
            ip: str, port: int
        ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            return await asyncio.open_connection("127.0.0.1", upstream.port)

        proxy = EgressProxyServer(
            _make_policy(allowed_domains=["api.example.com", "2606:4700:4700::1111"]),
            server_tokens={"fetch": "tok"},
            audit_logger=audit,
            resolver=lambda h, p: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))
            ],
            connector=test_connector,
        )
        try:
            async with proxy:
                auth = _basic_auth("fetch", "tok")
                # Unnormalized Host variant + proxy auth headers must be normalized/stripped upstream
                raw_domain = (
                    "GET http://api.example.com/norm HTTP/1.1\r\n"
                    "Host: API.EXAMPLE.COM.:80\r\n"
                    f"Proxy-Authorization: {auth}\r\n"
                    "X-MCP-Cage-Server: fetch\r\n"
                    "X-MCP-Cage-Token: tok\r\n"
                    "X-MCP-Cage-Internal: secret-leak\r\n"
                    "X-Custom: keep\r\n\r\n"
                ).encode()
                status, _, _ = await _send_raw_http("127.0.0.1", proxy.bound_port, raw_domain)
                assert status == 200

                # IPv6 literal Host header bracket parity
                raw_v6 = (
                    "GET http://[2606:4700:4700::1111]/v6 HTTP/1.1\r\n"
                    "Host: [2606:4700:4700::1111]:80\r\n"
                    f"Proxy-Authorization: {auth}\r\n\r\n"
                ).encode()
                status_v6, _, _ = await _send_raw_http("127.0.0.1", proxy.bound_port, raw_v6)
                assert status_v6 == 200

            assert len(upstream.received_requests) == 2
            req1 = upstream.received_requests[0]
            assert req1["headers"]["host"] == "api.example.com"
            assert req1["headers"]["x-custom"] == "keep"
            for forbidden in (
                "proxy-authorization",
                "x-mcp-cage-server",
                "x-mcp-cage-token",
                "x-mcp-cage-internal",
            ):
                assert forbidden not in req1["headers"]

            req2 = upstream.received_requests[1]
            assert req2["headers"]["host"] == "[2606:4700:4700::1111]"
        finally:
            await upstream.stop()

    async def test_rejects_duplicate_proxy_authorization_and_server_mismatch(
        self, tmp_path
    ) -> None:
        audit = AuditLogger(tmp_path / "audit.db")
        proxy = EgressProxyServer(
            CagePolicy(
                servers={
                    "fetch": _make_profile(),
                    "other": _make_profile(),
                }
            ),
            server_tokens={"fetch": "tok-1", "other": "tok-2"},
            audit_logger=audit,
        )
        async with proxy:
            auth1 = _basic_auth("fetch", "tok-1")
            auth2 = _basic_auth("other", "tok-2")

            dup_raw = (
                "GET http://api.example.com/ HTTP/1.1\r\n"
                "Host: api.example.com\r\n"
                f"Proxy-Authorization: {auth1}\r\n"
                f"Proxy-Authorization: {auth2}\r\n\r\n"
            ).encode()
            status_dup, _, _ = await _send_raw_http("127.0.0.1", proxy.bound_port, dup_raw)
            assert status_dup == 407

            mismatch_raw = (
                "GET http://api.example.com/ HTTP/1.1\r\n"
                "Host: api.example.com\r\n"
                f"Proxy-Authorization: {auth1}\r\n"
                "X-MCP-Cage-Server: other\r\n"
                "X-MCP-Cage-Token: tok-2\r\n\r\n"
            ).encode()
            status_mismatch, _, _ = await _send_raw_http(
                "127.0.0.1", proxy.bound_port, mismatch_raw
            )
            assert status_mismatch == 403

            assert len(audit.query_events(event_type="EGRESS_AUTH", decision="DENY")) == 2


class _AuditHandle(ContainerHandle):
    """Configurable ContainerHandle supporting delay, crashes, and cancellation hooks."""

    def __init__(
        self,
        *,
        fail_send: bool = False,
        fail_read: bool = False,
        read_delay: float = 0.0,
        fail_kill: bool = False,
        kill_delay: float = 0.0,
        cancel_in_kill: bool = False,
    ) -> None:
        self._fail_send = fail_send
        self._fail_read = fail_read
        self._read_delay = read_delay
        self._fail_kill = fail_kill
        self._kill_delay = kill_delay
        self._cancel_in_kill = cancel_in_kill
        self.events: list[str] = []
        self.killed = False
        self.removed = False
        self.remove_force: bool | None = None
        self.read_started = asyncio.Event()
        self.kill_started = asyncio.Event()

    @property
    def id(self) -> str:
        return "audit-ctr-1"

    async def send_stdin(self, data: bytes) -> None:
        self.events.append("send_stdin")
        if self._fail_send:
            raise RuntimeError("stdin crash")

    async def read_stdout_line(self, max_bytes: int) -> bytes:
        self.events.append("read_stdout_line")
        self.read_started.set()
        if self._read_delay > 0:
            await asyncio.sleep(self._read_delay)
        if self._fail_read:
            raise RuntimeError("stdout crash")
        return b""

    async def kill(self) -> None:
        self.events.append("kill_start")
        self.killed = True
        self.kill_started.set()
        if self._kill_delay > 0:
            await asyncio.sleep(self._kill_delay)
        if self._cancel_in_kill:
            raise asyncio.CancelledError
        if self._fail_kill:
            raise RuntimeError("kill crash")
        self.events.append("kill_end")

    async def remove(self, *, force: bool = True) -> None:
        self.events.append("remove")
        self.removed = True
        self.remove_force = force


class _StaticBackend(ContainerBackend):
    def __init__(self, handle: ContainerHandle) -> None:
        self._handle = handle

    async def start_container(self, spec: ContainerSpec) -> ContainerHandle:
        return self._handle


class TestBulletproofContainerTeardown:
    async def test_teardown_on_timeout(self, tmp_path) -> None:
        audit = AuditLogger(tmp_path / "audit.db")
        handle = _AuditHandle(read_delay=5.0)
        runner = SandboxRunner(_make_policy(), backend=_StaticBackend(handle), audit_logger=audit)

        with pytest.raises(SandboxTimeoutError):
            await runner.call_jsonrpc(
                "fetch",
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                timeout_seconds=0.05,
            )

        assert handle.killed is True
        assert handle.removed is True
        assert handle.remove_force is True
        assert len(audit.query_events(event_type="CONTAINER_TIMEOUT", decision="DENY")) == 1
        assert len(audit.query_events(event_type="CONTAINER_STOP")) == 1

    async def test_teardown_on_read_stdout_crash(self, tmp_path) -> None:
        audit = AuditLogger(tmp_path / "audit.db")
        handle = _AuditHandle(fail_read=True)
        runner = SandboxRunner(_make_policy(), backend=_StaticBackend(handle), audit_logger=audit)

        with pytest.raises(RuntimeError, match="stdout crash"):
            await runner.call_jsonrpc("fetch", {"jsonrpc": "2.0", "id": 2, "method": "ping"})

        assert handle.killed is True
        assert handle.removed is True
        assert handle.remove_force is True
        assert len(audit.query_events(event_type="CONTAINER_ERROR", decision="DENY")) == 1
        assert len(audit.query_events(event_type="CONTAINER_STOP")) == 1

    async def test_teardown_on_send_stdin_crash_and_kill_crash(self, tmp_path) -> None:
        audit = AuditLogger(tmp_path / "audit.db")
        handle = _AuditHandle(fail_send=True, fail_kill=True)
        runner = SandboxRunner(_make_policy(), backend=_StaticBackend(handle), audit_logger=audit)

        with pytest.raises(RuntimeError, match="stdin crash"):
            await runner.call_jsonrpc("fetch", {"jsonrpc": "2.0", "id": 3, "method": "ping"})

        assert handle.killed is True
        assert handle.removed is True
        assert handle.remove_force is True
        assert len(audit.query_events(event_type="CONTAINER_ERROR", decision="DENY")) == 1
        assert len(audit.query_events(event_type="CONTAINER_STOP")) == 1

    async def test_teardown_runs_kill_and_remove_on_cancelled_error_mid_call(
        self, tmp_path
    ) -> None:
        audit = AuditLogger(tmp_path / "audit.db")
        handle = _AuditHandle(read_delay=5.0)
        runner = SandboxRunner(_make_policy(), backend=_StaticBackend(handle), audit_logger=audit)

        task = asyncio.create_task(
            runner.call_jsonrpc("fetch", {"jsonrpc": "2.0", "id": 4, "method": "tools/list"})
        )
        await handle.read_started.wait()
        task.cancel()

        with pytest.raises(asyncio.CancelledError):
            await task

        assert handle.killed is True
        assert handle.removed is True
        assert handle.remove_force is True
        assert len(audit.query_events(event_type="CONTAINER_STOP")) == 1

    async def test_teardown_runs_remove_even_when_cancelled_during_kill(self, tmp_path) -> None:
        audit = AuditLogger(tmp_path / "audit.db")
        handle = _AuditHandle(read_delay=5.0, kill_delay=0.05)
        runner = SandboxRunner(_make_policy(), backend=_StaticBackend(handle), audit_logger=audit)

        task = asyncio.create_task(
            runner.call_jsonrpc("fetch", {"jsonrpc": "2.0", "id": 5, "method": "tools/list"})
        )
        await handle.read_started.wait()
        task.cancel()
        await handle.kill_started.wait()
        # Second cancellation arriving while handle.kill() is in flight must not skip remove()
        task.cancel()

        with pytest.raises(asyncio.CancelledError):
            await task

        assert "kill_end" in handle.events
        assert handle.removed is True
        assert handle.remove_force is True
        assert len(audit.query_events(event_type="CONTAINER_STOP")) == 1

    async def test_teardown_runs_remove_when_kill_itself_raises_cancelled_error(
        self, tmp_path
    ) -> None:
        audit = AuditLogger(tmp_path / "audit.db")
        handle = _AuditHandle(fail_read=True, cancel_in_kill=True)
        runner = SandboxRunner(_make_policy(), backend=_StaticBackend(handle), audit_logger=audit)

        with pytest.raises(asyncio.CancelledError):
            await runner.call_jsonrpc("fetch", {"jsonrpc": "2.0", "id": 6, "method": "ping"})

        assert handle.killed is True
        assert handle.removed is True
        assert handle.remove_force is True
        assert len(audit.query_events(event_type="CONTAINER_STOP")) == 1

    async def test_docker_backend_cleans_up_container_and_sock_on_start_failure(self) -> None:
        mock_sock = MagicMock()
        mock_container = MagicMock()
        mock_container.attach_socket.return_value = mock_sock
        mock_container.start.side_effect = docker.errors.APIError("daemon start failure")

        mock_client = MagicMock()
        mock_client.networks.list.return_value = [MagicMock(attrs={"Internal": True})]
        mock_client.containers.create.return_value = mock_container

        backend = DockerContainerBackend(client=mock_client, network_name="mcp-cage-internal")
        spec = ContainerSpec(
            server_id="fetch",
            image="mcp/fetch:1.0",
            command=["python3", "-m", "mcp_server_fetch"],
            environment={"HTTP_PROXY": "http://fetch:tok@host.docker.internal:8080"},
        )

        with pytest.raises(docker.errors.APIError, match="daemon start failure"):
            await backend.start_container(spec)

        mock_sock.close.assert_called_once()
        mock_container.remove.assert_called_once_with(force=True)
