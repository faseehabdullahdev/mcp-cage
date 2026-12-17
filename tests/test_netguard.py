"""Unit tests for mcp_cage.netguard anti-SSRF and anti-DNS-rebinding resolver."""

from __future__ import annotations

import socket

import pytest

from mcp_cage.netguard import NetGuard, SSRFBlockedError, ValidatedTarget
from mcp_cage.policy import EgressPolicy, ServerProfile


def _make_profile(
    allowed_domains: list[str] | None = None,
    allowed_ports: list[int] | None = None,
) -> ServerProfile:
    return ServerProfile(
        image="mcp/fetch:1.0",
        argv=["python3", "-m", "mcp_server_fetch"],
        egress=EgressPolicy(
            allowed_domains=allowed_domains if allowed_domains is not None else ["example.com"],
            allowed_ports=allowed_ports if allowed_ports is not None else [80, 443],
        ),
    )


def _public_resolver(host: str, port: int) -> list[tuple]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


class TestSSRFBlocking:
    @pytest.mark.parametrize(
        "blocked_url",
        [
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1/admin",
            "http://127.0.0.1:8080/health",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::1]/",
            "http://10.0.0.1/",
            "http://172.16.0.5/",
            "http://192.168.1.1/",
            "http://100.64.0.1/",
            "http://0.0.0.0/",
            "http://[fc00::1]/",
            "http://[fe80::1]/",
        ],
    )
    def test_blocks_private_loopback_metadata_and_mapped_ips_even_if_allowlisted(
        self, blocked_url: str
    ) -> None:
        # Even if someone misconfigured allowed_domains to include private IPs or wildcard
        profile = _make_profile(
            allowed_domains=[
                "169.254.169.254",
                "127.0.0.1",
                "::ffff:169.254.169.254",
                "::ffff:127.0.0.1",
                "::1",
                "10.0.0.1",
                "172.16.0.5",
                "192.168.1.1",
                "100.64.0.1",
                "0.0.0.0",
                "fc00::1",
                "fe80::1",
            ],
            allowed_ports=[80, 443, 8080],
        )
        guard = NetGuard(profile, resolver=_public_resolver)
        with pytest.raises(SSRFBlockedError):
            guard.validate_url(blocked_url)

    @pytest.mark.parametrize(
        "bad_url",
        [
            "file:///etc/passwd",
            "gopher://example.com:80/_GET",
            "ftp://example.com/file",
            "data:text/plain;base64,SGVsbG8=",
            "javascript:alert(1)",
            "example.com/no-scheme",
            "https://user:pass@example.com/secret",
            "https://user@example.com/secret",
            "https://example.com/foo bar",
            "https://example.com/\nHost: evil.com",
            "https://example.com\\@evil.com",
            "",
        ],
    )
    def test_blocks_disallowed_schemes_credentials_and_malformed_urls(self, bad_url: str) -> None:
        profile = _make_profile(allowed_domains=["example.com"])
        guard = NetGuard(profile, resolver=_public_resolver)
        with pytest.raises(SSRFBlockedError):
            guard.validate_url(bad_url)

    def test_blocks_disallowed_domains_and_broad_wildcards(self) -> None:
        profile = _make_profile(allowed_domains=["*.example.com", "*.com", "*"])
        guard = NetGuard(profile, resolver=_public_resolver)

        # Safe subdomain matches
        target = guard.validate_url("https://api.example.com/v1/items?q=1")
        assert isinstance(target, ValidatedTarget)
        assert target.pinned_ip == "93.184.216.34"
        assert target.hostname == "api.example.com"
        assert target.port == 443
        assert target.path == "/v1/items?q=1"

        # Apex domain does not match *.example.com
        with pytest.raises(SSRFBlockedError):
            guard.validate_url("https://example.com/")

        # Overly broad *.com and * must never match arbitrary domains
        with pytest.raises(SSRFBlockedError):
            guard.validate_url("https://evil.com/")

        with pytest.raises(SSRFBlockedError):
            guard.validate_url("https://notexample.org/")

    def test_blocks_disallowed_ports(self) -> None:
        profile = _make_profile(allowed_domains=["example.com"], allowed_ports=[443])
        guard = NetGuard(profile, resolver=_public_resolver)

        with pytest.raises(SSRFBlockedError):
            guard.validate_url("http://example.com/")  # default port 80 not in [443]

        with pytest.raises(SSRFBlockedError):
            guard.validate_url("https://example.com:8443/")

        target = guard.validate_url("https://example.com/ok")
        assert target.port == 443


class TestDNSRebindingProtection:
    def test_single_resolve_pinning_does_not_call_dns_twice(self) -> None:
        profile = _make_profile(allowed_domains=["example.com"])
        call_count = 0

        def rebinding_resolver(host: str, port: int) -> list[tuple]:
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", port))]

        guard = NetGuard(profile, resolver=rebinding_resolver)
        target = guard.validate_url("https://example.com/data")

        assert call_count == 1
        assert target.pinned_ip == "93.184.216.34"
        assert target.hostname == "example.com"
        assert target.port == 443

    def test_rejects_entire_resolution_if_any_returned_ip_is_private(self) -> None:
        profile = _make_profile(allowed_domains=["example.com"])

        def mixed_resolver(host: str, port: int) -> list[str]:
            return ["93.184.216.34", "10.0.0.1"]

        guard = NetGuard(profile, resolver=mixed_resolver)
        with pytest.raises(SSRFBlockedError):
            guard.validate_url("https://example.com/data")

    def test_rejects_dns_returning_ipv4_mapped_private_address(self) -> None:
        profile = _make_profile(allowed_domains=["example.com"])

        def mapped_resolver(host: str, port: int) -> list[str]:
            return ["::ffff:169.254.169.254"]

        guard = NetGuard(profile, resolver=mapped_resolver)
        with pytest.raises(SSRFBlockedError):
            guard.validate_url("https://example.com/latest/meta-data/")
