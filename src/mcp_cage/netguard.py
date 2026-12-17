"""Strict anti-SSRF and anti-DNS-rebinding URL validator and IP-pinning resolver."""

from __future__ import annotations

import inspect
import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from mcp_cage.policy import EgressPolicy, ServerProfile

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
ResolverFn = Callable[..., Any]

_BLOCKED_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),  # Unspecified / "this network"
    ipaddress.IPv4Network("10.0.0.0/8"),  # RFC1918 private
    ipaddress.IPv4Network("100.64.0.0/10"),  # CGNAT (RFC6598)
    ipaddress.IPv4Network("127.0.0.0/8"),  # Loopback
    ipaddress.IPv4Network("169.254.0.0/16"),  # Link-local & cloud metadata
    ipaddress.IPv4Network("172.16.0.0/12"),  # RFC1918 private
    ipaddress.IPv4Network("192.0.0.0/24"),  # IETF protocol assignments
    ipaddress.IPv4Network("192.0.2.0/24"),  # TEST-NET-1
    ipaddress.IPv4Network("192.168.0.0/16"),  # RFC1918 private
    ipaddress.IPv4Network("198.18.0.0/15"),  # Benchmarking
    ipaddress.IPv4Network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),  # TEST-NET-3
    ipaddress.IPv4Network("224.0.0.0/4"),  # Multicast
    ipaddress.IPv4Network("240.0.0.0/4"),  # Reserved / broadcast
)

_BLOCKED_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::/128"),  # Unspecified
    ipaddress.IPv6Network("::1/128"),  # Loopback
    ipaddress.IPv6Network("::/96"),  # Deprecated IPv4-compatible IPv6 (e.g. ::127.0.0.1)
    ipaddress.IPv6Network("::ffff:0:0/96"),  # IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1)
    ipaddress.IPv6Network("::ffff:0:0:0/96"),  # IPv4-translated IPv6 (RFC 2765)
    ipaddress.IPv6Network("64:ff9b::/96"),  # NAT64 well-known prefix (RFC 6052)
    ipaddress.IPv6Network("64:ff9b:1::/48"),  # NAT64 local-use prefix (RFC 8215)
    ipaddress.IPv6Network("100::/64"),  # Discard-Only (RFC 6666)
    ipaddress.IPv6Network("2001:db8::/32"),  # Documentation (RFC 3849)
    ipaddress.IPv6Network("fc00::/7"),  # ULA (RFC4193)
    ipaddress.IPv6Network("fe80::/10"),  # Link-local
    ipaddress.IPv6Network("ff00::/8"),  # Multicast
)


class SSRFBlockedError(Exception):
    """Raised when an outbound target URL or resolved IP fails SSRF checks."""

    def __init__(self, message: str, *, code: str = "ssrf_blocked") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class ValidatedTarget:
    """Validated outbound HTTP(S) target pinned to a single verified IP address."""

    scheme: str
    hostname: str
    port: int
    pinned_ip: str
    path: str
    url: str


def _default_resolver(host: str, port: int) -> list[Any]:
    return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)


def _try_parse_ip(value: str) -> IPAddress | None:
    """Parse an IPv4 or IPv6 literal, stripping IPv6 brackets if present."""
    candidate = value.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if "%" in candidate:
        # Reject or strip zone id; zone-id addresses are link-local and will be blocked.
        candidate = candidate.split("%", 1)[0]
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _unwrap_ip_candidates(ip: IPAddress) -> list[IPAddress]:
    """Return the IP along with any embedded IPv4 addresses (mapped, 6to4, Teredo)."""
    candidates: list[IPAddress] = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            candidates.append(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            candidates.append(ip.sixtofour)
        if ip.teredo is not None:
            candidates.extend(ip.teredo)
    return candidates


def _ensure_ip_is_public(ip_str: str) -> IPAddress:
    """Parse and strictly verify an IP address is globally routable and non-special."""
    parsed = _try_parse_ip(ip_str)
    if parsed is None:
        raise SSRFBlockedError(f"Invalid IP address {ip_str!r}", code="invalid_ip")

    for candidate in _unwrap_ip_candidates(parsed):
        if isinstance(candidate, ipaddress.IPv4Address):
            for net in _BLOCKED_IPV4_NETWORKS:
                if candidate in net:
                    raise SSRFBlockedError(
                        f"Blocked non-public IPv4 address {candidate} (in {net})",
                        code="blocked_ip_range",
                    )
        else:
            for net in _BLOCKED_IPV6_NETWORKS:
                if candidate in net:
                    raise SSRFBlockedError(
                        f"Blocked non-public IPv6 address {candidate} (in {net})",
                        code="blocked_ip_range",
                    )

        if (
            candidate.is_private
            or candidate.is_loopback
            or candidate.is_link_local
            or candidate.is_multicast
            or candidate.is_reserved
            or candidate.is_unspecified
            or not candidate.is_global
        ):
            raise SSRFBlockedError(
                f"Blocked non-global IP address {candidate}",
                code="non_global_ip",
            )

    # Prefer returning unwrapped IPv4-mapped address when present so direct connect works cleanly
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        return parsed.ipv4_mapped
    return parsed


def _is_domain_allowed(hostname: str, allowed_domains: list[str]) -> bool:
    """Verify hostname matches an explicit entry or safe subdomain pattern in allowed_domains."""
    if not allowed_domains:
        return False

    for raw_pattern in allowed_domains:
        pattern = raw_pattern.strip().rstrip(".").lower()
        if not pattern or pattern == "*":
            continue

        if pattern.startswith("*."):
            base = pattern[2:]
            # Reject overly broad TLD wildcards like '*.com' or malformed patterns like '*.*.com'
            if "*" in base or "." not in base:
                continue
            labels = base.split(".")
            if any(not label for label in labels) or len(labels) < 2:
                continue
            if hostname.endswith(f".{base}") and len(hostname) > len(base) + 1:
                return True
        else:
            if "*" in pattern:
                continue
            if hostname == pattern:
                return True

    return False


def _extract_ips_from_resolution(resolution: Any) -> list[str]:
    """Normalize socket.getaddrinfo tuples or simplified IP string lists."""
    if isinstance(resolution, str):
        return [resolution]
    if not isinstance(resolution, (list, tuple)):
        raise SSRFBlockedError(
            "DNS resolver returned unsupported result type", code="resolver_error"
        )

    ips: list[str] = []
    for entry in resolution:
        if isinstance(entry, str):
            ips.append(entry)
        elif (
            isinstance(entry, (tuple, list))
            and len(entry) >= 5
            and isinstance(entry[4], (tuple, list))
            and len(entry[4]) >= 1
            and isinstance(entry[4][0], str)
        ):
            ips.append(entry[4][0])
        else:
            raise SSRFBlockedError(
                f"Unsupported DNS resolver entry format: {entry!r}",
                code="resolver_error",
            )
    return ips


class NetGuard:
    """Validates outbound URLs against egress allowlists, SSRF rules, and DNS rebinding."""

    def __init__(
        self,
        policy: ServerProfile | EgressPolicy | None = None,
        *,
        resolver: ResolverFn | None = None,
    ) -> None:
        self._default_egress = self._unwrap_egress(policy)
        self._resolver: ResolverFn = resolver or _default_resolver

    @staticmethod
    def _unwrap_egress(policy: ServerProfile | EgressPolicy | None) -> EgressPolicy | None:
        if policy is None:
            return None
        if isinstance(policy, ServerProfile):
            return policy.egress
        if isinstance(policy, EgressPolicy):
            return policy
        raise TypeError(f"Expected ServerProfile or EgressPolicy, got {type(policy).__name__}")

    def _call_resolver(self, hostname: str, port: int) -> Any:
        try:
            sig = inspect.signature(self._resolver)
            params = [
                p
                for p in sig.parameters.values()
                if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD, p.VAR_POSITIONAL)
            ]
            has_varargs = any(p.kind == p.VAR_POSITIONAL for p in params)
            if has_varargs or len(params) >= 2:
                return self._resolver(hostname, port)
            return self._resolver(hostname)
        except (ValueError, TypeError):
            return self._resolver(hostname, port)

    def validate_url(
        self,
        url: str,
        policy: ServerProfile | EgressPolicy | None = None,
    ) -> ValidatedTarget:
        """Strictly parse, allowlist-check, single-resolve, and IP-pin an outbound URL."""
        egress = self._unwrap_egress(policy) or self._default_egress
        if egress is None:
            raise SSRFBlockedError(
                "No egress policy supplied for URL validation", code="missing_policy"
            )

        if not isinstance(url, str) or not url:
            raise SSRFBlockedError("URL must be a non-empty string", code="invalid_url")

        if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
            raise SSRFBlockedError(
                "URL contains whitespace or control characters", code="invalid_url_chars"
            )

        if "\\" in url.split("?", 1)[0].split("#", 1)[0]:
            raise SSRFBlockedError(
                "URL authority/path contains forbidden backslash", code="invalid_url_backslash"
            )

        try:
            parsed = urlsplit(url)
        except ValueError as exc:
            raise SSRFBlockedError(f"Malformed URL: {exc}", code="invalid_url") from exc
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            raise SSRFBlockedError(
                f"Forbidden URL scheme {parsed.scheme!r}; only http and https are allowed",
                code="forbidden_scheme",
            )

        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise SSRFBlockedError(
                "Embedded URL credentials are forbidden", code="embedded_credentials"
            )

        raw_hostname = parsed.hostname
        if not raw_hostname:
            raise SSRFBlockedError("URL is missing a hostname", code="missing_hostname")

        hostname = raw_hostname.rstrip(".").lower()
        if not hostname:
            raise SSRFBlockedError("URL hostname is empty", code="missing_hostname")

        try:
            explicit_port = parsed.port
        except ValueError as exc:
            raise SSRFBlockedError(f"Invalid URL port: {exc}", code="invalid_port") from exc

        port = explicit_port if explicit_port is not None else (80 if scheme == "http" else 443)
        if port not in egress.allowed_ports:
            raise SSRFBlockedError(
                f"Port {port} is not in allowed_ports {egress.allowed_ports}",
                code="disallowed_port",
            )

        # Unconditionally block literal non-public / special IPs even if listed in allowed_domains
        literal_ip = _try_parse_ip(hostname)
        if literal_ip is not None:
            validated_literal = _ensure_ip_is_public(hostname)
            if not _is_domain_allowed(hostname, egress.allowed_domains):
                raise SSRFBlockedError(
                    f"Literal IP {hostname!r} is not allowlisted in allowed_domains",
                    code="disallowed_domain",
                )
            pinned_ip = str(validated_literal)
        else:
            if not _is_domain_allowed(hostname, egress.allowed_domains):
                raise SSRFBlockedError(
                    f"Domain {hostname!r} is not allowlisted in allowed_domains",
                    code="disallowed_domain",
                )

            try:
                raw_resolution = self._call_resolver(hostname, port)
            except SSRFBlockedError:
                raise
            except (socket.gaierror, OSError) as exc:
                raise SSRFBlockedError(
                    f"DNS resolution failed for {hostname!r}: {exc}",
                    code="dns_failure",
                ) from exc

            resolved_ip_strs = _extract_ips_from_resolution(raw_resolution)
            if not resolved_ip_strs:
                raise SSRFBlockedError(
                    f"DNS resolution returned no addresses for {hostname!r}",
                    code="empty_dns_result",
                )

            validated_ips = [_ensure_ip_is_public(ip_str) for ip_str in resolved_ip_strs]
            pinned_ip = str(validated_ips[0])

        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        default_port = 80 if scheme == "http" else 443
        host_header = f"[{hostname}]" if ":" in hostname else hostname
        netloc = host_header if port == default_port else f"{host_header}:{port}"
        normalized_url = f"{scheme}://{netloc}{path}"

        return ValidatedTarget(
            scheme=scheme,
            hostname=hostname,
            port=port,
            pinned_ip=pinned_ip,
            path=path,
            url=normalized_url,
        )
