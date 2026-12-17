"""Unit tests for mcp_cage.cli Typer commands."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import pytest
import uvicorn
from fastapi import FastAPI
from typer.testing import CliRunner

from mcp_cage import cli
from mcp_cage.audit import AuditLogger
from mcp_cage.cli import _build_runtime, _serve_async, app
from mcp_cage.egress_proxy import EgressProxyServer
from mcp_cage.policy import CagePolicy

runner = CliRunner()
REPO_ROOT = Path(__file__).resolve().parent.parent
REPO_POLICY = REPO_ROOT / "mcp-cage.yaml"


def _write_policy(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    return path


def _fake_dns_93_184_216_34(
    host: str,
    port: int,
    *args: Any,
    **kwargs: Any,
) -> list[tuple[Any, ...]]:
    del host, args, kwargs
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


class TestValidateCommand:
    def test_validate_passes_on_repo_policy(self) -> None:
        result = runner.invoke(app, ["validate", str(REPO_POLICY)])
        assert result.exit_code == 0, result.output
        assert "demo" in result.stdout
        assert "mcp-cage-demo:latest" in result.stdout
        assert "example.com" in result.stdout
        assert "Policy valid" in result.stdout

    def test_validate_fails_on_missing_file(self, tmp_path: Path) -> None:
        missing = tmp_path / "does-not-exist.yaml"
        result = runner.invoke(app, ["validate", str(missing)])
        assert result.exit_code == 1
        assert "policy_not_found" in result.stdout

    @pytest.mark.parametrize(
        "malicious_yaml",
        [
            """
version: "1"
servers:
  evil:
    image: alpine:latest
    argv: ["/bin/sh", "-c", "id"]
""",
            """
version: "1"
servers:
  evil:
    image: node:20
    argv: ["node", "-e", "console.log(1)"]
""",
            """
version: "1"
servers:
  evil:
    image: python:3.12
    argv: ["python3", "/app/server.py"]
    env_allowlist: ["PATH", "LD_PRELOAD"]
""",
        ],
    )
    def test_validate_fails_on_malicious_policy(self, tmp_path: Path, malicious_yaml: str) -> None:
        policy_file = _write_policy(tmp_path / "bad.yaml", malicious_yaml)
        result = runner.invoke(app, ["validate", str(policy_file)])
        assert result.exit_code == 1

    def test_validate_strict_fails_on_audit_warnings(self, tmp_path: Path) -> None:
        warning_yaml = """
version: "1"
servers:
  loose:
    image: mcp-cage-demo:latest
    argv: ["python3", "/app/server.py"]
    egress:
      allowed_domains: ["*.com"]
      max_response_bytes: 104857600
"""
        policy_file = _write_policy(tmp_path / "warn.yaml", warning_yaml)

        non_strict = runner.invoke(app, ["validate", str(policy_file)])
        assert non_strict.exit_code == 0, non_strict.output
        assert "WARNING" in non_strict.stdout
        assert "[loose]" in non_strict.stdout
        assert "Policy valid" in non_strict.stdout

        strict = runner.invoke(app, ["validate", str(policy_file), "--strict"])
        assert strict.exit_code == 1
        assert "WARNING" in strict.stdout
        assert "[loose]" in strict.stdout
        assert "strict mode" in strict.stdout


class TestSSRFCommand:
    @pytest.mark.parametrize(
        ("blocked_url", "expected_code"),
        [
            ("http://169.254.169.254/latest/meta-data/", "blocked_ip_range"),
            ("http://127.0.0.1/admin", "blocked_ip_range"),
            ("http://[::ffff:127.0.0.1]/", "blocked_ip_range"),
            ("file:///etc/passwd", "forbidden_scheme"),
            ("https://evil.unauthorized.org/exfiltrate", "disallowed_domain"),
        ],
    )
    def test_ssrf_blocks_dangerous_and_disallowed_targets(
        self, blocked_url: str, expected_code: str
    ) -> None:
        result = runner.invoke(
            app,
            ["test-ssrf", blocked_url, "--policy", str(REPO_POLICY)],
        )
        assert result.exit_code == 1
        assert "BLOCKED" in result.stdout
        assert f"[{expected_code}]" in result.stdout

    def test_ssrf_allows_allowlisted_domain_and_prints_pinned_ip(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(socket, "getaddrinfo", _fake_dns_93_184_216_34)
        result = runner.invoke(
            app,
            ["test-ssrf", "https://example.com/resource", "--policy", str(REPO_POLICY)],
        )
        assert result.exit_code == 0, result.output
        assert "ALLOWED" in result.stdout
        assert "93.184.216.34" in result.stdout
        assert "example.com" in result.stdout
        assert "https://example.com/resource" in result.stdout

    def test_ssrf_multi_server_requires_server_flag_and_selects_profile(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(socket, "getaddrinfo", _fake_dns_93_184_216_34)
        multi_yaml = """
version: "1"
servers:
  alpha:
    image: mcp/alpha:1.0
    argv: ["python3", "/app/alpha.py"]
    egress:
      allowed_domains: ["example.com"]
  beta:
    image: mcp/beta:1.0
    argv: ["python3", "/app/beta.py"]
    egress:
      allowed_domains: ["api.github.com"]
"""
        policy_file = _write_policy(tmp_path / "multi.yaml", multi_yaml)

        no_server = runner.invoke(
            app,
            ["test-ssrf", "https://example.com/", "--policy", str(policy_file)],
        )
        assert no_server.exit_code == 2
        assert "alpha" in no_server.stdout
        assert "beta" in no_server.stdout

        unknown_server = runner.invoke(
            app,
            [
                "test-ssrf",
                "https://example.com/",
                "--policy",
                str(policy_file),
                "--server",
                "gamma",
            ],
        )
        assert unknown_server.exit_code == 2

        beta_allowed = runner.invoke(
            app,
            [
                "test-ssrf",
                "https://api.github.com/zen",
                "--policy",
                str(policy_file),
                "--server",
                "beta",
            ],
        )
        assert beta_allowed.exit_code == 0, beta_allowed.output
        assert "ALLOWED" in beta_allowed.stdout
        assert "93.184.216.34" in beta_allowed.stdout

        beta_blocked = runner.invoke(
            app,
            [
                "test-ssrf",
                "https://example.com/",
                "--policy",
                str(policy_file),
                "--server",
                "beta",
            ],
        )
        assert beta_blocked.exit_code == 1
        assert "BLOCKED" in beta_blocked.stdout

    def test_ssrf_missing_policy_falls_back_to_deny_all(self, tmp_path: Path) -> None:
        missing = tmp_path / "missing.yaml"

        fallback_result = runner.invoke(
            app,
            ["test-ssrf", "https://example.com/", "--policy", str(missing)],
        )
        assert fallback_result.exit_code == 1
        assert "BLOCKED" in fallback_result.stdout

        with_server = runner.invoke(
            app,
            [
                "test-ssrf",
                "https://example.com/",
                "--policy",
                str(missing),
                "--server",
                "demo",
            ],
        )
        assert with_server.exit_code == 2


class TestAuditCommand:
    def test_audit_missing_db_does_not_create_file(self, tmp_path: Path) -> None:
        db_path = tmp_path / "nonexistent" / "audit.db"

        text_res = runner.invoke(app, ["audit", "--db", str(db_path)])
        assert text_res.exit_code == 0, text_res.output
        assert "No audit database found" in text_res.stdout
        assert not db_path.exists()
        assert not db_path.parent.exists()

        json_res = runner.invoke(app, ["audit", "--db", str(db_path), "--json"])
        assert json_res.exit_code == 0, json_res.output
        assert json.loads(json_res.stdout) == []
        assert not db_path.exists()

    def test_audit_table_json_and_filters(self, tmp_path: Path) -> None:
        db_path = tmp_path / "audit.db"
        logger = AuditLogger(db_path)
        logger.log_event(
            "BLOCKED_SPAWN",
            server_id="alpha",
            decision="DENY",
            reason="shell binary forbidden",
            target="/bin/sh",
        )
        logger.log_event(
            "EGRESS_REQUEST",
            server_id="beta",
            decision="ALLOW",
            reason="allowlisted domain",
            target="https://api.github.com/zen",
        )
        logger.log_event(
            "EGRESS_SSRF",
            server_id="alpha",
            decision="DENY",
            reason="metadata blocked",
            target="http://169.254.169.254/latest/meta-data/",
        )

        table_res = runner.invoke(app, ["audit", "--db", str(db_path)])
        assert table_res.exit_code == 0, table_res.output
        assert "BLOCKED_SPAWN" in table_res.stdout
        assert "https://api.github.com/zen" in table_res.stdout
        assert "http://169.254.169.254/latest/meta-data/" in table_res.stdout

        json_res = runner.invoke(
            app,
            [
                "audit",
                "--db",
                str(db_path),
                "--event-type",
                "EGRESS_SSRF",
                "--decision",
                "DENY",
                "--server",
                "alpha",
                "--limit",
                "5",
                "--json",
            ],
        )
        assert json_res.exit_code == 0, json_res.output
        parsed = json.loads(json_res.stdout)
        assert len(parsed) == 1
        assert parsed[0]["event_type"] == "EGRESS_SSRF"
        assert parsed[0]["server_id"] == "alpha"
        assert parsed[0]["decision"] == "DENY"

        limited_res = runner.invoke(app, ["audit", "--db", str(db_path), "--limit", "2", "--json"])
        assert limited_res.exit_code == 0, limited_res.output
        limited = json.loads(limited_res.stdout)
        assert len(limited) == 2
        assert limited[0]["event_type"] == "EGRESS_SSRF"
        assert limited[1]["event_type"] == "EGRESS_REQUEST"


class TestServeCommand:
    def test_serve_fails_on_missing_or_invalid_policy(self, tmp_path: Path) -> None:
        missing = tmp_path / "missing.yaml"
        res_missing = runner.invoke(app, ["serve", "--policy", str(missing)])
        assert res_missing.exit_code == 1

        bad_policy = _write_policy(
            tmp_path / "bad.yaml",
            """
version: "1"
servers:
  bad:
    image: alpine:latest
    argv: ["sh", "-c", "id"]
""",
        )
        res_bad = runner.invoke(app, ["serve", "--policy", str(bad_policy)])
        assert res_bad.exit_code == 1

    def test_serve_constructs_runtime_and_invokes_serve_async(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        captured: dict[str, Any] = {}

        async def fake_serve_async(
            *,
            app: FastAPI,
            egress_proxy: EgressProxyServer,
            host: str,
            port: int,
            log_level: str,
        ) -> None:
            captured["app"] = app
            captured["egress_proxy"] = egress_proxy
            captured["host"] = host
            captured["port"] = port
            captured["log_level"] = log_level

        monkeypatch.setattr(cli, "_serve_async", fake_serve_async)

        audit_db = tmp_path / "serve-audit.db"
        result = runner.invoke(
            app,
            [
                "serve",
                "--policy",
                str(REPO_POLICY),
                "--host",
                "127.0.0.1",
                "--port",
                "9000",
                "--proxy-host",
                "127.0.0.1",
                "--proxy-port",
                "9080",
                "--proxy-connect-host",
                "proxy.internal",
                "--audit-db",
                str(audit_db),
                "--network",
                "custom-internal-net",
                "--allowed-origin",
                "https://studio.example.com",
                "--require-origin",
                "--require-mcp-headers",
                "--log-level",
                "warning",
            ],
        )
        assert result.exit_code == 0, result.output
        assert isinstance(captured["app"], FastAPI)
        assert isinstance(captured["egress_proxy"], EgressProxyServer)
        assert captured["egress_proxy"].host == "127.0.0.1"
        assert captured["egress_proxy"].bound_port == 9080
        assert captured["host"] == "127.0.0.1"
        assert captured["port"] == 9000
        assert captured["log_level"] == "warning"
        assert audit_db.exists()

    def test_build_runtime_wires_components(self, tmp_path: Path) -> None:
        audit_db = tmp_path / "runtime.db"
        runtime = _build_runtime(
            policy_path=REPO_POLICY,
            proxy_host="127.0.0.1",
            proxy_port=0,
            proxy_connect_host="host.docker.internal",
            audit_db=audit_db,
            network="mcp-cage-internal",
            allowed_origin=["http://localhost:3000"],
            require_origin=True,
            require_mcp_headers=True,
        )
        assert isinstance(runtime.policy, CagePolicy)
        assert "demo" in runtime.policy.servers
        assert runtime.sandbox.policy is runtime.policy
        assert runtime.egress_proxy.get_token("demo") is not None
        assert any(route.path == "/health" for route in runtime.app.routes)

    async def test_serve_async_starts_egress_proxy_and_uvicorn(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        runtime = _build_runtime(
            policy_path=REPO_POLICY,
            proxy_host="127.0.0.1",
            proxy_port=0,
            proxy_connect_host="host.docker.internal",
            audit_db=tmp_path / "async.db",
            network="mcp-cage-internal",
            allowed_origin=None,
            require_origin=False,
            require_mcp_headers=False,
        )
        events: dict[str, Any] = {}

        async def fake_uvicorn_serve(self: uvicorn.Server) -> None:
            events["proxy_port_during_serve"] = runtime.egress_proxy.bound_port
            events["host"] = self.config.host
            events["port"] = self.config.port
            events["log_level"] = self.config.log_level

        monkeypatch.setattr(uvicorn.Server, "serve", fake_uvicorn_serve)

        await _serve_async(
            app=runtime.app,
            egress_proxy=runtime.egress_proxy,
            host="127.0.0.1",
            port=8000,
            log_level="info",
        )
        assert events["proxy_port_during_serve"] > 0
        assert events["host"] == "127.0.0.1"
        assert events["port"] == 8000
        assert events["log_level"] == "info"
        assert runtime.egress_proxy.bound_port == 0
