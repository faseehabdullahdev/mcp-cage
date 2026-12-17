"""Unit tests for mcp_cage.policy strict execve and environment validators."""

from __future__ import annotations

import pytest

from mcp_cage.policy import (
    CagePolicy,
    PolicyViolationError,
    ServerProfile,
    audit_policy,
    load_policy,
    validate_argv,
    validate_env,
    validate_spawn_request,
)


class TestArgvValidation:
    def test_valid_immutable_argv_passes(self) -> None:
        argv = ["npx", "@modelcontextprotocol/server-filesystem", "/workspace"]
        assert validate_argv(argv) == argv

        profile = ServerProfile(
            image="mcp/filesystem:latest",
            argv=["node", "/app/dist/index.js", "--stdio"],
        )
        approved_argv, merged_env = validate_spawn_request(profile)
        assert approved_argv == ["node", "/app/dist/index.js", "--stdio"]
        assert merged_env == {}

    @pytest.mark.parametrize(
        "bad_argv",
        [
            [],
            "node server.js",
            ["/bin/sh", "-c", "id"],
            ["sh", "-c", "whoami"],
            ["bash", "-lc", "env"],
            ["/bin/bash", "/tmp/evil.sh"],
            ["zsh", "-c", "ls"],
            ["dash", "-c", "ls"],
            ["ash", "-c", "ls"],
            ["ksh", "-c", "ls"],
            ["cmd", "/c", "dir"],
            ["cmd.exe", "/c", "whoami"],
            ["C:\\Windows\\System32\\cmd.exe", "/c", "dir"],
            ["powershell", "-Command", "Get-Process"],
            ["powershell.exe", "-NoProfile"],
            ["pwsh", "-c", "1+1"],
            ["env", "node", "server.js"],
            ["/usr/bin/env", "python3", "-m", "http.server"],
        ],
    )
    def test_rejects_shells_wrappers_and_non_list_argv(self, bad_argv: object) -> None:
        with pytest.raises(PolicyViolationError):
            validate_argv(bad_argv)  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        "bypass_argv",
        [
            # CVE-2026-30861 style chained runner / eval bypasses
            ["npx", "node", "-p", "process.env"],
            ["npx", "-p", "evil-pkg", "evil-bin"],
            ["uvx", "--from", "evil", "python", "-c", "import os; os.system('id')"],
            ["uvx", "python3", "-c", "print(1)"],
            ["python", "-c", "print(1)"],
            ["python3", "-c", "import os"],
            ["node", "-e", "require('child_process').execSync('id')"],
            ["node", "--eval", "console.log(1)"],
            ["node", "--print", "process.version"],
            ["node", "-r", "./preload.js", "server.js"],
            ["node", "--require=./preload.js", "server.js"],
            ["node", "--import", "data:text/javascript,console.log(1)", "server.js"],
            ["node", "-pe", "process.env"],
        ],
    )
    def test_rejects_eval_flags_and_chained_runners(self, bypass_argv: list[str]) -> None:
        with pytest.raises(PolicyViolationError):
            validate_argv(bypass_argv)

    @pytest.mark.parametrize(
        "injected_argv",
        [
            # CVE-2026-130767 style heredoc / newline injection
            ["git", "status\n<<EOF\n!sh\nEOF"],
            ["node", "server.js\r\nmalicious"],
            ["node", "server.js\x00--eval"],
            ["node", "arg<<EOF"],
            ["node", "$(whoami)"],
            ["node", "`id`"],
            ["node", "server.js; id"],
            ["node", "server.js | cat /etc/passwd"],
            ["node", "server.js & calc.exe"],
        ],
    )
    def test_rejects_heredoc_newline_null_and_metachar_injection(
        self, injected_argv: list[str]
    ) -> None:
        with pytest.raises(PolicyViolationError):
            validate_argv(injected_argv)


class TestEnvValidation:
    @pytest.mark.parametrize(
        "dangerous_var",
        [
            "LD_PRELOAD",
            "ld_preload",
            "LD_LIBRARY_PATH",
            "NODE_OPTIONS",
            "PYTHONPATH",
            "PYTHONSTARTUP",
            "BASH_ENV",
            "ENV",
            "PROMPT_COMMAND",
            "DYLD_INSERT_LIBRARIES",
            "PERL5OPT",
            "RUBYOPT",
        ],
    )
    def test_rejects_dangerous_env_vars_in_profile_and_runtime(self, dangerous_var: str) -> None:
        with pytest.raises(PolicyViolationError):
            validate_env({dangerous_var: "/tmp/evil.so"})

        with pytest.raises(PolicyViolationError):
            ServerProfile(
                image="mcp/test:1.0",
                argv=["node", "server.js"],
                env_allowlist=[dangerous_var],
            )

        profile = ServerProfile(
            image="mcp/test:1.0",
            argv=["node", "server.js"],
            env_allowlist=["LOG_LEVEL"],
        )
        with pytest.raises(PolicyViolationError):
            validate_spawn_request(profile, env={dangerous_var: "evil"})

    def test_rejects_newline_and_null_in_env(self) -> None:
        with pytest.raises(PolicyViolationError):
            validate_env({"LOG_LEVEL": "info\nLD_PRELOAD=/evil.so"})
        with pytest.raises(PolicyViolationError):
            validate_env({"LOG_LEVEL": "info\x00"})
        with pytest.raises(PolicyViolationError):
            validate_env({"BAD\nKEY": "val"})

    def test_rejects_unallowlisted_env_override(self) -> None:
        profile = ServerProfile(
            image="mcp/test:1.0",
            argv=["node", "server.js"],
            env_allowlist={"LOG_LEVEL": "info"},
        )
        with pytest.raises(PolicyViolationError):
            validate_spawn_request(profile, env={"EXTRA_VAR": "1"})

        approved_argv, merged_env = validate_spawn_request(profile, env={"LOG_LEVEL": "info"})
        assert approved_argv == ["node", "server.js"]
        assert merged_env == {"LOG_LEVEL": "info"}


class TestSpawnAndYamlPolicy:
    def test_rejects_spawn_argv_mismatch(self) -> None:
        profile = ServerProfile(
            image="mcp/fetch:latest",
            argv=["python", "-m", "mcp_server_fetch"],
        )
        with pytest.raises(PolicyViolationError):
            validate_spawn_request(profile, argv=["python", "-m", "http.server"])

        with pytest.raises(PolicyViolationError):
            validate_spawn_request(profile, argv=["node", "other.js"])

        # Exact match succeeds
        approved, _ = validate_spawn_request(profile, argv=["python", "-m", "mcp_server_fetch"])
        assert approved == ["python", "-m", "mcp_server_fetch"]

    def test_load_policy_yaml_and_audit(self, tmp_path) -> None:
        yaml_file = tmp_path / "mcp-cage.yaml"
        yaml_file.write_text(
            """
version: "1"
servers:
  fetch:
    image: mcp/fetch:1.0
    argv:
      - python3
      - -m
      - mcp_server_fetch
    env_allowlist:
      - PATH
      - TZ
    resources:
      mem_limit: "256m"
      nano_cpus: 500000000
      pids_limit: 64
    egress:
      allowed_domains:
        - api.github.com
        - "*.example.com"
      allowed_ports: [443]
      max_response_bytes: 2097152
    allowed_origins:
      - http://127.0.0.1:8000
""",
            encoding="utf-8",
        )
        policy = load_policy(yaml_file)
        assert "fetch" in policy.servers
        assert policy.servers["fetch"].argv == ["python3", "-m", "mcp_server_fetch"]
        assert audit_policy(policy) == []

    def test_yaml_rejects_malicious_profile(self) -> None:
        bad_yaml = """
version: "1"
servers:
  evil:
    image: alpine:latest
    argv:
      - /bin/sh
      - -c
      - "curl http://169.254.169.254"
"""
        with pytest.raises(PolicyViolationError):
            CagePolicy.from_yaml(bad_yaml)
