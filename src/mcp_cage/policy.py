"""Strict execve policy engine and validator for mcp-cage."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

DEFAULT_ENV_ALLOWLIST: tuple[str, ...] = ("PATH", "HOME", "LANG", "LC_ALL", "TZ")

SHELL_BINARIES: frozenset[str] = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ash",
        "ksh",
        "csh",
        "tcsh",
        "fish",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
    }
)

BANNED_WRAPPER_BINARIES: frozenset[str] = frozenset(
    {
        "env",
        "env.exe",
        "eval",
        "exec",
        "sudo",
        "su",
        "doas",
        "xargs",
    }
)

PACKAGE_RUNNERS: frozenset[str] = frozenset(
    {
        "npx",
        "npx.cmd",
        "uvx",
        "uvx.exe",
        "bunx",
        "pnpx",
        "pipx",
        "dlx",
    }
)

INTERPRETER_BINARIES: frozenset[str] = frozenset(
    {
        "node",
        "node.exe",
        "nodejs",
        "python",
        "python.exe",
        "python3",
        "python3.exe",
        "perl",
        "ruby",
        "php",
        "lua",
        "deno",
        "bun",
    }
)

FORBIDDEN_EVAL_FLAGS: frozenset[str] = frozenset(
    {
        "-p",
        "-e",
        "--eval",
        "--print",
        "-c",
        "-r",
        "--import",
        "--require",
    }
)

FORBIDDEN_FLAG_PREFIXES: tuple[str, ...] = (
    "--eval=",
    "--print=",
    "--import=",
    "--require=",
    "-e=",
    "-p=",
    "-c=",
    "-r=",
)

SHELL_INJECTION_PATTERNS: tuple[str, ...] = (
    "\n",
    "\r",
    "\x00",
    "<<",
    "$(",
    "`",
    ";",
    "|",
    "&",
)

DANGEROUS_ENV_VARS: frozenset[str] = frozenset(
    {
        "LD_PRELOAD",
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
    }
)

_MEM_LIMIT_RE = re.compile(r"^\d+[bBkKmMgG]?$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class PolicyViolationError(Exception):
    """Raised when a server profile, spawn request, or environment violates policy."""

    def __init__(self, message: str, *, code: str = "policy_violation") -> None:
        super().__init__(message)
        self.code = code


def _binary_basename(token: str) -> str:
    """Return lowercased executable basename across POSIX and Windows path separators."""
    normalized = token.replace("\\", "/").rstrip("/")
    return normalized.rsplit("/", 1)[-1].lower()


def _check_control_and_metachars(value: str, *, context: str) -> None:
    """Reject newlines, null bytes, heredocs, command substitution, and shell metacharacters."""
    for pattern in SHELL_INJECTION_PATTERNS:
        if pattern in value:
            raise PolicyViolationError(
                f"Forbidden character or shell metacharacter {pattern!r} in {context}",
                code="shell_injection",
            )


def _is_forbidden_flag(arg: str) -> bool:
    """Check whether an argv token is a forbidden interpreter eval/bypass flag."""
    if arg in FORBIDDEN_EVAL_FLAGS:
        return True
    if any(arg.startswith(prefix) for prefix in FORBIDDEN_FLAG_PREFIXES):
        return True
    # Catch combined short flags like -pe or -ce on interpreters/runners (e.g. node -pe, sh -ce)
    if arg.startswith("-") and not arg.startswith("--") and len(arg) > 2:
        short_chars = set(arg[1:])
        if short_chars.issubset({"p", "e", "c", "r", "i"}) and bool(
            short_chars & {"p", "e", "c", "r"}
        ):
            return True
    return False


def validate_argv(argv: Sequence[str]) -> list[str]:
    """Strictly validate an immutable execve argv list.

    Rejects string commands, empty lists, shell binaries, wrapper binaries like ``env``,
    interpreter eval/bypass flags (including via chained runners like ``npx``/``uvx``),
    and shell injection sequences (newlines, null bytes, heredocs, metacharacters).
    """
    if isinstance(argv, (str, bytes)) or not isinstance(argv, Sequence):
        raise PolicyViolationError(
            "argv must be a non-empty list of strings, never a shell command string",
            code="invalid_argv_type",
        )
    if len(argv) == 0:
        raise PolicyViolationError("argv allowlist must not be empty", code="empty_argv")

    validated: list[str] = []
    for idx, item in enumerate(argv):
        if not isinstance(item, str):
            raise PolicyViolationError(
                f"argv[{idx}] must be a string, got {type(item).__name__}",
                code="invalid_argv_element",
            )
        if idx == 0 and not item.strip():
            raise PolicyViolationError("argv[0] binary must not be empty", code="empty_binary")
        _check_control_and_metachars(item, context=f"argv[{idx}]")
        validated.append(item)

    head_name = _binary_basename(validated[0])
    if head_name in SHELL_BINARIES:
        raise PolicyViolationError(
            f"Shell binary {validated[0]!r} is forbidden in argv[0]",
            code="forbidden_shell",
        )
    if head_name in BANNED_WRAPPER_BINARIES:
        raise PolicyViolationError(
            f"Wrapper binary {validated[0]!r} is forbidden in argv[0]",
            code="forbidden_wrapper",
        )

    is_runner = head_name in PACKAGE_RUNNERS
    for idx, arg in enumerate(validated[1:], start=1):
        arg_name = _binary_basename(arg)
        if arg_name in SHELL_BINARIES or arg_name in BANNED_WRAPPER_BINARIES:
            raise PolicyViolationError(
                f"Forbidden shell or wrapper binary {arg!r} at argv[{idx}]",
                code="forbidden_chained_shell",
            )
        if _is_forbidden_flag(arg):
            raise PolicyViolationError(
                f"Forbidden interpreter eval/bypass flag {arg!r} at argv[{idx}]",
                code="forbidden_eval_flag",
            )
        if is_runner and arg_name in INTERPRETER_BINARIES:
            raise PolicyViolationError(
                f"Chained interpreter {arg!r} inside runner {validated[0]!r} is forbidden",
                code="forbidden_chained_interpreter",
            )

    return validated


def _validate_env_key(key: str) -> None:
    """Validate a single environment variable name."""
    if not isinstance(key, str) or not key:
        raise PolicyViolationError(
            "Environment variable name must be a non-empty string", code="invalid_env_key"
        )
    if "\n" in key or "\r" in key or "\x00" in key:
        raise PolicyViolationError(
            f"Environment variable name {key!r} contains forbidden control characters",
            code="env_control_char",
        )
    if not _ENV_KEY_RE.match(key):
        raise PolicyViolationError(
            f"Invalid environment variable name {key!r}",
            code="invalid_env_key",
        )
    if key.upper() in DANGEROUS_ENV_VARS:
        raise PolicyViolationError(
            f"Dangerous environment variable {key!r} is forbidden by policy",
            code="dangerous_env_var",
        )


def _validate_env_value(key: str, value: str) -> None:
    """Validate an environment variable value for control characters."""
    if not isinstance(value, str):
        raise PolicyViolationError(
            f"Environment variable {key!r} value must be a string",
            code="invalid_env_value",
        )
    if "\n" in value or "\r" in value or "\x00" in value:
        raise PolicyViolationError(
            f"Environment variable {key!r} value contains forbidden newline or null byte",
            code="env_control_char",
        )


def validate_env(
    env: Mapping[str, str] | Sequence[str],
    allowlist: Mapping[str, str] | Sequence[str] | None = None,
) -> dict[str, str] | list[str]:
    """Validate environment variable names/values against dangerous vars and optional allowlist."""
    allowed_keys: set[str] | None = None
    fixed_values: Mapping[str, str] | None = None

    if allowlist is not None:
        if isinstance(allowlist, Mapping):
            allowed_keys = set(allowlist.keys())
            fixed_values = allowlist
        elif isinstance(allowlist, Sequence) and not isinstance(allowlist, (str, bytes)):
            allowed_keys = set(allowlist)
        else:
            raise PolicyViolationError("Invalid env_allowlist type", code="invalid_env_allowlist")

    if isinstance(env, Mapping):
        result: dict[str, str] = {}
        for k, v in env.items():
            _validate_env_key(k)
            _validate_env_value(k, v)
            if allowed_keys is not None and k not in allowed_keys:
                raise PolicyViolationError(
                    f"Environment variable {k!r} is not in server env_allowlist",
                    code="env_not_allowlisted",
                )
            if fixed_values is not None and k in fixed_values and fixed_values[k] != v:
                raise PolicyViolationError(
                    f"Environment variable {k!r} override does not match fixed allowlist value",
                    code="env_override_mismatch",
                )
            result[k] = v
        return result

    if isinstance(env, Sequence) and not isinstance(env, (str, bytes)):
        validated_keys: list[str] = []
        for k in env:
            _validate_env_key(k)
            if allowed_keys is not None and k not in allowed_keys:
                raise PolicyViolationError(
                    f"Environment variable {k!r} is not in server env_allowlist",
                    code="env_not_allowlisted",
                )
            validated_keys.append(k)
        return validated_keys

    raise PolicyViolationError(
        "env must be a mapping of str->str or list of variable names",
        code="invalid_env_type",
    )


class ResourceLimits(BaseModel):
    """Container resource constraints for an isolated MCP server."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    mem_limit: str = "256m"
    nano_cpus: int = Field(default=500_000_000, gt=0)
    pids_limit: int = Field(default=64, gt=0)

    @field_validator("mem_limit")
    @classmethod
    def _validate_mem_limit(cls, value: str) -> str:
        if not isinstance(value, str) or not _MEM_LIMIT_RE.match(value.strip()):
            raise PolicyViolationError(
                f"Invalid mem_limit {value!r}; expected e.g. '256m' or '1g'",
                code="invalid_mem_limit",
            )
        return value.strip()


class EgressPolicy(BaseModel):
    """Network egress allowlist and response size caps for a server."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    allowed_domains: list[str] = Field(default_factory=list)
    allowed_ports: list[int] = Field(default_factory=lambda: [80, 443])
    max_response_bytes: int = Field(default=2_097_152, gt=0)

    @field_validator("allowed_ports")
    @classmethod
    def _validate_ports(cls, ports: list[int]) -> list[int]:
        for port in ports:
            if not (1 <= port <= 65535):
                raise PolicyViolationError(
                    f"Invalid egress port {port}; must be in 1..65535",
                    code="invalid_port",
                )
        return list(ports)


class ServerProfile(BaseModel):
    """Immutable security profile for a single MCP server."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    image: str
    argv: list[str]
    env_allowlist: dict[str, str] | list[str] = Field(
        default_factory=lambda: list(DEFAULT_ENV_ALLOWLIST)
    )
    resources: ResourceLimits = Field(default_factory=ResourceLimits)
    egress: EgressPolicy = Field(default_factory=EgressPolicy)
    allowed_origins: list[str] = Field(default_factory=list)

    @field_validator("image")
    @classmethod
    def _validate_image(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise PolicyViolationError(
                "Server profile image must be a non-empty string", code="empty_image"
            )
        if any(ch in value for ch in ("\n", "\r", "\x00")):
            raise PolicyViolationError(
                "Server profile image contains control characters", code="invalid_image"
            )
        return value.strip()

    @field_validator("argv", mode="before")
    @classmethod
    def _validate_argv_field(cls, value: Any) -> list[str]:
        return validate_argv(value)

    @field_validator("env_allowlist", mode="before")
    @classmethod
    def _validate_env_allowlist_field(cls, value: Any) -> dict[str, str] | list[str]:
        return validate_env(value)


class CagePolicy(BaseModel):
    """Top-level mcp-cage policy loaded from mcp-cage.yaml."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    version: str = "1"
    servers: dict[str, ServerProfile] = Field(default_factory=dict)

    @field_validator("version", mode="before")
    @classmethod
    def _coerce_version(cls, value: Any) -> str:
        return str(value)

    @model_validator(mode="after")
    def _validate_server_ids(self) -> CagePolicy:
        for server_id in self.servers:
            if not server_id or not server_id.strip():
                raise PolicyViolationError("Server ID must not be empty", code="empty_server_id")
        return self

    @classmethod
    def from_yaml(cls, source: str | os.PathLike[str]) -> CagePolicy:
        """Load and validate a CagePolicy from a YAML file path or YAML string."""
        raw_text: str
        if isinstance(source, os.PathLike) or (
            isinstance(source, str) and "\n" not in source and Path(source).exists()
        ):
            raw_text = Path(source).read_text(encoding="utf-8")
        elif isinstance(source, str):
            raw_text = source
        else:
            raise PolicyViolationError(
                "YAML source must be a path or string", code="invalid_yaml_source"
            )

        try:
            data = yaml.safe_load(raw_text)
        except yaml.YAMLError as exc:
            raise PolicyViolationError(
                f"Failed to parse policy YAML: {exc}", code="yaml_parse_error"
            ) from exc

        if not isinstance(data, dict):
            raise PolicyViolationError(
                "Policy YAML root must be a mapping", code="invalid_yaml_root"
            )

        try:
            return cls.model_validate(data)
        except ValidationError as exc:
            raise PolicyViolationError(
                f"Invalid policy schema: {exc}", code="schema_validation_error"
            ) from exc


def load_policy(path: str | os.PathLike[str]) -> CagePolicy:
    """Load and validate a CagePolicy from a YAML file on disk."""
    policy_path = Path(path)
    if not policy_path.is_file():
        raise PolicyViolationError(f"Policy file not found: {policy_path}", code="policy_not_found")
    return CagePolicy.from_yaml(policy_path)


def validate_spawn_request(
    profile: ServerProfile,
    argv: Sequence[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[list[str], dict[str, str]]:
    """Validate a runtime spawn request against a ServerProfile's immutable allowlists.

    Returns the approved immutable argv copy and validated environment dict.
    """
    approved_argv = validate_argv(profile.argv)
    if argv is not None:
        candidate_argv = validate_argv(argv)
        if candidate_argv != approved_argv:
            raise PolicyViolationError(
                f"Spawn argv {candidate_argv!r} does not match profile immutable argv {approved_argv!r}",
                code="argv_override_rejected",
            )

    if isinstance(profile.env_allowlist, dict):
        merged_env: dict[str, str] = dict(validate_env(profile.env_allowlist))  # type: ignore[arg-type]
    else:
        merged_env = {}

    if env is not None:
        validated_overrides = validate_env(env, allowlist=profile.env_allowlist)
        assert isinstance(validated_overrides, dict)
        merged_env.update(validated_overrides)

    return approved_argv, merged_env


def audit_policy(policy: CagePolicy) -> list[str]:
    """Audit a loaded CagePolicy for weak or risky configurations.

    Returns a list of human-readable warning/error findings (empty if clean).
    """
    findings: list[str] = []
    if not policy.servers:
        findings.append("Policy defines zero servers.")
        return findings

    for server_id, profile in policy.servers.items():
        try:
            validate_argv(profile.argv)
        except PolicyViolationError as exc:
            findings.append(f"[{server_id}] Invalid argv: {exc}")

        try:
            validate_env(profile.env_allowlist)
        except PolicyViolationError as exc:
            findings.append(f"[{server_id}] Invalid env_allowlist: {exc}")

        for domain in profile.egress.allowed_domains:
            d = domain.strip().lower()
            if d == "*" or (d.startswith("*.") and "." not in d[2:]):
                findings.append(f"[{server_id}] Overly broad egress domain wildcard: {domain!r}")

        if profile.egress.max_response_bytes > 50 * 1024 * 1024:
            findings.append(
                f"[{server_id}] High max_response_bytes ({profile.egress.max_response_bytes})"
            )

    return findings
