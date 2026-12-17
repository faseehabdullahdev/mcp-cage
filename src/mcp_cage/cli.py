"""Typer CLI entry point for mcp-cage."""

from __future__ import annotations

import asyncio
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

import typer
import uvicorn
from fastapi import FastAPI
from rich.console import Console
from rich.markup import escape as escape_markup
from rich.table import Table

from mcp_cage.audit import AuditLogger
from mcp_cage.egress_proxy import EgressProxyServer
from mcp_cage.gateway import create_app
from mcp_cage.netguard import NetGuard, SSRFBlockedError
from mcp_cage.policy import (
    CagePolicy,
    EgressPolicy,
    PolicyViolationError,
    ServerProfile,
    audit_policy,
    load_policy,
)
from mcp_cage.sandbox import SandboxRunner

app = typer.Typer(
    name="mcp-cage",
    help="Zero-trust isolation, execve policy, and anti-SSRF egress guard for MCP servers.",
    no_args_is_help=True,
)


@dataclass(frozen=True, slots=True)
class _RuntimeComponents:
    """Constructed runtime services wired together by the serve command."""

    policy: CagePolicy
    audit: AuditLogger
    egress_proxy: EgressProxyServer
    sandbox: SandboxRunner
    app: FastAPI


def _get_console() -> Console:
    """Return a Rich console sized to avoid column truncation in non-TTY streams."""
    width = None if sys.stdout.isatty() else 180
    return Console(width=width)


def _build_netguard(target_policy: ServerProfile | EgressPolicy) -> NetGuard:
    """Build a NetGuard validator for a server profile or fallback egress policy."""
    return NetGuard(target_policy)


def _print_policy_error(console: Console, exc: PolicyViolationError) -> None:
    """Render a PolicyViolationError safely without Rich swallowing bracketed codes."""
    code = escape_markup(f"[{exc.code}]")
    console.print(f"[bold red]Policy error {code}:[/bold red] {escape_markup(str(exc))}")


def _render_policy_table(policy: CagePolicy) -> Table:
    """Build a Rich summary table describing configured server profiles."""
    table = Table(title=f"mcp-cage Policy (version {escape_markup(policy.version)})")
    table.add_column("Server ID", style="cyan", overflow="fold")
    table.add_column("Image", style="magenta", overflow="fold")
    table.add_column("Argv", overflow="fold")
    table.add_column("Allowed Domains", overflow="fold")
    table.add_column("Allowed Ports", overflow="fold")
    table.add_column("Resources", overflow="fold")

    for server_id, profile in policy.servers.items():
        domains = ", ".join(profile.egress.allowed_domains) or "(none)"
        ports = ", ".join(str(port) for port in profile.egress.allowed_ports) or "(none)"
        resources = (
            f"mem={profile.resources.mem_limit}, "
            f"cpu={profile.resources.nano_cpus}, "
            f"pids={profile.resources.pids_limit}"
        )
        table.add_row(
            escape_markup(server_id),
            escape_markup(profile.image),
            escape_markup(" ".join(profile.argv)),
            escape_markup(domains),
            escape_markup(ports),
            escape_markup(resources),
        )
    return table


def _decision_markup(decision: str) -> str:
    """Style allow/deny decision values for Rich table rendering."""
    safe_decision = escape_markup(decision)
    lowered = decision.lower()
    if lowered in ("allow", "allowed"):
        return f"[green]{safe_decision}[/green]"
    if lowered in ("deny", "denied", "block", "blocked"):
        return f"[red]{safe_decision}[/red]"
    return safe_decision


def _render_audit_table(events: list[dict[str, Any]]) -> Table:
    """Build a Rich table for queried SQLite audit events."""
    table = Table(title="mcp-cage Audit Events")
    table.add_column("ID", justify="right", style="cyan", overflow="fold")
    table.add_column("Timestamp", overflow="fold")
    table.add_column("Event", style="magenta", overflow="fold")
    table.add_column("Server", overflow="fold")
    table.add_column("Decision", overflow="fold")
    table.add_column("Target", overflow="fold")
    table.add_column("Reason", overflow="fold")

    for row in events:
        decision = str(row.get("decision") or "")
        table.add_row(
            escape_markup(str(row.get("id", ""))),
            escape_markup(str(row.get("timestamp", ""))),
            escape_markup(str(row.get("event_type", ""))),
            escape_markup(str(row.get("server_id") or "-")),
            _decision_markup(decision),
            escape_markup(str(row.get("target") or "-")),
            escape_markup(str(row.get("reason") or "-")),
        )
    return table


def _resolve_ssrf_policy(
    policy_path: Path,
    server: str | None,
    console: Console,
) -> ServerProfile | EgressPolicy:
    """Resolve the target egress profile or deny-all fallback for test-ssrf."""
    if not policy_path.exists():
        if server is not None:
            console.print(
                f"[bold red]Error:[/bold red] Policy file not found at "
                f"{escape_markup(str(policy_path))}; cannot look up server "
                f"{escape_markup(repr(server))}."
            )
            raise typer.Exit(code=2)
        console.print(
            f"[yellow]Notice:[/yellow] Policy file {escape_markup(str(policy_path))} not found; "
            "using deny-all EgressPolicy."
        )
        return EgressPolicy()

    try:
        policy = load_policy(policy_path)
    except PolicyViolationError as exc:
        _print_policy_error(console, exc)
        raise typer.Exit(code=1) from exc

    if server is not None:
        profile = policy.servers.get(server)
        if profile is None:
            available = ", ".join(sorted(policy.servers)) or "(none)"
            console.print(
                f"[bold red]Error:[/bold red] Server {escape_markup(repr(server))} not found in "
                f"{escape_markup(str(policy_path))}. "
                f"Available servers: {escape_markup(available)}"
            )
            raise typer.Exit(code=2)
        return profile

    if len(policy.servers) == 1:
        return next(iter(policy.servers.values()))
    if len(policy.servers) > 1:
        available = ", ".join(sorted(policy.servers))
        console.print(
            f"[bold red]Error:[/bold red] Multiple servers configured "
            f"({escape_markup(available)}); specify one with --server / -s."
        )
        raise typer.Exit(code=2)

    return EgressPolicy()


def _build_runtime(
    *,
    policy_path: Path,
    proxy_host: str,
    proxy_port: int,
    proxy_connect_host: str,
    audit_db: Path,
    network: str,
    allowed_origin: list[str] | None,
    require_origin: bool,
    require_mcp_headers: bool,
) -> _RuntimeComponents:
    """Load policy and instantiate audit logger, egress proxy, sandbox, and FastAPI app."""
    policy = load_policy(policy_path)
    audit_logger = AuditLogger(audit_db)
    egress_proxy = EgressProxyServer(
        policy,
        host=proxy_host,
        port=proxy_port,
        audit_logger=audit_logger,
    )
    sandbox = SandboxRunner(
        policy,
        audit_logger=audit_logger,
        proxy_host=proxy_connect_host,
        proxy_port=proxy_port,
        egress_proxy=egress_proxy,
        network_name=network,
    )
    gateway_app = create_app(
        policy,
        sandbox,
        audit=audit_logger,
        allowed_origins=allowed_origin,
        require_origin=require_origin,
        require_mcp_headers=require_mcp_headers,
    )
    return _RuntimeComponents(
        policy=policy,
        audit=audit_logger,
        egress_proxy=egress_proxy,
        sandbox=sandbox,
        app=gateway_app,
    )


async def _serve_async(
    *,
    app: FastAPI,
    egress_proxy: EgressProxyServer,
    host: str,
    port: int,
    log_level: str,
) -> None:
    """Run the async egress proxy alongside the FastAPI gateway Uvicorn server."""
    async with egress_proxy:
        config = uvicorn.Config(app, host=host, port=port, log_level=log_level)
        server = uvicorn.Server(config)
        await server.serve()


@app.command()
def validate(
    policy_path: Annotated[
        Path,
        typer.Argument(help="Path to mcp-cage.yaml"),
    ] = Path("mcp-cage.yaml"),
    strict: Annotated[
        bool,
        typer.Option("--strict", help="Fail if policy audit produces warnings."),
    ] = False,
) -> None:
    """Validate and audit an mcp-cage.yaml policy file."""
    console = _get_console()
    try:
        policy = load_policy(policy_path)
    except PolicyViolationError as exc:
        _print_policy_error(console, exc)
        raise typer.Exit(code=1) from exc

    findings = audit_policy(policy)
    console.print(_render_policy_table(policy))

    if findings:
        for finding in findings:
            console.print(f"[yellow]WARNING:[/yellow] {escape_markup(finding)}")
        if strict:
            console.print(
                f"[bold red]Policy audit failed in strict mode "
                f"({len(findings)} warning(s)).[/bold red]"
            )
            raise typer.Exit(code=1)
        console.print(
            f"[bold green]Policy valid[/bold green] "
            f"({len(policy.servers)} server(s), {len(findings)} warning(s))."
        )
        return

    console.print(
        f"[bold green]Policy valid[/bold green] ({len(policy.servers)} server(s), 0 warnings)."
    )


@app.command("test-ssrf")
def test_ssrf(
    url: Annotated[
        str,
        typer.Argument(help="Target URL to validate against NetGuard."),
    ],
    policy_path: Annotated[
        Path,
        typer.Option("--policy", "-p", help="Path to mcp-cage.yaml"),
    ] = Path("mcp-cage.yaml"),
    server: Annotated[
        str | None,
        typer.Option(
            "--server",
            "-s",
            help="Server ID from policy (defaults to sole server or deny-all if omitted).",
        ),
    ] = None,
) -> None:
    """Test whether an outbound URL passes NetGuard anti-SSRF and allowlist checks."""
    console = _get_console()
    target_policy = _resolve_ssrf_policy(policy_path, server, console)
    guard = _build_netguard(target_policy)

    try:
        validated = guard.validate_url(url)
    except SSRFBlockedError as exc:
        code = escape_markup(f"[{exc.code}]")
        console.print(f"[bold red]BLOCKED[/bold red] {code} {escape_markup(str(exc))}")
        raise typer.Exit(code=1) from exc

    details = escape_markup(
        f"hostname={validated.hostname} "
        f"port={validated.port} "
        f"pinned_ip={validated.pinned_ip} "
        f"url={validated.url}"
    )
    console.print(f"[bold green]ALLOWED[/bold green] {details}")


@app.command()
def serve(
    policy_path: Annotated[
        Path,
        typer.Option(
            "--policy",
            "-p",
            help="Path to mcp-cage.yaml",
            envvar="MCP_CAGE_POLICY",
        ),
    ] = Path("mcp-cage.yaml"),
    host: Annotated[
        str,
        typer.Option("--host", help="HTTP gateway bind host.", envvar="MCP_CAGE_HOST"),
    ] = "127.0.0.1",
    port: Annotated[
        int,
        typer.Option("--port", help="HTTP gateway bind port.", envvar="MCP_CAGE_PORT"),
    ] = 8000,
    proxy_host: Annotated[
        str,
        typer.Option("--proxy-host", help="Egress proxy bind host.", envvar="MCP_CAGE_PROXY_HOST"),
    ] = "127.0.0.1",
    proxy_port: Annotated[
        int,
        typer.Option("--proxy-port", help="Egress proxy bind port.", envvar="MCP_CAGE_PROXY_PORT"),
    ] = 8080,
    proxy_connect_host: Annotated[
        str,
        typer.Option(
            "--proxy-connect-host",
            help="Proxy hostname passed to sandboxed containers.",
            envvar="MCP_CAGE_PROXY_CONNECT_HOST",
        ),
    ] = "host.docker.internal",
    audit_db: Annotated[
        Path,
        typer.Option(
            "--audit-db",
            help="Path to SQLite audit database.",
            envvar="MCP_CAGE_AUDIT_DB",
        ),
    ] = Path("mcp-cage-audit.db"),
    network: Annotated[
        str,
        typer.Option(
            "--network",
            help="Internal Docker network name.",
            envvar="MCP_CAGE_NETWORK",
        ),
    ] = "mcp-cage-internal",
    allowed_origin: Annotated[
        list[str] | None,
        typer.Option("--allowed-origin", help="Additional allowed HTTP Origin header value."),
    ] = None,
    require_origin: Annotated[
        bool,
        typer.Option("--require-origin", help="Reject HTTP requests lacking an Origin header."),
    ] = False,
    require_mcp_headers: Annotated[
        bool,
        typer.Option(
            "--require-mcp-headers",
            help="Require Mcp-Method and Mcp-Name request headers.",
        ),
    ] = False,
    log_level: Annotated[
        str,
        typer.Option("--log-level", help="Uvicorn server log level."),
    ] = "info",
) -> None:
    """Start the hardened mcp-cage HTTP gateway and anti-SSRF egress proxy."""
    console = _get_console()
    try:
        runtime = _build_runtime(
            policy_path=policy_path,
            proxy_host=proxy_host,
            proxy_port=proxy_port,
            proxy_connect_host=proxy_connect_host,
            audit_db=audit_db,
            network=network,
            allowed_origin=allowed_origin,
            require_origin=require_origin,
            require_mcp_headers=require_mcp_headers,
        )
    except PolicyViolationError as exc:
        _print_policy_error(console, exc)
        raise typer.Exit(code=1) from exc

    startup_info = escape_markup(
        f"gateway=http://{host}:{port} "
        f"proxy={proxy_host}:{proxy_port} "
        f"servers={len(runtime.policy.servers)}"
    )
    console.print(f"[bold green]Starting mcp-cage[/bold green] {startup_info}")
    asyncio.run(
        _serve_async(
            app=runtime.app,
            egress_proxy=runtime.egress_proxy,
            host=host,
            port=port,
            log_level=log_level,
        )
    )


@app.command()
def audit(
    db: Annotated[
        Path,
        typer.Option(
            "--db",
            help="Path to SQLite audit database.",
            envvar="MCP_CAGE_AUDIT_DB",
        ),
    ] = Path("mcp-cage-audit.db"),
    limit: Annotated[
        int,
        typer.Option("--limit", min=1, help="Maximum number of events to return."),
    ] = 25,
    event_type: Annotated[
        str | None,
        typer.Option("--event-type", help="Filter events by event_type."),
    ] = None,
    decision: Annotated[
        str | None,
        typer.Option("--decision", help="Filter events by decision."),
    ] = None,
    server: Annotated[
        str | None,
        typer.Option("--server", help="Filter events by server_id."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit events as JSON instead of a Rich table."),
    ] = False,
) -> None:
    """Query and inspect security events from the mcp-cage SQLite audit database."""
    console = _get_console()
    if not db.exists():
        if as_json:
            typer.echo("[]")
        else:
            console.print(f"[yellow]No audit database found at {escape_markup(str(db))}.[/yellow]")
        return

    events = AuditLogger(db).query_events(
        limit=limit,
        event_type=event_type,
        decision=decision,
        server_id=server,
    )
    if as_json:
        typer.echo(json.dumps(events, indent=2))
        return

    if not events:
        console.print(
            f"[yellow]No audit events matched query in {escape_markup(str(db))}.[/yellow]"
        )
        return

    console.print(_render_audit_table(events))
