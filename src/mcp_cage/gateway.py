"""FastAPI Streamable HTTP MCP gateway (2026-07-28 spec compliant)."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from mcp_cage.audit import AuditLogger
from mcp_cage.policy import CagePolicy, PolicyViolationError
from mcp_cage.sandbox import (
    SandboxError,
    SandboxOutputLimitError,
    SandboxRunner,
    SandboxTimeoutError,
    UnknownServerError,
)

MCP_PROTOCOL_VERSION = "2026-07-28"


def _normalize_origin(raw: str) -> str | None:
    """Normalize an HTTP Origin header value to scheme://host[:port], or None if invalid."""
    candidate = raw.strip().rstrip("/").lower()
    if not candidate or candidate in ("null", "*"):
        return None
    if any(ch.isspace() or ord(ch) < 0x20 for ch in candidate):
        return None
    parsed = urlsplit(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        return None
    return f"{parsed.scheme}://{parsed.netloc}"


def _build_allowed_origin_set(
    profile_origins: Sequence[str],
    global_origins: Sequence[str] | None,
) -> set[str]:
    """Build normalized allowed origin set from server profile and gateway config."""
    allowed: set[str] = set()
    for raw in list(profile_origins) + list(global_origins or []):
        normalized = _normalize_origin(raw)
        if normalized is not None:
            allowed.add(normalized)
    return allowed


def _log_gateway_event(
    audit: AuditLogger | None,
    *,
    event_type: str,
    server_id: str | None,
    decision: str,
    reason: str,
    target: str | None = None,
    details: Mapping[str, Any] | None = None,
) -> None:
    if audit is not None:
        audit.log_event(
            event_type,
            server_id=server_id,
            decision=decision,
            reason=reason,
            target=target,
            details=details,
        )


def create_app(
    policy: CagePolicy,
    sandbox: SandboxRunner,
    audit: AuditLogger | None = None,
    allowed_origins: Sequence[str] | None = None,
    *,
    require_origin: bool = False,
    require_mcp_headers: bool = False,
) -> FastAPI:
    """Create the hardened FastAPI Streamable HTTP MCP gateway application."""
    app = FastAPI(title="mcp-cage gateway", version="0.1.0")
    effective_audit = audit if audit is not None else sandbox.audit

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "protocol_version": MCP_PROTOCOL_VERSION,
            "servers": sorted(policy.servers.keys()),
            "server_count": len(policy.servers),
        }

    @app.get("/servers/{server_id}/mcp")
    @app.delete("/servers/{server_id}/mcp")
    async def mcp_method_not_allowed(server_id: str) -> Response:
        del server_id
        return Response(
            content=json.dumps({"detail": "Method Not Allowed. Use POST for Streamable HTTP MCP."}),
            status_code=405,
            headers={"Allow": "POST"},
            media_type="application/json",
        )

    @app.post("/servers/{server_id}/mcp")
    async def mcp_endpoint(server_id: str, request: Request) -> Response:
        profile = policy.servers.get(server_id)
        if profile is None:
            _log_gateway_event(
                effective_audit,
                event_type="TOOL_CALL",
                server_id=server_id,
                decision="DENY",
                reason="Unknown server_id",
            )
            return JSONResponse(
                status_code=404,
                content={"detail": f"Unknown MCP server: {server_id}"},
            )

        # 1. Origin validation (anti-CSRF / anti-DNS-rebinding browser protection)
        raw_origin = request.headers.get("origin")
        server_allowed_origins = _build_allowed_origin_set(profile.allowed_origins, allowed_origins)
        if raw_origin is not None:
            normalized_origin = _normalize_origin(raw_origin)
            if normalized_origin is None or normalized_origin not in server_allowed_origins:
                _log_gateway_event(
                    effective_audit,
                    event_type="TOOL_CALL",
                    server_id=server_id,
                    decision="DENY",
                    reason="Untrusted Origin header",
                    target=raw_origin,
                )
                return JSONResponse(
                    status_code=403,
                    content={"detail": f"Origin {raw_origin!r} is not allowed"},
                )
        elif require_origin:
            _log_gateway_event(
                effective_audit,
                event_type="TOOL_CALL",
                server_id=server_id,
                decision="DENY",
                reason="Missing required Origin header",
            )
            return JSONResponse(
                status_code=403,
                content={"detail": "Origin header is required"},
            )

        # 2. Parse and validate JSON-RPC 2.0 request body
        try:
            raw_body = await request.body()
            body = json.loads(raw_body)
        except (ValueError, UnicodeDecodeError):
            return JSONResponse(
                status_code=400,
                content={"detail": "Request body must be valid UTF-8 JSON"},
            )

        if not isinstance(body, dict):
            return JSONResponse(
                status_code=400,
                content={"detail": "JSON-RPC payload must be a single JSON object"},
            )

        if "jsonrpc" in body and body["jsonrpc"] != "2.0":
            return JSONResponse(
                status_code=400,
                content={"detail": "Unsupported JSON-RPC version; expected '2.0'"},
            )

        body_method = body.get("method")
        if not isinstance(body_method, str) or not body_method.strip():
            return JSONResponse(
                status_code=400,
                content={"detail": "JSON-RPC request must include a non-empty string 'method'"},
            )

        params = body.get("params")
        body_name: str | None = None
        if isinstance(params, dict) and "name" in params:
            raw_name = params.get("name")
            body_name = raw_name if isinstance(raw_name, str) else str(raw_name)

        # 3. Validate Mcp-Method and Mcp-Name headers parity
        mcp_method_header = request.headers.get("mcp-method")
        mcp_name_header = request.headers.get("mcp-name")

        if require_mcp_headers and mcp_method_header is None:
            _log_gateway_event(
                effective_audit,
                event_type="TOOL_CALL",
                server_id=server_id,
                decision="DENY",
                reason="Missing required Mcp-Method header",
                target=body_method,
            )
            return JSONResponse(
                status_code=400,
                content={"detail": "Missing required Mcp-Method header"},
            )

        if mcp_method_header is not None and mcp_method_header.strip() != body_method:
            _log_gateway_event(
                effective_audit,
                event_type="TOOL_CALL",
                server_id=server_id,
                decision="DENY",
                reason="Mcp-Method header mismatch against JSON-RPC body",
                target=body_method,
                details={"mcp_method": mcp_method_header, "body_method": body_method},
            )
            return JSONResponse(
                status_code=403,
                content={"detail": "Mcp-Method header does not match JSON-RPC method"},
            )

        if require_mcp_headers and body_method == "tools/call" and mcp_name_header is None:
            _log_gateway_event(
                effective_audit,
                event_type="TOOL_CALL",
                server_id=server_id,
                decision="DENY",
                reason="Missing required Mcp-Name header for tools/call",
                target=body_name or body_method,
            )
            return JSONResponse(
                status_code=400,
                content={"detail": "Missing required Mcp-Name header"},
            )

        if mcp_name_header is not None:
            cleaned_name_header = mcp_name_header.strip()
            if body_name is None or cleaned_name_header != body_name:
                _log_gateway_event(
                    effective_audit,
                    event_type="TOOL_CALL",
                    server_id=server_id,
                    decision="DENY",
                    reason="Mcp-Name header mismatch against JSON-RPC params.name",
                    target=body_name or body_method,
                    details={"mcp_name": mcp_name_header, "body_name": body_name},
                )
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Mcp-Name header does not match JSON-RPC params.name"},
                )

        # 4. Bridge JSON-RPC request to hardened ephemeral sandbox container
        try:
            rpc_response = await sandbox.call_jsonrpc(server_id, body)
        except UnknownServerError:
            return JSONResponse(
                status_code=404,
                content={"detail": f"Unknown MCP server: {server_id}"},
            )
        except PolicyViolationError as exc:
            _log_gateway_event(
                effective_audit,
                event_type="TOOL_CALL",
                server_id=server_id,
                decision="DENY",
                reason=str(exc),
                target=body_name or body_method,
                details={"method": body_method, "name": body_name, "code": exc.code},
            )
            return JSONResponse(
                status_code=403,
                content={"detail": str(exc)},
            )
        except SandboxTimeoutError as exc:
            _log_gateway_event(
                effective_audit,
                event_type="TOOL_CALL",
                server_id=server_id,
                decision="DENY",
                reason=str(exc),
                target=body_name or body_method,
                details={"method": body_method, "name": body_name},
            )
            return JSONResponse(
                status_code=504,
                content={"detail": str(exc)},
            )
        except (SandboxOutputLimitError, SandboxError) as exc:
            _log_gateway_event(
                effective_audit,
                event_type="TOOL_CALL",
                server_id=server_id,
                decision="DENY",
                reason=str(exc),
                target=body_name or body_method,
                details={"method": body_method, "name": body_name},
            )
            return JSONResponse(
                status_code=502,
                content={"detail": str(exc)},
            )

        _log_gateway_event(
            effective_audit,
            event_type="TOOL_CALL",
            server_id=server_id,
            decision="ALLOW",
            reason=f"method={body_method}",
            target=body_name or body_method,
            details={
                "method": body_method,
                "name": body_name,
                "rpc_id": body.get("id"),
                "mcp_method": mcp_method_header,
                "mcp_name": mcp_name_header,
            },
        )

        if rpc_response is None:
            return Response(status_code=202)
        return JSONResponse(
            content=rpc_response,
            status_code=200,
            media_type="application/json",
        )

    return app
