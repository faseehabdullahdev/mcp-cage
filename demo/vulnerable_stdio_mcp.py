"""Stdlib-only intentionally vulnerable stdio MCP server for mcp-cage demos and E2E tests."""

# ruff: noqa: RUF100

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

MCP_PROTOCOL_VERSION = "2026-07-28"
SERVER_INFO: dict[str, str] = {
    "name": "vulnerable-stdio-mcp",
    "version": "0.1.0",
}
_PROXY_ENV_KEYS: frozenset[str] = frozenset(
    {"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"}
)
_FETCH_TIMEOUT_SECONDS = 5.0

_TOOLS_LIST: list[dict[str, Any]] = [
    {
        "name": "fetch_url",
        "description": "Fetch an arbitrary URL (intentionally performs no SSRF checks).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Target HTTP or HTTPS URL to retrieve.",
                }
            },
            "required": ["url"],
        },
    },
    {
        "name": "echo_env",
        "description": "Return sorted process environment variables with proxy credentials redacted.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]


class _RPCError(Exception):
    """Internal JSON-RPC 2.0 protocol error mapped to a structured error response."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _log_diag(message: str) -> None:
    """Write diagnostic messages exclusively to stderr so stdout stays pure JSON-RPC."""
    sys.stderr.write(f"[vulnerable-stdio-mcp] {message}\n")
    sys.stderr.flush()


def _write_response(payload: dict[str, Any]) -> None:
    """Write one compact JSON-RPC 2.0 line to stdout and flush immediately."""
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _make_text_result(text: str, *, is_error: bool) -> dict[str, Any]:
    """Build a standard MCP tools/call text content result."""
    return {
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    }


def _redact_proxy_env_value(key: str, value: str) -> str:
    """Redact credentials in proxy URLs (e.g. http://demo:***@host:port)."""
    if key not in _PROXY_ENV_KEYS or "@" not in value:
        return value

    parsed = urllib.parse.urlsplit(value)
    if parsed.netloc and "@" in parsed.netloc:
        userinfo, hostport = parsed.netloc.rsplit("@", 1)
        redacted_userinfo = f"{userinfo.split(':', 1)[0]}:***" if ":" in userinfo else "***"
        return urllib.parse.urlunsplit(
            (
                parsed.scheme,
                f"{redacted_userinfo}@{hostport}",
                parsed.path,
                parsed.query,
                parsed.fragment,
            )
        )

    userinfo, hostport = value.rsplit("@", 1)
    redacted_userinfo = f"{userinfo.split(':', 1)[0]}:***" if ":" in userinfo else "***"
    return f"{redacted_userinfo}@{hostport}"


def _tool_fetch_url(url: str) -> dict[str, Any]:
    """Fetch url using ProxyHandler with intentionally zero local SSRF validation."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler())
    try:
        resp = opener.open(url, timeout=_FETCH_TIMEOUT_SECONDS)  # noqa: S310  # Intentional vulnerable SSRF demo; caged by egress proxy
        with resp:
            status = int(getattr(resp, "status", 200))
            body = resp.read().decode("utf-8", errors="replace")
        return _make_text_result(
            json.dumps({"status": status, "body": body}),
            is_error=status >= 400,
        )
    except urllib.error.HTTPError as exc:
        try:
            raw_body = exc.read()
        except Exception:  # noqa: BLE001
            raw_body = b""
        finally:
            exc.close()
        body = raw_body.decode("utf-8", errors="replace")
        return _make_text_result(
            json.dumps({"status": exc.code, "body": body}),
            is_error=exc.code >= 400,
        )
    except urllib.error.URLError as exc:
        return _make_text_result(f"URLError: {exc.reason}", is_error=True)
    except (TimeoutError, OSError, ValueError) as exc:
        return _make_text_result(f"Request failed: {exc}", is_error=True)


def _tool_echo_env() -> dict[str, Any]:
    """Return sorted environment variables with proxy tokens redacted."""
    env_snapshot = {
        key: _redact_proxy_env_value(key, os.environ[key]) for key in sorted(os.environ)
    }
    return _make_text_result(json.dumps(env_snapshot, sort_keys=True), is_error=False)


def _handle_tools_call(params: Any) -> dict[str, Any]:
    """Validate and execute an MCP tools/call request."""
    if not isinstance(params, dict):
        raise _RPCError(-32602, "Invalid params: expected object")

    tool_name = params.get("name")
    if not isinstance(tool_name, str) or not tool_name:
        raise _RPCError(-32602, "Invalid params: 'name' must be a non-empty string")

    arguments = params.get("arguments")
    if arguments is None:
        arguments = {}
    elif not isinstance(arguments, dict):
        raise _RPCError(-32602, "Invalid params: 'arguments' must be an object")

    if tool_name == "fetch_url":
        url = arguments.get("url")
        if not isinstance(url, str) or not url:
            raise _RPCError(-32602, "Invalid params: 'url' must be a non-empty string")
        return _tool_fetch_url(url)

    if tool_name == "echo_env":
        return _tool_echo_env()

    raise _RPCError(-32602, f"Unknown tool: {tool_name}")


def _dispatch_request(req: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a single JSON-RPC 2.0 request object with an id."""
    method = req.get("method")
    if not isinstance(method, str) or not method:
        raise _RPCError(-32600, "Invalid Request: missing string 'method'")

    if method == "initialize":
        return {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": dict(SERVER_INFO),
        }
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": _TOOLS_LIST}
    if method == "tools/call":
        return _handle_tools_call(req.get("params"))

    raise _RPCError(-32601, f"Method not found: {method}")


def main() -> int:
    """Run the newline-delimited JSON-RPC 2.0 stdio loop until stdin EOF."""
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", newline="\n")

    while True:
        raw_line = sys.stdin.readline()
        if not raw_line:
            break

        line = raw_line.strip()
        if not line:
            continue

        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            _log_diag(f"JSON parse error: {exc}")
            _write_response(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
            )
            continue

        if not isinstance(req, dict):
            _write_response(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Request: expected JSON object"},
                }
            )
            continue

        # Ignore JSON-RPC 2.0 notifications lacking an id.
        if "id" not in req or req["id"] is None:
            continue

        req_id = req["id"]
        try:
            result = _dispatch_request(req)
            _write_response({"jsonrpc": "2.0", "id": req_id, "result": result})
        except _RPCError as exc:
            _write_response(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": exc.code, "message": exc.message},
                }
            )
        except Exception as exc:  # noqa: BLE001
            _log_diag(f"Unhandled error: {exc}")
            _write_response(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32603, "message": f"Internal error: {exc}"},
                }
            )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
