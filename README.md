# mcp-cage

Zero-trust runtime isolation, strict `execve` policy enforcement, and anti-SSRF egress guard for Model Context Protocol (MCP) servers.

`mcp-cage` places untrusted stdio MCP servers behind a hardened FastAPI Streamable HTTP gateway, spawns each JSON-RPC 2.0 invocation inside an ephemeral locked-down Docker container on an `internal: true` network, forces all outbound traffic through an authenticated HTTP/HTTPS `CONNECT` egress proxy, and pins upstream connections to validated public IP addresses via `NetGuard`.

## Architecture

```mermaid
flowchart LR
    C["MCP Client"] -->|"Streamable HTTP POST (Origin + Header Checks)"| GW["FastAPI Gateway (src/mcp_cage/gateway.py)"]
    GW -->|"Validated JSON-RPC 2.0 over stdio"| SB["Ephemeral Sandbox Container (internal=True, cap_drop=ALL, read_only, 65532:65532)"]
    SB -->|"HTTP_PROXY / HTTPS_PROXY (per-server token)"| EP["Authenticated Egress Proxy (src/mcp_cage/egress_proxy.py)"]
    EP -->|"Single-resolve + SSRF check"| NG["NetGuard IP-Pinned Upstream (src/mcp_cage/netguard.py)"]
    GW -->|"Security events"| AU["SQLite Audit Log (src/mcp_cage/audit.py)"]
    SB -->|"Lifecycle events"| AU
    EP -->|"Egress decisions"| AU
```

### Core Modules

- `src/mcp_cage/policy.py` — Immutable Pydantic policy loader (`CagePolicy`, `ServerProfile`, `ResourceLimits`, `EgressPolicy`), strict `argv` / `env` validation (`validate_argv`, `validate_env`, `validate_spawn_request`), and policy auditing (`audit_policy`).
- `src/mcp_cage/sandbox.py` — Ephemeral Docker orchestrator (`SandboxRunner`, `DockerContainerBackend`, `ContainerSpec`) enforcing `read_only=True`, `cap_drop=["ALL"]`, `security_opt=["no-new-privileges:true"]`, `user="65532:65532"`, `network_internal=True`, resource limits, and JSON-RPC 2.0 stdio framing with output-size and timeout bounds.
- `src/mcp_cage/netguard.py` — Anti-SSRF validator and single-resolution IP pinner (`NetGuard`, `ValidatedTarget`) blocking loopback, RFC 1918, CGNAT, link-local / cloud metadata (`169.254.0.0/16`), multicast/reserved IPv4/IPv6 ranges, IPv4-mapped/6to4/Teredo embedded addresses, non-HTTP(S) schemes, and non-allowlisted domains/ports.
- `src/mcp_cage/egress_proxy.py` — Async HTTP + HTTPS `CONNECT` proxy (`EgressProxyServer`) requiring per-server credentials, rejecting HTTP request smuggling, stripping hop-by-hop headers, re-validating HTTP `3xx` redirect targets, capping response sizes (`max_response_bytes`), and connecting directly to `pinned_ip`.
- `src/mcp_cage/gateway.py` — Streamable HTTP MCP gateway (`create_app`, protocol version `2026-07-28`) exposing `GET /health` and `POST /servers/{server_id}/mcp` with `Origin` allowlisting and `Mcp-Method` / `Mcp-Name` header parity checks.
- `src/mcp_cage/audit.py` — Persistent SQLite audit trail (`AuditLogger`) in the `audit_events` table.
- `src/mcp_cage/cli.py` — Typer CLI (`mcp-cage`) providing `validate`, `test-ssrf`, `serve`, and `audit`.

## Threat Model & CVE Mitigations

| CVE / Class | Attack Vector | `mcp-cage` Mitigation | Enforcement Point |
| :--- | :--- | :--- | :--- |
| **CVE-2026-30861** | Chained package runners (`npx`, `uvx`, `bunx`, `pnpx`, `pipx`, `dlx`) or interpreter eval flags (`-e`, `-p`, `-c`, `--eval`, `--import`, `--require`) | Blocks shell/wrapper binaries, eval/bypass flags (including combined short flags like `-pe`), and chained interpreters inside runners; rejects runtime `argv` overrides before container spawn | `policy.validate_argv`, `policy.validate_spawn_request` |
| **CVE-2026-130767** | Heredoc (`<<`), newline/NUL injection, command substitution (`$(...)`, `` ` ``), shell metacharacters (`;`, `\|`, `&`), and `LD_PRELOAD` / `NODE_OPTIONS` / `PYTHONPATH` / `BASH_ENV` injection | Rejects control characters and shell metacharacters in every `argv` element; enforces strict `env_allowlist` and blocks `DANGEROUS_ENV_VARS` with zero container spawns | `policy.validate_argv`, `policy.validate_env`, `sandbox.SandboxRunner` |
| **CVE-2026-145373** / **CVE-2026-77245** | MCP fetch-tool SSRF targeting cloud metadata (`169.254.169.254`), localhost, private networks, IPv6-mapped loopbacks (`[::ffff:127.0.0.1]`), or `302` redirects to internal targets | Sandbox runs on `internal: true` Docker network with forced proxy env vars; `EgressProxyServer` validates initial and `3xx` redirect targets via `NetGuard` against domain/port allowlists and public IP rules | `sandbox.build_container_spec`, `netguard.NetGuard`, `egress_proxy.EgressProxyServer` |
| **CVE-2026-30858** | DNS rebinding TOCTOU attacks and browser-based CSRF / local gateway rebinding via cross-origin requests | `NetGuard` performs single DNS resolution and `EgressProxyServer` connects directly to `pinned_ip`; gateway validates HTTP `Origin` headers against `allowed_origins` before spawning containers | `netguard.NetGuard`, `egress_proxy.EgressProxyServer`, `gateway.create_app` |

## Quickstart & Installation

Requires Python 3.12+ and Docker (for container isolation mode).

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell:
# .\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
```

Validate the bundled policy file:

```bash
mcp-cage validate mcp-cage.yaml
```

## CLI Reference

Entry point: `mcp-cage` (`mcp_cage.cli:app`).

### `mcp-cage validate`

Validate and audit an `mcp-cage.yaml` policy file.

```bash
mcp-cage validate [POLICY_PATH] [--strict]
```

- `POLICY_PATH` — Path to policy YAML (default: `mcp-cage.yaml`).
- `--strict` — Exit with code `1` if `audit_policy` emits warnings (default: `false`).

### `mcp-cage test-ssrf`

Test whether an outbound URL passes `NetGuard` anti-SSRF and allowlist checks.

```bash
mcp-cage test-ssrf URL [--policy PATH | -p PATH] [--server ID | -s ID]
```

- `URL` — Target URL to validate.
- `--policy`, `-p` — Path to `mcp-cage.yaml` (default: `mcp-cage.yaml`; falls back to deny-all `EgressPolicy` if omitted and file does not exist).
- `--server`, `-s` — Server ID from policy (defaults to sole server when only one is configured).

### `mcp-cage serve`

Start the hardened Streamable HTTP gateway and authenticated anti-SSRF egress proxy.

```bash
mcp-cage serve [OPTIONS]
```

| Option | Env Var | Default | Description |
| :--- | :--- | :--- | :--- |
| `--policy`, `-p` | `MCP_CAGE_POLICY` | `mcp-cage.yaml` | Path to policy YAML file |
| `--host` | `MCP_CAGE_HOST` | `127.0.0.1` | HTTP gateway bind host |
| `--port` | `MCP_CAGE_PORT` | `8000` | HTTP gateway bind port |
| `--proxy-host` | `MCP_CAGE_PROXY_HOST` | `127.0.0.1` | Egress proxy bind host |
| `--proxy-port` | `MCP_CAGE_PROXY_PORT` | `8080` | Egress proxy bind port |
| `--proxy-connect-host` | `MCP_CAGE_PROXY_CONNECT_HOST` | `host.docker.internal` | Proxy hostname injected into sandbox containers |
| `--audit-db` | `MCP_CAGE_AUDIT_DB` | `mcp-cage-audit.db` | Path to SQLite audit database |
| `--network` | `MCP_CAGE_NETWORK` | `mcp-cage-internal` | Internal Docker network name (`internal=true`) |
| `--allowed-origin` | — | `None` | Additional allowed HTTP `Origin` value (repeatable) |
| `--require-origin` | — | `false` | Reject HTTP requests missing an `Origin` header |
| `--require-mcp-headers` | — | `false` | Require `Mcp-Method` and `Mcp-Name` headers |
| `--log-level` | — | `info` | Uvicorn log level |

### `mcp-cage audit`

Query and inspect security events from the SQLite audit database.

```bash
mcp-cage audit [OPTIONS]
```

| Option | Env Var | Default | Description |
| :--- | :--- | :--- | :--- |
| `--db` | `MCP_CAGE_AUDIT_DB` | `mcp-cage-audit.db` | Path to SQLite audit database |
| `--limit` | — | `25` | Maximum number of events returned (`>= 1`) |
| `--event-type` | — | `None` | Filter by `event_type` (e.g. `BLOCKED_SPAWN`, `EGRESS`, `TOOL_CALL`) |
| `--decision` | — | `None` | Filter by `decision` (`ALLOW`, `DENY`, `INFO`) |
| `--server` | — | `None` | Filter by `server_id` |
| `--json` | — | `false` | Emit JSON array instead of a Rich table |

## `mcp-cage.yaml` Schema

Top-level `CagePolicy` fields (extra unknown keys are forbidden):

- `version`: Policy schema version string (default: `"1"`).
- `servers`: Mapping of `<server_id>` to `ServerProfile`:
  - `image` *(required)*: Container image name/tag for the MCP server.
  - `argv` *(required)*: Non-empty list of executable and arguments (never a shell string).
  - `env_allowlist`: List of allowed variable names or fixed `key: value` mapping (default: `["PATH", "HOME", "LANG", "LC_ALL", "TZ"]`).
  - `resources`:
    - `mem_limit`: Docker memory limit string (default: `"256m"`).
    - `nano_cpus`: CPU quota in nanocpus, `> 0` (default: `500000000`).
    - `pids_limit`: Max container PIDs, `> 0` (default: `64`).
  - `egress`:
    - `allowed_domains`: Explicit hostnames or subdomain wildcards like `*.example.com` (default: `[]`, deny-all).
    - `allowed_ports`: Permitted TCP destination ports in `1..65535` (default: `[80, 443]`).
    - `max_response_bytes`: Maximum upstream response body size in bytes (default: `2097152`).
  - `allowed_origins`: Allowed browser `Origin` headers (default: `[]`).

Example (`mcp-cage.yaml`):

```yaml
version: "1"
servers:
  demo:
    image: mcp-cage-demo:latest
    argv:
      - python3
      - /app/vulnerable_stdio_mcp.py
    env_allowlist:
      - PATH
      - LANG
      - LC_ALL
      - TZ
      - PYTHONUNBUFFERED
    resources:
      mem_limit: "128m"
      nano_cpus: 500000000
      pids_limit: 32
    egress:
      allowed_domains:
        - example.com
        - api.github.com
        - httpbin.org
      allowed_ports:
        - 80
        - 443
      max_response_bytes: 2097152
    allowed_origins:
      - http://127.0.0.1:8000
      - http://localhost:8000
```

## Live Docker Demo

The repository includes `demo/vulnerable_stdio_mcp.py` — an intentionally SSRF-vulnerable stdio MCP server (`fetch_url` and `echo_env` tools) packaged via `demo/Dockerfile.demo`.

1. **Build the demo MCP server image (`mcp-cage-demo:latest`):**

   ```bash
   docker compose --profile demo-build build demo-builder
   # or directly:
   docker build -f demo/Dockerfile.demo -t mcp-cage-demo:latest .
   ```

2. **Configure Docker socket permissions (Linux hosts):**

   The `mcp-cage` container runs as non-root `10001:10001` (`mcpcage`) and spawns sandboxed containers via `/var/run/docker.sock`. On Linux hosts where the socket is owned by a `docker` group, uncomment `group_add` in `docker-compose.yml` with your host `docker` GID (e.g. `stat -c '%g' /var/run/docker.sock`).

3. **Start the `mcp-cage` gateway and egress proxy:**

   ```bash
   docker compose up --build
   ```

4. **Check gateway health:**

   ```bash
   curl -s http://127.0.0.1:8000/health
   ```

5. **Call an allowlisted domain through `fetch_url` (allowed by `NetGuard`):**

   ```bash
   curl -s -X POST http://127.0.0.1:8000/servers/demo/mcp \
     -H "Content-Type: application/json" \
     -H "Origin: http://127.0.0.1:8000" \
     -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch_url","arguments":{"url":"http://example.com/"}}}'
   ```

6. **Attempt an SSRF attack targeting cloud metadata (blocked by `NetGuard` with `403`):**

   ```bash
   curl -s -X POST http://127.0.0.1:8000/servers/demo/mcp \
     -H "Content-Type: application/json" \
     -H "Origin: http://127.0.0.1:8000" \
     -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch_url","arguments":{"url":"http://169.254.169.254/latest/meta-data/"}}}'
   ```

7. **Inspect the SQLite audit log:**

   ```bash
   docker compose exec mcp-cage mcp-cage audit --db /var/lib/mcp-cage/audit.db
   ```

## Development & Verification

```bash
ruff check .
ruff format --check .
pytest -v
docker compose config -q
```

## License

[MIT](LICENSE)
