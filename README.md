# mini-shell-mcp

`mini-shell-mcp` is a zero-dependency Streamable HTTP Model Context Protocol (MCP) server built on Node.js 22+. It exposes three tools (`run_shell`, `read_file`, and `write_file`) and lets you choose built-in OAuth 2.1, generic OIDC, Cloudflare Access, or a static bearer token for authentication.

## Guided install (CLI wizard or AI agent prompts)

Use the zero-dependency setup wizard to generate a hardened `0600` env file for any auth mode (`oauth`, `oidc`, `cf_access`, or `static_bearer`) without echoing secrets to stdout:

```bash
npm run setup
```

Or copy a ready-to-paste guided install prompt for your coding agent:

- **Claude Code:** [`prompts/claude-code.md`](./prompts/claude-code.md)
- **Codex (CLI / App):** [`prompts/codex.md`](./prompts/codex.md)
- **Antigravity:** [`prompts/antigravity.md`](./prompts/antigravity.md)

See [`prompts/README.md`](./prompts/README.md) for the full agent prompt index.

## Quick start

These steps run the server locally in five minutes using built-in OAuth 2.1.

1. Verify that Node.js 22 or newer is installed.

```bash
node --version
```

2. Clone the repository and create a workspace directory.

```bash
git clone https://github.com/your-org/mini-shell-mcp.git
cd mini-shell-mcp
mkdir -p /tmp/mini-shell-workspace
```

3. Generate a signing secret and an owner password.

```bash
export MCP_SIGNING_SECRET="$(openssl rand -base64 48)"
export MCP_OWNER_PASSWORD="$(openssl rand -base64 24)"
```

4. Start the server on loopback.

```bash
MCP_PUBLIC_URL=http://127.0.0.1:8765 \
MCP_ALLOWED_ROOTS=/tmp/mini-shell-workspace \
node src/server.mjs
```

5. Check the health endpoint and confirm that `/mcp` rejects unauthenticated requests.

```bash
curl -s http://127.0.0.1:8765/health
curl -i -X POST http://127.0.0.1:8765/mcp
```

`/health` returns HTTP 200 with `{"status":"ok","service":"mini-shell-mcp"}`. `/mcp` returns HTTP 401 with a `WWW-Authenticate` header.

## Architecture

`mini-shell-mcp` listens on loopback (`127.0.0.1:8765` by default). A TLS-terminating reverse proxy or tunnel sits in front of it and forwards requests to `/mcp`.

```text
MCP client
   |
   | HTTPS
   v
Reverse proxy or tunnel (Caddy, Nginx, Cloudflare Tunnel, Tailscale, ALB)
   |
   | HTTP on 127.0.0.1:8765
   v
mini-shell-mcp
   |-- src/auth/index.mjs  (cf_access, oidc, oauth, static_bearer)
   |-- src/mcp.mjs         (JSON-RPC 2.0 Streamable HTTP)
   |-- src/tools.mjs       (run_shell, read_file, write_file)
   `-- src/audit.mjs       (redacted JSON lines on stderr)
```

## Tools

| Tool | Behavior |
| :--- | :--- |
| `run_shell(command, cwd?, timeout_s?)` | Runs `bash -lc` on Linux and macOS, or `pwsh -NoProfile -NonInteractive -Command` on Windows. Caps `timeout_s` at `MCP_MAX_TIMEOUT_S` and kills the process tree on timeout. Truncates `stdout` and `stderr` to `MCP_MAX_OUTPUT_BYTES` each while keeping valid UTF-8 head and tail slices. Strips `MCP_*`, `CF_ACCESS_*`, and `OIDC_*` variables from child processes. |
| `read_file(path, max_bytes?)` | Reads a UTF-8 file inside `MCP_ALLOWED_ROOTS` (default 64 KiB, hard cap `MCP_MAX_READ_BYTES`). Opens with `O_NOFOLLOW` and `O_NONBLOCK`, rejects symlinks and FIFOs, and verifies the opened file descriptor path via `/proc/self/fd`. |
| `write_file(path, content)` | Creates or overwrites a UTF-8 file inside `MCP_ALLOWED_ROOTS` (hard cap `MCP_MAX_WRITE_BYTES`). Walks and creates parent directories through verified directory file descriptors without following symlinks. |

`read_file` and `write_file` fail closed on platforms without `O_NOFOLLOW` or `/proc/self/fd`, including Windows. `run_shell` works on both Linux and Windows.

Warning: `run_shell` executes commands with the full privileges of the service user. `MCP_ALLOWED_ROOTS` restricts only `read_file` and `write_file`. Read [SECURITY.md](SECURITY.md) before exposing this server.

## Bring your own proxy or IdP

`mini-shell-mcp` does not require a specific cloud vendor or proxy. Pick the authentication modes that match your stack with `MCP_AUTH_MODES`.

- **Caddy or Nginx with built-in OAuth 2.1.** Leave `MCP_AUTH_MODES` unset (or set `MCP_AUTH_MODES=oauth`). The server exposes RFC 9728 protected resource metadata, OAuth 2.1 authorization server metadata, dynamic client registration (`/register`), PKCE `S256` consent (`/authorize`), and token exchange (`/token`). See [examples/caddy/Caddyfile](examples/caddy/Caddyfile) and [examples/nginx/mini-shell-mcp.conf](examples/nginx/mini-shell-mcp.conf).
- **Generic OIDC identity provider.** Set `MCP_AUTH_MODES=oidc` along with `OIDC_ISSUER`, `OIDC_AUDIENCE`, and `OIDC_ALLOWED_EMAILS`. The server validates `RS256` JWTs using `OIDC_JWKS_URL` or discovers `jwks_uri` from `<OIDC_ISSUER>/.well-known/openid-configuration`. Set `OIDC_JWT_HEADER` when a reverse proxy forwards the JWT in a custom header instead of `Authorization: Bearer`. See [examples/oidc/.env.oidc.example](examples/oidc/.env.oidc.example).
- **Cloudflare Access.** Set `MCP_AUTH_MODES=cf_access` with `CF_ACCESS_TEAM_DOMAIN`, `CF_ACCESS_AUD`, and `CF_ACCESS_ALLOWED_EMAILS`. The server verifies `Cf-Access-Jwt-Assertion` against `<CF_ACCESS_TEAM_DOMAIN>/cdn-cgi/access/certs`. See [examples/cloudflare-access/app-template.json](examples/cloudflare-access/app-template.json).
- **Static bearer token.** Set `MCP_AUTH_MODES=static_bearer` and a 32+ character `MCP_STATIC_BEARER_TOKEN` for scripts or machine-to-machine clients behind a private network or TLS proxy.

You can enable more than one mode by passing a comma-separated list, such as `MCP_AUTH_MODES=cf_access,oauth`. When `MCP_AUTH_MODES` is omitted, the server enables `oauth`, and also enables `cf_access` if any `CF_ACCESS_*` variable is set.

## Authentication modes

| Mode | Required variables | Optional variables | Credential source | OAuth endpoints exposed |
| :--- | :--- | :--- | :--- | :--- |
| `oauth` | `MCP_SIGNING_SECRET` (>= 32 chars), `MCP_OWNER_PASSWORD` (>= 12 chars) | `MCP_ACCESS_TOKEN_TTL_S` | `Authorization: Bearer <token>` | Yes (`/register`, `/authorize`, `/token`, `/.well-known/*`) |
| `oidc` | `OIDC_ISSUER`, `OIDC_AUDIENCE`, `OIDC_ALLOWED_EMAILS` | `OIDC_JWKS_URL`, `OIDC_JWT_HEADER` (default `authorization`), `OIDC_EMAIL_CLAIM` (default `email`) | `Authorization: Bearer <jwt>` or custom header | Only if `oauth` is also enabled |
| `cf_access` | `CF_ACCESS_TEAM_DOMAIN`, `CF_ACCESS_AUD`, `CF_ACCESS_ALLOWED_EMAILS` | None | `Cf-Access-Jwt-Assertion` | Only if `oauth` is also enabled |
| `static_bearer` | `MCP_STATIC_BEARER_TOKEN` (>= 32 chars) | None | `Authorization: Bearer <token>` | Only if `oauth` is also enabled |

When multiple modes are active, `/mcp` checks credentials in this order:

1. Dedicated headers: `Cf-Access-Jwt-Assertion` (`cf_access`), then `OIDC_JWT_HEADER` when `oidc` uses a custom header.
2. `Authorization: Bearer <token>`: `oauth`, then `oidc` when `OIDC_JWT_HEADER=authorization`, then `static_bearer`.

When `oauth` is disabled, `/register`, `/authorize`, `/token`, and `/.well-known/*` return HTTP 404, and 401 responses send `WWW-Authenticate: Bearer realm="<MCP_PUBLIC_URL>/mcp"`.

## Production setup

### Linux with systemd

1. Create a dedicated system user and workspace directory.

```bash
sudo useradd --system --create-home --shell /bin/bash mini-shell
sudo install -d -m 750 -o mini-shell -g mini-shell /srv/workspace
```

2. Install the repository and environment file.

```bash
sudo cp -r . /opt/mini-shell-mcp
sudo install -d -m 750 -o root -g mini-shell /etc/mini-shell-mcp
sudo install -m 640 -o root -g mini-shell /opt/mini-shell-mcp/.env.example /etc/mini-shell-mcp/env
sudoedit /etc/mini-shell-mcp/env
```

3. Install and start the unit from [examples/systemd/mini-shell-mcp.service](examples/systemd/mini-shell-mcp.service).

```bash
sudo cp /opt/mini-shell-mcp/examples/systemd/mini-shell-mcp.service /etc/systemd/system/mini-shell-mcp.service
sudo systemctl daemon-reload
sudo systemctl enable --now mini-shell-mcp
curl -s http://127.0.0.1:8765/health
```

The unit sets `ProtectSystem=strict`, `ProtectHome=true`, `NoNewPrivileges=true`, and `ReadWritePaths=-/srv/workspace`. Update `ReadWritePaths` with a systemd drop-in if your `MCP_ALLOWED_ROOTS` or shell tasks need write access to another directory.

### Windows with PowerShell 7

1. Create a configuration directory and copy `.env.example`.

```powershell
New-Item -ItemType Directory -Force C:\ProgramData\mini-shell-mcp | Out-Null
Copy-Item .\.env.example C:\ProgramData\mini-shell-mcp\env
```

2. Edit `C:\ProgramData\mini-shell-mcp\env` with your `MCP_PUBLIC_URL`, `MCP_ALLOWED_ROOTS` (separated by `;`), and authentication settings. Restrict the file ACL so only the service user can read it.

3. Load the variables into the process environment and run `node src\server.mjs` from a scheduled task or Windows service wrapper (such as NSSM or WinSW). Ensure PowerShell 7 (`pwsh`) is on `PATH`, or set `MCP_SHELL_BIN` to the full path of `pwsh.exe`.

## Configuration reference

Copy [.env.example](.env.example) as a starting template. Startup fails with exit code 2 if any required variable is missing or invalid.

| Variable | Default | Notes |
| :--- | :--- | :--- |
| `MCP_PUBLIC_URL` | Required | Public `https://` URL (loopback `http://` allowed for local testing). Used as `issuer` and `<origin>/mcp` resource. |
| `MCP_ALLOWED_ROOTS` | Required | Absolute directory paths separated by `:` on Linux/macOS or `;` on Windows. Every path must exist and be a directory. |
| `MCP_HOST` | `127.0.0.1` | Must be loopback (`127.0.0.1`, `::1`, or `localhost`) unless `MCP_ALLOW_NON_LOOPBACK=1`. |
| `MCP_PORT` | `8765` | Integer from 1 to 65535. |
| `MCP_AUTH_MODES` | `oauth` (plus `cf_access` if `CF_ACCESS_*` set) | Comma-separated subset of `oauth`, `oidc`, `cf_access`, `static_bearer`. |
| `MCP_DEFAULT_TIMEOUT_S` | `30` | Default `run_shell` timeout in seconds (1 to 3600). |
| `MCP_MAX_TIMEOUT_S` | `300` | Hard ceiling for `run_shell` `timeout_s` (1 to 3600). |
| `MCP_MAX_OUTPUT_BYTES` | `20000` | Per-stream truncation ceiling for `stdout` and `stderr` (256 to 1000000). |
| `MCP_MAX_READ_BYTES` | `1048576` | Hard ceiling for `read_file` (1 to 16777216). |
| `MCP_MAX_WRITE_BYTES` | `1048576` | Hard ceiling for `write_file` (1 to 16777216). |
| `MCP_ACCESS_TOKEN_TTL_S` | `3600` | Access token lifetime for built-in OAuth 2.1 in seconds (60 to 86400). |
| `MCP_SHELL_BIN` | `bash` or `pwsh` | Optional shell binary override. |

## Testing

Run the full test suite with Node's built-in test runner.

```bash
npm test
```

The suite binds ephemeral loopback ports, creates temporary directories, and verifies fail-closed config parsing, all four authentication modes, OIDC discovery, PKCE replay protection, path and symlink checks, timeout process-tree cleanup, environment scrubbing, and audit log redaction.

## Known limits

- Stateless JSON-RPC only. `GET /mcp` returns HTTP 405 and there is no SSE stream.
- `read_file` and `write_file` fail closed on Windows because `O_NOFOLLOW` and `/proc/self/fd` are unavailable there.
- Built-in OAuth 2.1 does not issue refresh tokens. Clients re-authorize with PKCE when an access token expires.
- Built-in OAuth 2.1 supports a single owner password, and its lockout counter is global across callers.
- No CORS headers are sent. Direct browser-based MCP clients are not supported.

## License

MIT. See [LICENSE](LICENSE).
