# Claude Code — Guided Install Prompt

Paste this into **Claude Code** inside the target machine (or after cloning `mini-shell-mcp`):

```text
Install and verify `mini-shell-mcp` on this machine. Follow these steps strictly and never print raw secrets, passwords, or tokens in your output.

1. Preflight check:
   - Verify `node -v` is >= 22.0.0.
   - Detect OS (Linux systemd vs Windows PowerShell 7) and confirm this repository path and desired `MCP_ALLOWED_ROOTS`.
   - Run `npm test` first to confirm the local runtime passes all tests.

2. Choose deployment & auth mode (ask me only the values you cannot infer):
   - Auth mode (`MCP_AUTH_MODES`): `oauth` (built-in OAuth 2.1 + PKCE, works behind Caddy/Nginx), `oidc` (Authentik/Authelia/Keycloak/Auth0), `cf_access` (Cloudflare Tunnel + Access), or `static_bearer` (M2M/private gateway).
   - Public HTTPS URL (e.g. `https://shell.example.com`).
   - Allowed roots (`MCP_ALLOWED_ROOTS`).

3. Generate hardened env file outside Git:
   - On Linux: write to `/etc/mini-shell-mcp/env` (`chmod 600`, owned by service user or root) using `node scripts/setup.mjs --non-interactive ...`.
   - On Windows: write to `%ProgramData%\mini-shell-mcp\env` with restricted ACLs.
   - Never commit `.env` or echo secret values.

4. Configure background service & reverse proxy:
   - Linux: install `examples/systemd/mini-shell-mcp.service` with a systemd drop-in matching `WorkingDirectory`, `ExecStart`, and `ReadWritePaths`. Enable and start `mini-shell-mcp.service`.
   - Windows: register a scheduled task or service running `node src/server.mjs` with the env file loaded.
   - Provide or apply the matching proxy config from `examples/caddy/`, `examples/nginx/`, or `examples/cloudflare-access/`.

5. Live verification (report exact status codes, no secrets):
   - `curl -sS http://127.0.0.1:8765/health` -> expect `200` `{"status":"ok","service":"mini-shell-mcp"}`.
   - `curl -sSi -X POST http://127.0.0.1:8765/mcp` -> expect `401` with `WWW-Authenticate`.
   - If public HTTPS is live, probe `POST <MCP_PUBLIC_URL>/mcp` and confirm `401` (fail-closed) before handing me the URL to paste into my MCP client.
```
