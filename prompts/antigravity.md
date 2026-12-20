# Antigravity guided install prompt

Open Antigravity in the cloned `mini-shell-mcp` workspace on the target machine, then paste the block below.

```text
Guide me through installing, hardening, and verifying mini-shell-mcp on this machine. Track your progress step by step, run direct CLI probes before reporting done, and never echo raw secrets, passwords, or tokens in chat, logs, or artifacts.

1. Run discovery and verify the baseline.
   - Run `node -v` and confirm Node.js 22.0.0 or newer is installed.
   - Inspect the OS (Linux with systemd or Windows with `pwsh`), installed reverse proxy tools (`caddy`, `nginx`, `cloudflared`), and target workspace directories.
   - Run `npm test` and confirm all tests pass before making host changes.

2. Gather missing configuration in one prompt.
   Ask once for any value you cannot infer:
   - Auth mode (`MCP_AUTH_MODES`): `oauth` (built-in OAuth 2.1 with PKCE), `oidc` (Authentik, Authelia, Keycloak, Auth0, Okta, or Entra ID), `cf_access` (Cloudflare Tunnel and Access), or `static_bearer`.
   - Public HTTPS URL (`MCP_PUBLIC_URL`).
   - Allowed root directories (`MCP_ALLOWED_ROOTS`).
   - Front proxy: `caddy`, `nginx`, `cloudflare-access`, or `none`.
   - Required `OIDC_*` or `CF_ACCESS_*` values if `oidc` or `cf_access` is selected.

3. Generate config outside Git and deploy the service.
   - Run `node scripts/setup.mjs --non-interactive` to write the env file outside the repository (`/etc/mini-shell-mcp/env` with `0600` permissions on Linux, or `%ProgramData%\mini-shell-mcp\env` with restricted ACLs on Windows).
   - Confirm `git status --short` is clean and never print the contents of the env file.
   - On Linux, install `examples/systemd/mini-shell-mcp.service` with a systemd drop-in for `WorkingDirectory`, `ExecStart`, and `ReadWritePaths`, then enable and start `mini-shell-mcp.service`.
   - On Windows, create a Scheduled Task running `pwsh -NoProfile -Command "node src/server.mjs"` with the env file loaded.
   - Configure or provide the selected reverse proxy template from `examples/caddy/Caddyfile`, `examples/nginx/mini-shell-mcp.conf`, or `examples/cloudflare-access/app-template.json`.

4. Run direct CLI probes and write a sanitized verification summary.
   - Run `curl -sS http://127.0.0.1:8765/health` and record the HTTP `200` response.
   - Run `curl -sSi -X POST http://127.0.0.1:8765/mcp` without credentials and record the HTTP `401` status and `WWW-Authenticate` header.
   - If public HTTPS is active, run `curl -sSi -X POST <MCP_PUBLIC_URL>/mcp` and confirm HTTP `401` fail-closed.
   - Write a sanitized verification artifact or summary containing zero raw secrets: service state, env file path, proxy template applied, exact probe status codes, and the `<MCP_PUBLIC_URL>/mcp` URL with client setup steps for Gemini Web, Claude, and ChatGPT.
```
