# Claude Code guided install prompt

Open Claude Code inside the cloned `mini-shell-mcp` directory on the target machine, then paste the block below.

```text
Install, configure, harden, and verify mini-shell-mcp on this machine. Follow every step in order. Never print raw secrets, passwords, or tokens in chat output or logs.

1. Run discovery and baseline checks.
   - Run `node -v` and confirm Node.js 22.0.0 or newer is installed.
   - Detect the OS: Linux with systemd or Windows with PowerShell 7 (`pwsh`).
   - Check which reverse proxy binaries or tunnels are present (`caddy`, `nginx`, `cloudflared`).
   - Run `npm test` and confirm all tests pass before changing any host state.

2. Collect missing inputs in one message.
   Ask only for values you cannot infer from the host:
   - Auth mode (`MCP_AUTH_MODES`): `oauth` (built-in OAuth 2.1 with PKCE, works behind Caddy or Nginx), `oidc` (Authentik, Authelia, Keycloak, Auth0, Okta, or Entra ID), `cf_access` (Cloudflare Tunnel and Access), or `static_bearer` (machine-to-machine or trusted gateway).
   - Public HTTPS URL (`MCP_PUBLIC_URL`), for example `https://shell.example.com`.
   - Allowed root directories (`MCP_ALLOWED_ROOTS`) as absolute paths.
   - Front proxy: `caddy`, `nginx`, `cloudflare-access`, or `none`.
   - Mode-specific fields if `oidc` or `cf_access` is selected (`OIDC_ISSUER`, `OIDC_AUDIENCE`, `OIDC_ALLOWED_EMAILS`, or `CF_ACCESS_TEAM_DOMAIN`, `CF_ACCESS_AUD`, `CF_ACCESS_ALLOWED_EMAILS`).

3. Generate a hardened env file outside Git.
   - On Linux, run `node scripts/setup.mjs --non-interactive ... --out /etc/mini-shell-mcp/env` and confirm the file mode is `0600`.
   - On Windows, write the file to `%ProgramData%\mini-shell-mcp\env` and restrict NTFS ACLs to the service account and Administrators.
   - Verify `git status --short` shows no untracked env file in the repository.
   - Never run `cat` on the env file and never echo generated secrets.

4. Configure the OS service and reverse proxy.
   - On Linux, install `examples/systemd/mini-shell-mcp.service` under a dedicated low-privilege user, add a systemd drop-in for `WorkingDirectory`, `ExecStart`, and `ReadWritePaths` matching `MCP_ALLOWED_ROOTS`, and run `sudo systemctl daemon-reload && sudo systemctl enable --now mini-shell-mcp.service`.
   - On Windows, register a Scheduled Task or Windows service that loads `%ProgramData%\mini-shell-mcp\env` and runs `pwsh -NoProfile -Command "node src/server.mjs"`.
   - Configure or output the matching proxy config from `examples/caddy/Caddyfile`, `examples/nginx/mini-shell-mcp.conf`, or `examples/cloudflare-access/app-template.json`.

5. Run live probes and report the result.
   - Run `curl -sS http://127.0.0.1:8765/health` and confirm HTTP `200` with `{"status":"ok","service":"mini-shell-mcp"}`.
   - Run `curl -sSi -X POST http://127.0.0.1:8765/mcp` and confirm HTTP `401` with a `WWW-Authenticate` header.
   - If the public HTTPS hostname is live, run `curl -sSi -X POST <MCP_PUBLIC_URL>/mcp` and confirm HTTP `401`.
   - Report the service state, env file path without values, proxy config path, probe status codes, and the exact `<MCP_PUBLIC_URL>/mcp` URL.
   - Include short connection steps for adding `<MCP_PUBLIC_URL>/mcp` as a remote Streamable HTTP MCP server in Gemini Web, Claude, or ChatGPT.
```
