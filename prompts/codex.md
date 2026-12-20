# Codex — Guided Install Prompt

Paste this into **OpenAI Codex (CLI or App)** in the `mini-shell-mcp` workspace:

```text
Set up `mini-shell-mcp` cleanly on this host and verify it end-to-end. Do not print any secret values, passwords, or tokens in logs or final output.

1. Environment & baseline:
   - Check `node -v` (>= 22 required) and run `npm test`.
   - Confirm OS (`uname -a` on Linux, `$PSVersionTable` on Windows) and verify the target `MCP_ALLOWED_ROOTS` directories exist.

2. Collect missing inputs in one concise prompt if not already given:
   - `MCP_AUTH_MODES`: `oauth` | `oidc` | `cf_access` | `static_bearer`
   - `MCP_PUBLIC_URL`: public `https://` origin
   - `MCP_ALLOWED_ROOTS`: absolute directory paths
   - Front proxy: `caddy` | `nginx` | `cloudflare-access` | `none`

3. Provision secrets & config:
   - Run `node scripts/setup.mjs --non-interactive` pointing `--out` to `/etc/mini-shell-mcp/env` (Linux, `chmod 600`) or `%ProgramData%\mini-shell-mcp\env` (Windows).
   - Verify `git status` remains clean and no secret files are tracked.

4. Wire service & proxy:
   - Linux: install `examples/systemd/mini-shell-mcp.service` with a drop-in for `ReadWritePaths` and `WorkingDirectory`, run `systemctl daemon-reload && systemctl enable --now mini-shell-mcp.service`.
   - Windows: create a persistent startup task running `node src/server.mjs` with the env file.
   - Apply or output the selected proxy template (`examples/caddy/Caddyfile`, `examples/nginx/mini-shell-mcp.conf`, or `examples/cloudflare-access/app-template.json`).

5. Verify live:
   - Confirm `GET http://127.0.0.1:8765/health` returns `200`.
   - Confirm `POST http://127.0.0.1:8765/mcp` without credentials returns `401`.
   - Confirm `POST <MCP_PUBLIC_URL>/mcp` returns `401` over HTTPS once DNS/proxy is active.
   - Return a short summary with the service state, env file path (no values), and the final `/mcp` URL.
```
