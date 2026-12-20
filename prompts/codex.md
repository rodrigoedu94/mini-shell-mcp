# Codex guided install prompt

Open Codex CLI or Codex App inside the cloned `mini-shell-mcp` workspace on the target host, then paste the block below.

```text
Install, configure, harden, and verify mini-shell-mcp on this host. Never echo raw secrets, passwords, or bearer tokens in terminal output, logs, or the final reply.

1. Check sandbox limits, worktree state, and baseline tests.
   - Run `node -v` and confirm Node.js 22.0.0 or newer is installed.
   - Check the OS (`uname -a` on Linux, `$PSVersionTable` on Windows) and confirm `git status --short` is clean.
   - Check whether the current Codex sandbox restricts writes outside the worktree or blocks loopback and outbound network probes. Plan to request approval only for elevated steps such as writing `/etc/mini-shell-mcp/env`, reloading `systemd`, or reloading the reverse proxy.
   - Run `npm test` and confirm all tests pass.

2. Collect missing parameters in one concise prompt.
   Ask only for values not already provided:
   - `MCP_AUTH_MODES`: `oauth`, `oidc`, `cf_access`, or `static_bearer`.
   - `MCP_PUBLIC_URL`: public `https://` origin.
   - `MCP_ALLOWED_ROOTS`: existing absolute directories.
   - Front proxy: `caddy`, `nginx`, `cloudflare-access`, or `none`.
   - Required `OIDC_*` or `CF_ACCESS_*` fields when `oidc` or `cf_access` is selected.

3. Provision the env file outside the Git worktree.
   - Run `node scripts/setup.mjs --non-interactive` with `--out /etc/mini-shell-mcp/env` on Linux (`0600` permissions) or `--out "%ProgramData%\mini-shell-mcp\env"` on Windows (restricted ACLs).
   - Never store the env file inside the repository worktree. Run `git status --short` after provisioning and confirm the worktree remains clean.
   - Never read back or print secret values from the env file.

4. Wire the background service and reverse proxy.
   - Request approval only when elevated privileges are needed.
   - On Linux, install `examples/systemd/mini-shell-mcp.service` with a systemd drop-in matching `WorkingDirectory`, `ExecStart`, and `ReadWritePaths`, then run `sudo systemctl daemon-reload && sudo systemctl enable --now mini-shell-mcp.service`.
   - On Windows, register a persistent Scheduled Task running `pwsh -NoProfile -Command "node src/server.mjs"` with the env file loaded.
   - Apply or output the selected proxy template (`examples/caddy/Caddyfile`, `examples/nginx/mini-shell-mcp.conf`, or `examples/cloudflare-access/app-template.json`).

5. Verify live and return connection instructions.
   - Run `curl -sS http://127.0.0.1:8765/health` and confirm HTTP `200` with `{"status":"ok","service":"mini-shell-mcp"}`.
   - Run `curl -sSi -X POST http://127.0.0.1:8765/mcp` and confirm HTTP `401` with `WWW-Authenticate`.
   - If the public HTTPS route is active, run `curl -sSi -X POST <MCP_PUBLIC_URL>/mcp` and confirm HTTP `401`.
   - Return a concise summary with the service state, env file path (no values), verified HTTP status codes, clean `git status`, and the exact `<MCP_PUBLIC_URL>/mcp` URL to add in Gemini Web, Claude, or ChatGPT.
```
