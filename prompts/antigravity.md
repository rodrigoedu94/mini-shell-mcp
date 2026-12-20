# Antigravity — Guided Install Prompt

Paste this into **Antigravity** in the `mini-shell-mcp` workspace:

```text
Guide me through installing and verifying `mini-shell-mcp` on this machine. Never echo raw secrets, tokens, or passwords in chat or artifacts.

1. Discovery & test baseline:
   - Confirm `node -v` >= 22 and run `npm test`.
   - Inspect OS, available reverse proxy (`caddy`, `nginx`, `cloudflared`), and existing workspace directories.

2. Configuration choices (ask once for anything missing):
   - Auth mode (`MCP_AUTH_MODES`): `oauth` (built-in OAuth 2.1, zero external IdP), `oidc` (Authentik/Authelia/Keycloak/Auth0), `cf_access` (Cloudflare Tunnel + Access), or `static_bearer`.
   - Public HTTPS URL (`MCP_PUBLIC_URL`).
   - Allowed roots (`MCP_ALLOWED_ROOTS`).

3. Hardened setup:
   - Run `node scripts/setup.mjs --non-interactive` to generate the env file outside Git (`/etc/mini-shell-mcp/env` on Linux with `0600`, or `%ProgramData%\mini-shell-mcp\env` on Windows).
   - Install and enable the OS service (`examples/systemd/mini-shell-mcp.service` with drop-in on Linux, or Windows scheduled task) and configure the chosen proxy template from `examples/`.

4. End-to-end verification:
   - Probe `GET http://127.0.0.1:8765/health` (expect `200`).
   - Probe `POST http://127.0.0.1:8765/mcp` without auth (expect `401` + `WWW-Authenticate`).
   - Probe `POST <MCP_PUBLIC_URL>/mcp` over HTTPS (expect `401` fail-closed).
   - Summarize the verified service status, proxy route, and the exact `/mcp` URL ready for Gemini Web, Claude, or ChatGPT.
```
