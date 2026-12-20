<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="./assets/logo-light.svg">
    <img alt="mini-shell-mcp" src="./assets/logo-light.svg" width="420">
  </picture>

  <p>
    <strong>A zero-dependency Streamable HTTP MCP server for remote shell and root-scoped file tools.</strong><br>
    Three tools. Pure Node.js 22+. Bring your own TLS proxy or identity provider.
  </p>

  <p>
    <a href="https://github.com/rodrigoedu94/mini-shell-mcp/actions/workflows/ci.yml">
      <img alt="CI" src="https://img.shields.io/github/actions/workflow/status/rodrigoedu94/mini-shell-mcp/ci.yml?branch=main&style=flat-square&label=CI">
    </a>
    <img alt="Node.js 22+" src="https://img.shields.io/badge/node-%3E%3D22-339933?style=flat-square&logo=node.js&logoColor=white">
    <img alt="Zero Dependencies" src="https://img.shields.io/badge/dependencies-0-0EA5E9?style=flat-square">
    <img alt="MCP Streamable HTTP" src="https://img.shields.io/badge/MCP-Streamable%20HTTP-6366F1?style=flat-square">
    <a href="./LICENSE">
      <img alt="MIT License" src="https://img.shields.io/badge/license-MIT-10B981?style=flat-square">
    </a>
  </p>

  <p>
    <a href="#quick-guided-install-cli-wizard-or-ai-agent-prompts">Guided Install</a> ·
    <a href="#ai-agent-installation-prompts">AI Agent Prompts</a> ·
    <a href="#authentication-modes">Auth Modes</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="#tools">Tools</a> ·
    <a href="#security-model">Security</a>
  </p>
</div>

---

## Why `mini-shell-mcp`?

Most shell MCP servers are built for local `stdio` subprocesses or ship 20+ overlapping tools with deep `node_modules` trees. `mini-shell-mcp` is built specifically for **self-hosted remote machines** (VPS, homelab, Linux ARM64/x64, or Windows 11) connected directly to web MCP clients like **Gemini Web**, **Claude**, and **ChatGPT**.

| | `mini-shell-mcp` | Typical local `stdio` shell MCPs | Heavy desktop / suite MCPs |
| :--- | :---: | :---: | :---: |
| **External dependencies** | **0** (Node 22 built-ins) | 10–80 packages | 50–200+ packages |
| **Exposed tools** | **3** (`run_shell`, `read_file`, `write_file`) | 1–5 | 20–30+ (high context cost) |
| **Transport** | **Streamable HTTP** native | `stdio` (needs HTTP bridge) | `stdio` or custom daemon |
| **Remote auth** | **OAuth 2.1, OIDC, Cloudflare Access, Static Bearer** | None | Manual proxy / ad-hoc |
| **Origin JWT verification** | **RS256 + JWKS + 1-shot `kid` refresh** | None | Rarely built in |
| **Path confinement** | **`O_NOFOLLOW` + realpath root guard** | Varies | Often unrestricted |
| **OS support** | **Linux (`bash`) + Windows (`pwsh`)** | Usually Unix-only | Mixed |

---

## Architecture

<div align="center">
  <img alt="mini-shell-mcp architecture" src="./assets/architecture.svg" width="840">
</div>

`mini-shell-mcp` binds to loopback (`127.0.0.1:8765`) by default. Put **any** TLS-terminating reverse proxy or tunnel in front of it, and authenticate either with the built-in OAuth 2.1 server or with your own identity provider.

---

## Quick Guided Install (CLI Wizard or AI Agent Prompts)

Requires **Node.js 22+**. Run the interactive CLI wizard in [`scripts/setup.mjs`](./scripts/setup.mjs) (`npm run setup` or `mini-shell-mcp-setup`), or paste one of the ready-to-use prompts from [`prompts/`](./prompts/README.md) into your coding agent.

<details open>
<summary><strong>Option A: Guided CLI Wizard (Recommended)</strong></summary>

Generate a hardened `0600` environment file with [`scripts/setup.mjs`](./scripts/setup.mjs) for any auth mode (`oauth`, `oidc`, `cf_access`, or `static_bearer`). Secrets are written only to disk and never echoed to stdout:

```bash
git clone https://github.com/rodrigoedu94/mini-shell-mcp.git
cd mini-shell-mcp
npm run setup
# or, when installed globally:
# mini-shell-mcp-setup
```

Start the server and verify it fails closed:

```bash
set -a && . ./.env && set +a
npm start
```

```bash
# In another terminal
curl -sS http://127.0.0.1:8765/health
# -> {"status":"ok","service":"mini-shell-mcp"}

curl -sSi -X POST http://127.0.0.1:8765/mcp
# -> HTTP/1.1 401 Unauthorized (with WWW-Authenticate)
```

</details>

<details>
<summary><strong>Option B: Non-Interactive CLI Setup (CI, Ansible, or Scripts)</strong></summary>

```bash
node scripts/setup.mjs \
  --non-interactive \
  --auth oauth \
  --public-url https://shell.example.com \
  --roots /srv/workspace \
  --port 8765 \
  --proxy caddy \
  --out /etc/mini-shell-mcp/env
```

</details>

<details>
<summary><strong>Option C: Manual 60-Second Local Run (Built-in OAuth 2.1)</strong></summary>

```bash
git clone https://github.com/rodrigoedu94/mini-shell-mcp.git
cd mini-shell-mcp
mkdir -p /tmp/mini-shell-workspace

export MCP_SIGNING_SECRET="$(openssl rand -hex 32)"
export MCP_OWNER_PASSWORD="$(openssl rand -hex 16)"

MCP_PUBLIC_URL=http://127.0.0.1:8765 \
MCP_ALLOWED_ROOTS=/tmp/mini-shell-workspace \
node src/server.mjs
```

</details>

### AI Agent Installation Prompts

If you already run a coding agent on your server, copy one prompt from [`prompts/`](./prompts/README.md). Each prompt checks Node 22+, runs `npm test`, writes a `0600` env file outside Git without echoing secrets, wires the `systemd` or PowerShell service, and runs live fail-closed probes.

| Coding agent | Guided prompt |
| :--- | :--- |
| **Claude Code** | [`prompts/claude-code.md`](./prompts/claude-code.md) |
| **OpenAI Codex (CLI and App)** | [`prompts/codex.md`](./prompts/codex.md) |
| **Antigravity** | [`prompts/antigravity.md`](./prompts/antigravity.md) |

See [`prompts/README.md`](./prompts/README.md) for the index and shared safety rules.

---

## Authentication Modes

Set `MCP_AUTH_MODES` to one or more comma-separated modes (`oauth`, `oidc`, `cf_access`, `static_bearer`). Startup is **fail-closed**: unknown modes or partial variables exit with code `2`.

| Mode | Best for | Required variables | Accepted credential |
| :--- | :--- | :--- | :--- |
| **`oauth`** *(default)* | Zero vendor lock-in behind Caddy, Nginx, or Traefik | `MCP_SIGNING_SECRET` (>= 32), `MCP_OWNER_PASSWORD` (>= 12) | Built-in OAuth 2.1 (`DCR` + `PKCE S256`) Bearer token |
| **`oidc`** | Authentik, Authelia, Keycloak, Auth0, Okta, Entra ID | `OIDC_ISSUER`, `OIDC_AUDIENCE`, `OIDC_ALLOWED_EMAILS` | `RS256` JWT via `Authorization: Bearer` (or `OIDC_JWT_HEADER`) |
| **`cf_access`** | Cloudflare Zero Trust + Tunnel | `CF_ACCESS_TEAM_DOMAIN`, `CF_ACCESS_AUD`, `CF_ACCESS_ALLOWED_EMAILS` | `Cf-Access-Jwt-Assertion` verified against `/cdn-cgi/access/certs` |
| **`static_bearer`** | M2M scripts or trusted internal API gateways | `MCP_STATIC_BEARER_TOKEN` (>= 32) | `Authorization: Bearer` (SHA-256 + `timingSafeEqual`) |

> **Clean surface:** When `oauth` is not enabled (for example `MCP_AUTH_MODES=cf_access` or `MCP_AUTH_MODES=oidc`), you do not need `MCP_SIGNING_SECRET` or `MCP_OWNER_PASSWORD`, and `/authorize`, `/token`, `/register`, and `/.well-known/*` return `404`.

### Deployment Recipes (`examples/`)

<details>
<summary><strong>Caddy + Built-in OAuth 2.1 (Auto HTTPS, zero cloud vendor)</strong></summary>

Use [`examples/caddy/Caddyfile`](./examples/caddy/Caddyfile) with `MCP_AUTH_MODES=oauth`. Caddy provisions TLS automatically via Let's Encrypt and proxies `https://shell.example.com` to `127.0.0.1:8765`.

</details>

<details>
<summary><strong>Nginx + Built-in OAuth 2.1</strong></summary>

Use [`examples/nginx/mini-shell-mcp.conf`](./examples/nginx/mini-shell-mcp.conf) with `proxy_buffering off` so Streamable HTTP responses flush immediately.

</details>

<details>
<summary><strong>Cloudflare Tunnel + Cloudflare Access OAuth</strong></summary>

1. Route your hostname in Cloudflare Tunnel to `http://127.0.0.1:8765`.
2. Create a `self_hosted` Access app with OAuth + Dynamic Client Registration using [`examples/cloudflare-access/app-template.json`](./examples/cloudflare-access/app-template.json).
3. Run `mini-shell-mcp` with `MCP_AUTH_MODES=cf_access` and your `CF_ACCESS_TEAM_DOMAIN`, `CF_ACCESS_AUD`, and `CF_ACCESS_ALLOWED_EMAILS`.

</details>

<details>
<summary><strong>Generic OIDC (Authentik / Authelia / Keycloak / Auth0)</strong></summary>

Start from [`examples/oidc/.env.oidc.example`](./examples/oidc/.env.oidc.example). If `OIDC_JWKS_URL` is omitted, `mini-shell-mcp` resolves `jwks_uri` automatically from `${OIDC_ISSUER}/.well-known/openid-configuration`.

</details>

<details>
<summary><strong>Linux <code>systemd</code> Service & Windows PowerShell</strong></summary>

- **Linux:** Install [`examples/systemd/mini-shell-mcp.service`](./examples/systemd/mini-shell-mcp.service) with `ProtectSystem=strict`, `ProtectHome=read-only`, and a drop-in setting `ReadWritePaths` to your `MCP_ALLOWED_ROOTS`.
- **Windows:** Requires PowerShell 7 (`pwsh.exe`). Set `MCP_ALLOWED_ROOTS` with `;` separators (e.g. `C:\workspace;C:\temp`) and run `node src/server.mjs` under a dedicated Windows user or scheduled task.

</details>

---

## Tools

| Tool | Parameters | Guardrails |
| :--- | :--- | :--- |
| **`run_shell`** | `command`, `cwd?`, `timeout_s?` | Runs `bash -lc` (Linux/macOS) or `pwsh -NoProfile -NonInteractive -Command` (Windows). Enforces `MCP_MAX_TIMEOUT_S`, kills the full process tree on timeout, truncates `stdout`/`stderr` cleanly on UTF-8 boundaries, and strips `MCP_*`, `CF_ACCESS_*`, and `OIDC_*` from child env. |
| **`read_file`** | `path`, `max_bytes?` | UTF-8 text read confined to `MCP_ALLOWED_ROOTS`. Uses `O_NOFOLLOW` on POSIX (fails closed if unsupported) and rejects symlinks escaping roots or non-regular files (FIFOs/devices). |
| **`write_file`** | `path`, `content` | UTF-8 text write confined to `MCP_ALLOWED_ROOTS` with `O_NOFOLLOW` and `MCP_MAX_WRITE_BYTES` cap. |

---

## Security Model

- **Defense in depth:** Edge auth (Cloudflare Access / OIDC) is never trusted blindly; every JWT is cryptographically verified at the origin (`RS256` + JWKS + `exp`/`iat`/`nbf`/`iss`/`aud`/`email`).
- **Secret hygiene:** `MCP_*`, `CF_ACCESS_*`, and `OIDC_*` are stripped before spawning shells, and configured secrets plus common token patterns are redacted from JSON stderr audit logs.
- **Honest boundary:** `run_shell` runs with the OS privileges of the service user. Always run `mini-shell-mcp` under a dedicated low-privilege account without passwordless `sudo`, or inside a container/VM.

Read the full threat model and vulnerability reporting process in [`SECURITY.md`](./SECURITY.md).

---

## Development & Testing

```bash
npm test
```

Runs the full zero-dependency Node test suite (`node --test`) covering OAuth 2.1 DCR + PKCE, OIDC discovery, Cloudflare Access JWT verification, static bearer timing-safe verification, root/symlink confinement, process-tree timeout kills, log redaction, and the CLI setup wizard.

---

## Contributing & License

Contributions are welcome — see [`CONTRIBUTING.md`](./CONTRIBUTING.md) for guidelines.
Licensed under the [MIT License](./LICENSE).
