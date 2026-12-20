# Security policy and threat model

`mini-shell-mcp` gives an authenticated MCP client shell execution on the host machine. Read this threat model before deploying it.

## Threat model

Anyone who obtains a valid credential for `/mcp` can run arbitrary commands as the service OS user through `run_shell`.

`MCP_ALLOWED_ROOTS` restricts `read_file` and `write_file`, not `run_shell`. A shell command can read, write, or start anything the service user can access under the operating system and systemd sandbox.

## Defense-in-depth controls

`mini-shell-mcp` applies these built-in safeguards:

- **Loopback binding by default.** Startup fails closed if `MCP_HOST` is not a loopback address unless `MCP_ALLOW_NON_LOOPBACK=1` is set.
- **Fail-closed configuration.** Missing, short, partial, or unknown configuration for any enabled authentication mode exits with status 2 before listening.
- **No child secret inheritance.** `run_shell` strips all `MCP_*`, `CF_ACCESS_*`, and `OIDC_*` variables from the spawned shell environment.
- **Symlink-safe and FIFO-safe file tools.** On Linux, `read_file` and `write_file` open paths with `O_NOFOLLOW` and `O_NONBLOCK`, walk parent directories through directory file descriptors, and confirm the opened file descriptor target via `/proc/self/fd` stays inside `MCP_ALLOWED_ROOTS`. Platforms without those primitives fail closed.
- **Hard execution ceilings.** `run_shell` clamps `timeout_s` to `MCP_MAX_TIMEOUT_S`, kills the process tree on timeout, and truncates `stdout` and `stderr` to `MCP_MAX_OUTPUT_BYTES` each.
- **Built-in OAuth 2.1 hardening.** Dynamic client registration allows only `https://` or loopback `http://` redirect URIs without fragments. `/authorize` requires PKCE `S256`, rejects cross-site `POST /authorize` requests via `Origin` and `Sec-Fetch-Site` checks (`403`), and locks out password attempts per client IP for 10 minutes after 5 failed attempts (bounded in-memory map). Authorization codes expire in 60 seconds and are single-use.
- **Strict RS256 JWKS verification.** `oidc` and `cf_access` enforce `alg === "RS256"`, non-empty `kid`, exact `iss` match, `aud` match, `exp`/`iat`/`nbf` bounds with 60-second clock skew, and case-insensitive email allowlists. OIDC discovery enforces `document.issuer === issuer`, restricts loopback `http://` `jwks_uri` to loopback issuers only, rejects HTTP redirects (`redirect: "manual"`), caps response bodies at 1 MiB, and applies a 30-second cooldown on repeated unknown-`kid` JWKS refreshes.
- **Constant-time secret comparison.** Owner passwords, HMAC signatures, PKCE challenges, and `MCP_STATIC_BEARER_TOKEN` values use `crypto.timingSafeEqual` on fixed-length SHA-256 digests or MACs.
- **Audit log redaction.** Every JSON audit line written to `stderr` passes through `src/redact.mjs`, which masks common secret patterns, bearer tokens, JWTs, private keys, and literal values of `MCP_SIGNING_SECRET`, `MCP_OWNER_PASSWORD`, and `MCP_STATIC_BEARER_TOKEN`. Command output is never logged.

## Non-goals

`mini-shell-mcp` does not provide:

- Container, VM, or kernel-level isolation. Use a dedicated non-root user, systemd sandboxing, or a container when you need OS-level boundaries.
- Per-command allowlists or command parsing. Shell command filters are easy to bypass; treat `run_shell` as full user-level shell access.
- Multi-tenant isolation. Every authorized caller runs as the same OS user.
- Token revocation lists. To revoke built-in OAuth tokens and registered clients immediately, rotate `MCP_SIGNING_SECRET` and restart the process.
- Redaction of tool responses. `run_shell` and `read_file` return actual output to the authenticated MCP client.

## Operating safely

1. Run `mini-shell-mcp` as a dedicated non-root account (for example, `mini-shell`) with no `sudo` access.
2. Keep the server bound to `127.0.0.1` behind a TLS reverse proxy or private tunnel.
3. Store environment files outside the repository and outside `MCP_ALLOWED_ROOTS`. When using systemd `EnvironmentFile=`, set `chown root:root` and `chmod 600` (PID 1 reads the file as `root` before dropping privileges to `User=mini-shell`, so the service user cannot read the secret file directly via `run_shell`). On Windows, apply a restricted ACL.
4. Apply the systemd hardening flags in [examples/systemd/mini-shell-mcp.service](examples/systemd/mini-shell-mcp.service), especially `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, and narrow `ReadWritePaths`.
5. Prefer `oidc` or `cf_access` over `static_bearer` for interactive users. Reserve `static_bearer` for short-lived or tightly scoped machine-to-machine links over private networks.
6. Rotate `MCP_SIGNING_SECRET`, `MCP_OWNER_PASSWORD`, or `MCP_STATIC_BEARER_TOKEN` immediately if you suspect exposure.

## Reporting a vulnerability

Do not open a public issue for a security vulnerability. Report it privately through GitHub Security Advisories on this repository, and include reproduction steps and affected versions.
