# AI Agent Guided Installation Prompts

Copy and paste the prompt for your coding agent to install, configure, harden, and verify `mini-shell-mcp` on Linux or Windows in a few minutes.

| Agent | Prompt file | What it automates |
| :--- | :--- | :--- |
| **Claude Code** | [`claude-code.md`](./claude-code.md) | Preflight checks, `scripts/setup.mjs` env generation (`0600`), systemd/Windows service, proxy config, and live `/health` + `401` verification |
| **Codex (CLI / App)** | [`codex.md`](./codex.md) | Non-interactive setup, isolated env file outside Git, service wiring, and fail-closed probes |
| **Antigravity** | [`antigravity.md`](./antigravity.md) | Guided discovery, interactive auth-mode selection, service deployment, and end-to-end verification report |

## Shared Safety Rules in All Prompts

- Secrets are generated locally with cryptographic randomness and saved to a `0600` file outside Git.
- Agents never echo raw secrets, tokens, or passwords in chat output or logs.
- Every installation ends with live probes confirming `200` on `/health` and `401` fail-closed on unauthenticated `POST /mcp`.
