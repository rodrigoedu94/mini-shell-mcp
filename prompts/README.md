# AI agent installation prompts

Copy one prompt from this directory and paste it into your coding agent to install, configure, harden, and verify `mini-shell-mcp` on Linux or Windows in a few minutes.

| Coding agent | Prompt file | Tailored workflow |
| :--- | :--- | :--- |
| Claude Code | [`claude-code.md`](./claude-code.md) | Preflight checks, `scripts/setup.mjs` env generation with `0600` permissions, `systemd` or PowerShell service wiring, proxy config, live probes, and client setup |
| Codex CLI and App | [`codex.md`](./codex.md) | Sandbox and worktree checks, env file stored outside Git so `git status` stays clean, approval scoped to elevated service steps, and live probes |
| Antigravity | [`antigravity.md`](./antigravity.md) | Progress tracking, direct CLI probes before reporting done, sanitized verification artifact with zero secrets, and client setup |

## How to use a prompt

1. Open the prompt file for your agent and copy the fenced block.
2. Start your agent inside the cloned `mini-shell-mcp` directory on the target host.
3. Paste the prompt and answer the single question if the agent asks for your public HTTPS URL, auth mode, or allowed root directories.
4. Copy the verified `https://<your-host>/mcp` URL from the final report into Gemini Web, Claude, or ChatGPT.

## Shared safety rules

All three prompts enforce the same guardrails.

- Secrets are generated locally with `scripts/setup.mjs` and written to a `0600` file outside the Git repository.
- Agents never print raw secrets, passwords, or bearer tokens in chat output, logs, or artifacts.
- Every run ends with live `curl` probes that confirm HTTP `200` on `/health` and HTTP `401` on an unauthenticated `POST /mcp`.
