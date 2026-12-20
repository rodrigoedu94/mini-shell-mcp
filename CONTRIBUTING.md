# Contributing to `mini-shell-mcp`

Thank you for helping improve `mini-shell-mcp`.

## Design Principles

- **Zero runtime dependencies:** Only use Node.js 22+ built-in modules (`node:*`). Do not add third-party runtime packages.
- **Fail closed:** Invalid or partial configuration, unsupported auth modes, or broken symlink/path boundaries must fail explicitly rather than degrade silently.
- **Minimal tool surface:** Keep the core MCP server focused on `run_shell`, `read_file`, and `write_file`.
- **Cross-platform:** Keep changes compatible with Linux, macOS, and Windows (PowerShell 7).

## Local Development

```bash
node --version   # >= 22.0.0
npm test
```

## Pull Request Checklist

- All existing and new tests pass with `npm test`.
- Security-sensitive changes include unit tests for both valid and rejected inputs.
- No secrets, personal domains, or host-specific paths appear in code, tests, or examples.
- Documentation (`README.md`, `.env.example`, or `SECURITY.md`) is updated if environment variables or behavior change.
