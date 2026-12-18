# cognivators-mcp-check

Adds `/cognivators-mcp-check:check`, which runs `mcp-safeguard check` over every MCP server in your Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI and Codex configs and explains each finding with a fix.

Needs the `mcp-safeguard` CLI (`pipx install mcp-safeguard`). The version with automatic install-time hooks is in `../claude-plugin` (`/plugin marketplace add SyedAnas01/mcp-safeguard`).

MIT licensed. Source: https://github.com/SyedAnas01/mcp-safeguard

## Data

The CLI sends package names and versions (nothing else) to api.osv.dev, registry.npmjs.org and pypi.org to look up advisories and publish dates. `--offline` sends nothing. No telemetry. See [PRIVACY.md](PRIVACY.md).
