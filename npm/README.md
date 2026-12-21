# mcp-safeguard-cli

`npx` wrapper for [mcp-safeguard](https://github.com/SyedAnas01/mcp-safeguard), the open-source MCP security scanner. It runs the Python package through `uvx` (or `pipx`, or an installed copy), so Node users do not have to set up Python first beyond `uv`.

Check a server before you add it:

```bash
npx mcp-safeguard-cli check -- npx -y some-mcp-server@1.2.3
```

Check the MCP servers already in your Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI and Codex configs:

```bash
npx mcp-safeguard-cli check
```

Lookups go to api.osv.dev, registry.npmjs.org and pypi.org with package names and versions only. Add `--offline` to skip them.

Needs `uv` (`curl -LsSf https://astral.sh/uv/install.sh | sh`) or `pipx`. MIT licensed.
