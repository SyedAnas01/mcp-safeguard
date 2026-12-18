# Installing mcp-safeguard as an MCP server

mcp-safeguard is published on PyPI. The MCP server runs over stdio and needs no API key.

## Requirements

- `uv` (provides `uvx`): https://docs.astral.sh/uv/getting-started/installation/
- Python 3.11 or newer (uv installs it if missing)

## Configuration

Add this entry to the client's MCP settings (for Cline: `cline_mcp_settings.json`):

```json
{
  "mcpServers": {
    "mcp-safeguard": {
      "command": "uvx",
      "args": ["--from", "mcp-safeguard", "mcp-safeguard-server"]
    }
  }
}
```

If `uvx` is not available, `pip install mcp-safeguard` and use `"command": "mcp-safeguard-server"` with no args.

## Verify

The server exposes these tools: `scan_mcp_server`, `scan_tool_definitions`, `check_auth_config`, `check_endpoint_exposure`, `generate_security_report`, `get_scan_history`, `compare_scans`.

Try: "Use scan_tool_definitions to check these tool definitions for prompt injection" and paste a tool list.

## Optional

- `MCP_SAFEGUARD_API_KEY`: set only if you want the server to require a key from clients.
- CLI, separate from the server: `uvx mcp-safeguard check` checks the MCP servers already in your Claude Code, Cursor, VS Code, Windsurf, Gemini CLI and Codex configs.
