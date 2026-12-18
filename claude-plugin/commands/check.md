---
description: Check every configured MCP server (Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex) for malicious or risky packages
---

Run `mcp-safeguard check $ARGUMENTS` with the Bash tool. If the command is not found, run `uvx --from 'mcp-safeguard==0.13.0' mcp-safeguard check $ARGUMENTS` instead.

Then summarize the result for the user: list each CRITICAL or HIGH finding with the server name, the config file it came from, what the finding means, and the concrete fix (remove the server, pin an exact version, correct the package name, or move the secret to an environment variable). If everything is OK, say so in one line.
