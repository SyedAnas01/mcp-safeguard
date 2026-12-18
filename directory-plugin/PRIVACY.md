# Privacy

The cognivators-mcp-check plugin contains one command and no code. It asks Claude to run the `mcp-safeguard check` CLI on your machine.

What the CLI reads: the MCP config files of Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI and Codex on your machine.

What the CLI sends: package names and versions only, to the public lookups api.osv.dev, registry.npmjs.org and pypi.org. Nothing else leaves your machine. Use `--offline` to send nothing at all.

No telemetry, no accounts, no data stored by Cognivators. OpenTelemetry export exists only if you set an OTLP endpoint yourself.

Contact: anas.syed@cognivators.com or https://github.com/SyedAnas01/mcp-safeguard/issues
