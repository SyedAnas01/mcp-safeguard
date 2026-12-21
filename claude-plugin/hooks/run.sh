#!/bin/sh
# Runs `mcp-safeguard check` as a Claude Code hook. Never blocks on its own
# failure: if the check cannot run, the hook prints nothing and exits 0.
mode="$1"
input=$(cat)
if [ "$mode" = "claude-pretool" ]; then
  # Cheap prefilter so ordinary Bash/Write calls do not start Python.
  case "$input" in
    *"mcp add"*|*mcp.json*|*claude_desktop_config*|*mcp_config.json*) ;;
    *) exit 0 ;;
  esac
fi
# Uses only a copy of mcp-safeguard that the user installed (pipx install mcp-safeguard
# or uv tool install mcp-safeguard). It never downloads or runs a package on its own.
if command -v mcp-safeguard >/dev/null 2>&1; then
  printf '%s' "$input" | mcp-safeguard check --hook "$mode" 2>/dev/null
fi
exit 0
