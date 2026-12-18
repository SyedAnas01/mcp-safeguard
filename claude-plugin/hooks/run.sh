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
if command -v mcp-safeguard >/dev/null 2>&1; then
  printf '%s' "$input" | mcp-safeguard check --hook "$mode" 2>/dev/null
elif command -v uvx >/dev/null 2>&1; then
  printf '%s' "$input" | uvx --quiet --from 'mcp-safeguard==0.13.0' mcp-safeguard check --hook "$mode" 2>/dev/null
fi
exit 0
