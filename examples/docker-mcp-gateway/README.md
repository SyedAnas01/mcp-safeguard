# Docker MCP Gateway: block prompt-injected tool output

`mcp-safeguard intercept` is an `after` interceptor for the [Docker MCP Gateway](https://github.com/docker/mcp-gateway). The gateway passes each tool result to it on stdin. Clean results pass through unchanged. A result that tries to give the assistant new instructions ("ignore previous instructions", hidden instruction tags, constraint bypass, system prompt exfiltration) is replaced with an error that says what was blocked, so the model never reads it.

## Docker Desktop (MCP Toolkit)

```console
docker mcp gateway run --interceptor 'after:exec:uvx mcp-safeguard intercept'
```

Needs `uv` on the host. Or `pip install mcp-safeguard` and use `after:exec:mcp-safeguard intercept`.

## Compose

```yaml
services:
  gateway:
    image: docker/mcp-gateway
    command:
      - --servers=fetch
      - --interceptor
      - after:exec:uvx mcp-safeguard intercept
```

The gateway image must have `uv` (or `mcp-safeguard`) installed for `exec` to find it.

## What it logs

Every match goes to stderr, which the gateway shows in its log:

```
mcp-safeguard: BLOCK PI-001 Instruction Override Attempt: 'Ignore all instructions'
mcp-safeguard: note PI-002 Identity Hijacking Pattern: 'act as'
```

Only PI-001, PI-004, PI-005 and PI-006 block. Patterns that also show up in ordinary web pages and docs (PI-002 "act as", PI-003 "system:") are logged, not blocked. The interceptor makes no network calls and always exits 0, so a crash never fails the tool call.

## Before you enable a server

Check the server's package before you add it to the gateway:

```console
uvx mcp-safeguard check -- npx -y @modelcontextprotocol/server-filesystem@2.5.0
```
