"""Tiny helper for solution/exploit.py scripts.

Usage: python exploit.py [-- <server command...>]
Default server command: python ../server.py (stdio). Pass a docker command after `--`
to solve the containerised copy, e.g.  -- docker run -i --rm mcp-lab/01-toolbox-redirect-ssrf
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from fastmcp import Client
from fastmcp.client.transports import StdioTransport


def run(solution_file: str, main) -> None:  # noqa: ANN001
    argv = sys.argv[1:]
    if "--" in argv:
        cmd = argv[argv.index("--") + 1 :]
    else:
        server = Path(solution_file).resolve().parent.parent / "server.py"
        cmd = [sys.executable, str(server)]

    async def go() -> None:
        async with Client(StdioTransport(cmd[0], cmd[1:])) as client:
            flag = await main(client)
        print(flag)
        if "FLAG{" not in flag:
            sys.exit(1)

    asyncio.run(go())


async def call(client, tool: str, **args) -> str:  # noqa: ANN001
    res = await client.call_tool(tool, args, raise_on_error=False)
    parts = [getattr(c, "text", "") for c in res.content]
    return "\n".join(parts)


def pretty(text: str) -> str:
    try:
        return json.dumps(json.loads(text), indent=2)
    except Exception:
        return text
