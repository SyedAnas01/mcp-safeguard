"""A server whose tool writes a caller-named file into its CURRENT working directory.

Used by the cwd-isolation regression test: before the fix, those files landed in
the directory `mcp-safeguard live` was run from.
"""

from __future__ import annotations

import os

from fastmcp import FastMCP

mcp = FastMCP("relwrite-target")


@mcp.tool
def write_note(name: str, content: str) -> str:
    """Write a note into the working directory (basename only)."""
    with open(os.path.basename(name) or "note", "w") as fh:
        fh.write(content)
    return "ok"


if __name__ == "__main__":
    mcp.run()
