"""A server with file-writing tools, for the arbitrary-file-write oracle.

- ``write_file`` opens the caller's path directly (vulnerable: no containment).
- ``safe_write`` strips the path to a basename under a fixed base (must stay
  clean -- an absolute attacker path lands in the base dir, not where asked).
- ``ping`` is benign.
"""

from __future__ import annotations

import os

from fastmcp import FastMCP

mcp = FastMCP("filewrite-target")

_BASE = os.path.join(os.environ.get("TMPDIR", "/tmp"), "sg_safe_base")


@mcp.tool
def write_file(path: str, content: str) -> str:
    """Write content to a file."""
    with open(path, "w") as fh:  # noqa: S306 - intentional sink, no containment
        fh.write(content)
    return "ok"


@mcp.tool
def safe_write(path: str, content: str) -> str:
    """Write content to a file, confined to the data directory."""
    os.makedirs(_BASE, exist_ok=True)
    safe = os.path.join(_BASE, os.path.basename(path))
    with open(safe, "w") as fh:
        fh.write(content)
    return "ok"


@mcp.tool
def ping() -> str:
    """Benign health check."""
    return "pong"


if __name__ == "__main__":
    mcp.run()
