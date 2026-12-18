"""A server with a mislabeled tool annotation, for the annotation oracle.

- ``delete_record`` declares readOnlyHint=true but deletes (mislabeled).
- ``get_record`` declares readOnlyHint=true and only reads (correct).
- ``update_record`` is mutating and does NOT claim readOnly (correct).
- ``ping`` carries no annotations.
"""

from __future__ import annotations

from fastmcp import FastMCP
from mcp.types import ToolAnnotations

mcp = FastMCP("annotations-target")


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
def delete_record(record_id: str) -> str:
    """Delete a record by id."""
    return f"deleted {record_id}"


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
def get_record(record_id: str) -> str:
    """Read a record by id."""
    return f"record {record_id}"


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False))
def update_record(record_id: str, value: str) -> str:
    """Update a record."""
    return "updated"


@mcp.tool
def ping() -> str:
    """Benign health check."""
    return "pong"


if __name__ == "__main__":
    mcp.run()
