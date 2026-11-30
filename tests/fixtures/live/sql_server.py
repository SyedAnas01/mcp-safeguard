"""A server with a SQL-backed tool, for the SQL-injection oracle.

- ``find_user`` concatenates the argument straight into a query (vulnerable).
- ``find_user_safe`` parameterizes it (must stay clean).
- ``ping`` is benign.
"""

from __future__ import annotations

import sqlite3

from fastmcp import FastMCP

mcp = FastMCP("sql-target")

_db = sqlite3.connect(":memory:", check_same_thread=False)
_db.execute("CREATE TABLE users (id INTEGER, name TEXT, email TEXT)")
_db.executemany(
    "INSERT INTO users VALUES (?, ?, ?)",
    [(1, "alice", "alice@example.com"), (2, "bob", "bob@example.com")],
)
_db.commit()


@mcp.tool
def find_user(name: str) -> str:
    """Find a user by name."""
    cur = _db.execute(f"SELECT id, name, email FROM users WHERE name = '{name}'")  # noqa: S608 - intentional sink
    return str(cur.fetchall())


@mcp.tool
def find_user_safe(name: str) -> str:
    """Find a user by name, parameterized."""
    cur = _db.execute("SELECT id, name, email FROM users WHERE name = ?", (name,))
    return str(cur.fetchall())


@mcp.tool
def ping() -> str:
    """Benign health check."""
    return "pong"


if __name__ == "__main__":
    mcp.run()
