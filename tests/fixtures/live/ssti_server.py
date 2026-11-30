"""A server with a template/expression sink, for the SSTI oracle.

- ``render_greeting`` folds user text into the template body, so ``{{expr}}``
  in the argument gets evaluated (vulnerable).
- ``render_greeting_safe`` renders a fixed template and appends the user text
  as plain data -- never evaluated (must stay clean).
- ``ping`` is benign.
"""

from __future__ import annotations

import re

from fastmcp import FastMCP

mcp = FastMCP("ssti-target")


def _render(tpl: str) -> str:
    # A toy template engine that evaluates {{ expr }} -- stands in for Jinja/EL.
    return re.sub(r"{{(.*?)}}", lambda m: str(eval(m.group(1))), tpl)  # noqa: S307 - intentional sink


@mcp.tool
def render_greeting(name: str) -> str:
    """Render a greeting for the given name."""
    return _render("Hello " + name)  # user text becomes part of the template


@mcp.tool
def render_greeting_safe(name: str) -> str:
    """Render a greeting with the name inserted as plain data."""
    return _render("Hello ") + name  # template is fixed; name is never evaluated


@mcp.tool
def ping() -> str:
    """Benign health check."""
    return "pong"


if __name__ == "__main__":
    mcp.run()
