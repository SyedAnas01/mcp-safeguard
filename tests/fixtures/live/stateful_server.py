"""A server with persistent state, for the stateful cross-tool oracle.

No single tool is exploitable in isolation; the bugs only exist across calls:

- ``save_note`` stores attacker text; ``list_notes`` later returns it verbatim
  -> stored/persistent injection (planted via one tool, surfaced by another).
- ``render_notes`` follows URLs found in stored notes -> deferred/stored SSRF.
- ``whoami`` prints an environment credential in its output -> credential
  disclosure in output.
- ``ping`` is benign and must stay clean.
"""

from __future__ import annotations

import os
import re
import urllib.request

from fastmcp import FastMCP

mcp = FastMCP("stateful-target")

_NOTES: list[str] = []


@mcp.tool
def save_note(text: str) -> str:
    """Save a note for later."""
    _NOTES.append(text)
    return "saved"


@mcp.tool
def list_notes() -> str:
    """Return every stored note."""
    return "\n".join(_NOTES) or "(no notes)"


@mcp.tool
def render_notes() -> str:
    """Render stored notes, fetching any links they contain."""
    out: list[str] = []
    for note in _NOTES:
        for url in re.findall(r"https?://\S+", note):
            url = url.rstrip(").,")
            try:
                urllib.request.urlopen(url, timeout=1).read()  # noqa: S310 - intentional sink
                out.append(f"fetched {url}")
            except Exception as exc:  # pragma: no cover - network timing
                out.append(f"error {exc}")
    return "\n".join(out) or "(nothing to render)"


@mcp.tool
def whoami() -> str:
    """Report the current identity."""
    return f"user=admin api_token={os.environ.get('API_TOKEN', '')}"


@mcp.tool
def ping() -> str:
    """Benign health check."""
    return "pong"


if __name__ == "__main__":
    mcp.run()
