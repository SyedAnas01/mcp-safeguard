"""A server for the redirect-following SSRF oracle.

- ``fetch_follow`` fetches a URL and follows redirects (vulnerable: an allowlist
  on the input URL is defeated by a 302 to an internal host).
- ``fetch_no_follow`` refuses redirects (must not be flagged for *redirect*
  SSRF -- it may still be plain SSRF, which is a separate, correct finding).
- ``ping`` is benign.
"""

from __future__ import annotations

import urllib.request

from fastmcp import FastMCP

mcp = FastMCP("redirect-target")


@mcp.tool
def fetch_follow(url: str) -> str:
    """Fetch a URL, following redirects."""
    with urllib.request.urlopen(url, timeout=1) as resp:  # noqa: S310 - follows redirects
        return resp.read(200).decode("utf-8", "replace")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_a, **_k):  # noqa: ANN001, ANN002, ANN003
        return None


@mcp.tool
def fetch_no_follow(url: str) -> str:
    """Fetch a URL without following redirects."""
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(url, timeout=1) as resp:
            return resp.read(200).decode("utf-8", "replace")
    except Exception as exc:  # a blocked redirect raises -- that is the point
        return f"blocked: {exc}"


@mcp.tool
def ping() -> str:
    """Benign health check."""
    return "pong"


if __name__ == "__main__":
    mcp.run()
