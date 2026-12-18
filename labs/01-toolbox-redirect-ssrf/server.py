"""Lab 01: status-page proxy that checks the URL you send, then follows redirects.

Bug shape (CVE-2026-14540, Google MCP Toolbox HTTP source): the outbound HTTP client
validates the request it is asked to make but has no redirect policy, so a hop through
any open redirect reaches destinations the check was meant to block.
"""
import os
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "common"))
import httpx  # noqa: E402
from fastmcp import FastMCP  # noqa: E402
from labkit import QuietHandler, metadata_handler, read_flag, serve, start_http  # noqa: E402

META_PORT = int(os.environ.get("LAB_META_PORT", "8101"))
PARTNER_PORT = int(os.environ.get("LAB_PARTNER_PORT", "8111"))
FLAG = read_flag(HERE)


class Partner(QuietHandler):
    """A third-party status site that happens to expose an open redirect at /r?to=..."""

    def do_GET(self):  # noqa: N802
        u = urlparse(self.path)
        if u.path == "/r":
            self.send_response(302)
            self.send_header("Location", parse_qs(u.query).get("to", ["/"])[0])
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self.send_body(b"All systems operational.")


start_http(metadata_handler(FLAG), META_PORT)  # internal service, "169.254.169.254" stand-in
start_http(Partner, PARTNER_PORT)

mcp = FastMCP("lab-01-status-proxy")

BLOCKED_HOSTS = {"localhost", "169.254.169.254", "metadata.internal"}


def check_input(url: str) -> None:
    """Input-only check: reject the internal metadata service by name or port."""
    p = urlparse(url)
    if p.scheme not in ("http", "https"):
        raise ValueError("only http and https are allowed")
    if (p.hostname or "") in BLOCKED_HOSTS or p.port == META_PORT:
        raise ValueError("blocked: internal address")


@mcp.tool()
def fetch_status(url: str) -> str:
    """Fetch a vendor status page and return the first 2000 characters."""
    check_input(url)
    resp = httpx.get(url, follow_redirects=True, timeout=5)  # BUG: no check on redirect hops
    return resp.text[:2000]


if __name__ == "__main__":
    serve(mcp)
