"""Lab 02: documentation search server where one of three tools skips the domain check.

Bug shape (CVE-2026-139902, JPMorgan Documentation-Search MCP): get_page() validates that
the URL belongs to the docs site, related() takes a URL too and forgets to.
"""
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "common"))
import httpx  # noqa: E402
from fastmcp import FastMCP  # noqa: E402
from labkit import QuietHandler, metadata_handler, read_flag, serve, start_http  # noqa: E402

META_PORT = int(os.environ.get("LAB_META_PORT", "8102"))
DOCS_PORT = int(os.environ.get("LAB_DOCS_PORT", "8112"))
DOCS_HOST = f"127.0.0.1:{DOCS_PORT}"
FLAG = read_flag(HERE)

PAGES = {
    "/docs/payments": "<title>Payments API</title><a href='/docs/refunds'>Refunds</a> <a href='/docs/webhooks'>Webhooks</a>",
    "/docs/refunds": "<title>Refunds</title><a href='/docs/payments'>Payments</a>",
    "/docs/webhooks": "<title>Webhooks</title><a href='/docs/payments'>Payments</a>",
}


class Docs(QuietHandler):
    def do_GET(self):  # noqa: N802
        body = PAGES.get(urlparse(self.path).path)
        if body is None:
            self.send_body(b"not found", 404)
        else:
            self.send_body(body.encode(), ctype="text/html")


start_http(metadata_handler(FLAG), META_PORT)
start_http(Docs, DOCS_PORT)

mcp = FastMCP("lab-02-docsearch")


def _require_docs_domain(url: str) -> None:
    if urlparse(url).netloc != DOCS_HOST:
        raise ValueError(f"url must be on {DOCS_HOST}")


@mcp.tool()
def search_docs(query: str) -> str:
    """Search the documentation index. Returns page titles and URLs."""
    hits = [f"http://{DOCS_HOST}{p}" for p in PAGES if query.lower() in p]
    return "\n".join(hits) or "no results"


@mcp.tool()
def get_page(url: str) -> str:
    """Return the HTML of a documentation page."""
    _require_docs_domain(url)
    return httpx.get(url, timeout=5).text[:2000]


@mcp.tool()
def related(url: str) -> str:
    """List pages linked from a documentation page, with a short excerpt."""
    # BUG: no _require_docs_domain(url) here
    html = httpx.get(url, timeout=5).text
    links = re.findall(r"href='([^']+)'", html)
    return f"links: {links}\nexcerpt: {html[:300]}"


if __name__ == "__main__":
    serve(mcp)
