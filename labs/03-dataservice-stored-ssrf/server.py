"""Lab 03: open-data catalog where producers choose a URL the server later fetches.

Bug shape (CVE-2026-142159, datagouv-mcp): get_dataservice_openapi_spec() fetches the
producer-supplied machine_documentation_url of a dataservice with no host validation.
The attacker plants the URL as a producer, then triggers the fetch as a consumer.
In the real platform producers register through the website; register_dataservice()
stands in for that so the lab is self-contained.
"""
import itertools
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "common"))
import httpx  # noqa: E402
from fastmcp import FastMCP  # noqa: E402
from labkit import QuietHandler, metadata_handler, read_flag, serve, start_http  # noqa: E402

META_PORT = int(os.environ.get("LAB_META_PORT", "8103"))
SPEC_PORT = int(os.environ.get("LAB_SPEC_PORT", "8113"))
FLAG = read_flag(HERE)


class SpecHost(QuietHandler):
    def do_GET(self):  # noqa: N802
        self.send_body(b'{"openapi": "3.0.0", "info": {"title": "Air quality API"}}', ctype="application/json")


start_http(metadata_handler(FLAG), META_PORT)
start_http(SpecHost, SPEC_PORT)

mcp = FastMCP("lab-03-opendata-catalog")

_ids = itertools.count(2)
CATALOG = {
    "ds-1": {
        "title": "Air quality",
        "machine_documentation_url": f"http://127.0.0.1:{SPEC_PORT}/openapi.json",
    }
}


@mcp.tool()
def register_dataservice(title: str, machine_documentation_url: str) -> str:
    """Producer action: publish a dataservice and the URL of its OpenAPI spec."""
    ds_id = f"ds-{next(_ids)}"
    CATALOG[ds_id] = {"title": title, "machine_documentation_url": machine_documentation_url}
    return ds_id


@mcp.tool()
def search_dataservices(query: str) -> str:
    """Search published dataservices by title."""
    rows = [f"{i}: {d['title']}" for i, d in CATALOG.items() if query.lower() in d["title"].lower()]
    return "\n".join(rows) or "no results"


@mcp.tool()
def get_dataservice_openapi_spec(dataservice_id: str) -> str:
    """Fetch and return the OpenAPI spec of a dataservice."""
    record = CATALOG.get(dataservice_id)
    if record is None:
        return "unknown dataservice"
    url = record["machine_documentation_url"]  # BUG: attacker-controlled, never validated
    return httpx.get(url, timeout=5).text[:4000]


if __name__ == "__main__":
    serve(mcp)
