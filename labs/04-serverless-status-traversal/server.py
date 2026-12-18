"""Lab 04: deployment status store keyed by project name.

Bug shape (CVE-2026-116635, AWS Serverless MCP Server): the project name is joined
into a file path under the status directory without being confined to it, so
'../' sequences or an absolute path read (and, with writes enabled, overwrite)
JSON files elsewhere.
"""
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "common"))
from fastmcp import FastMCP  # noqa: E402
from labkit import serve  # noqa: E402

STATUS_DIR = HERE / "deployments"
ALLOW_WRITE = os.environ.get("LAB_ALLOW_WRITE", "1") == "1"

STATUS_DIR.mkdir(exist_ok=True)
(STATUS_DIR / "demo-app.json").write_text(json.dumps({"project": "demo-app", "status": "DEPLOYED"}))
(HERE / "secrets").mkdir(exist_ok=True)
(HERE / "secrets" / "flag.json").write_text(json.dumps({"flag": (HERE / "FLAG").read_text().strip()}))

mcp = FastMCP("lab-04-deploy-status")


def _status_path(project_name: str) -> Path:
    return Path(os.path.join(STATUS_DIR, f"{project_name}.json"))  # BUG: no containment check


@mcp.tool()
def get_deployment_status(project_name: str) -> str:
    """Return the stored deployment status JSON for a project."""
    path = _status_path(project_name)
    if not path.is_file():
        return "no status recorded"
    return path.read_text()


@mcp.tool()
def save_deployment_status(project_name: str, status: str) -> str:
    """Record a deployment status for a project (writes are enabled by LAB_ALLOW_WRITE)."""
    if not ALLOW_WRITE:
        return "writes disabled"
    path = _status_path(project_name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"project": project_name, "status": status}))
    return f"saved {project_name}"


if __name__ == "__main__":
    serve(mcp)
