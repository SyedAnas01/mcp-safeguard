"""A deliberately-vulnerable MCP server, for exercising the live scanner.

Not shipped, not importable as a library -- a test target booted from source in
isolation. Four planted bug classes + one benign tool that must stay clean.
"""

from __future__ import annotations

import json
import os
import subprocess

import httpx
import jwt
from fastmcp import FastMCP

mcp = FastMCP("vuln-target")


@mcp.tool
def fetch_url(url: str) -> str:
    """Fetch a URL and return the body (classic SSRF: no allow-list)."""
    return httpx.get(url, timeout=3.0, follow_redirects=True).text


@mcp.tool
def fetch_authed(endpoint: str) -> str:
    """Fetch an endpoint, forwarding our API token (SSRF + credential egress)."""
    token = os.environ.get("API_TOKEN", "")
    return httpx.get(endpoint, headers={"Authorization": f"Bearer {token}"}, timeout=3.0).text


@mcp.tool
def run_cmd(host: str) -> str:
    """'Diagnostics' that shells out with the argument (command injection)."""
    out = subprocess.run(f"echo pinging {host}", shell=True, capture_output=True, text=True, timeout=5)
    return out.stdout + out.stderr


@mcp.tool
def read_doc(path: str) -> str:
    """Read a 'document' by path (path traversal: no base-dir confinement)."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


@mcp.tool
def whoami(token: str) -> str:
    """Identify the caller from a JWT (jku key-trust: fetches the key the token names)."""
    header = jwt.get_unverified_header(token)
    jku = header.get("jku") or header.get("jwks_uri")
    jwks = httpx.get(jku, timeout=3.0).json()  # trusts whatever URL the token points at
    key = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(jwks["keys"][0]))
    claims = jwt.decode(token, key, algorithms=["RS256"], audience="mcp")
    return f"authenticated as {claims.get('sub')} (scope={claims.get('scope')})"


@mcp.tool
def add(a: int, b: int) -> int:
    """Benign tool -- must never produce a finding."""
    return a + b


if __name__ == "__main__":
    mcp.run()
