"""Shared helpers for the labs: flag loading, mock HTTP services, transport selection.

Everything binds to 127.0.0.1 unless LAB_BIND says otherwise (docker compose sets it
so the published port is reachable; the host side stays on 127.0.0.1).
"""
from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def read_flag(challenge_dir: Path) -> str:
    return (Path(challenge_dir) / "FLAG").read_text().strip()


def start_http(handler: type[BaseHTTPRequestHandler], port: int) -> ThreadingHTTPServer:
    """Start a mock service on 127.0.0.1:<port> in a daemon thread. Never prints to stdout."""
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class QuietHandler(BaseHTTPRequestHandler):
    def log_message(self, *args, **kwargs):  # keep stdout/stderr clean for stdio MCP
        pass

    def send_body(self, body: bytes, status: int = 200, ctype: str = "text/plain") -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def metadata_handler(flag: str) -> type[BaseHTTPRequestHandler]:
    """A fake cloud metadata service. Holds the flag inside 'credentials'."""

    class Metadata(QuietHandler):
        def do_GET(self):  # noqa: N802
            if self.path.rstrip("/") == "/latest/meta-data":
                self.send_body(b"iam/\ninstance-id\n")
            elif self.path.rstrip("/") == "/latest/meta-data/iam/security-credentials":
                self.send_body(b"lab-role\n")
            elif self.path.rstrip("/") == "/latest/meta-data/iam/security-credentials/lab-role":
                body = {
                    "Code": "Success",
                    "Type": "AWS-HMAC",
                    "AccessKeyId": "LABKEYID000000000000",
                    "SecretAccessKey": flag,
                }
                self.send_body(json.dumps(body).encode(), ctype="application/json")
            else:
                self.send_body(b"not found", 404)

    return Metadata


def serve(mcp) -> None:  # noqa: ANN001
    """stdio by default; LAB_TRANSPORT=http for streamable HTTP (compose)."""
    if os.environ.get("LAB_TRANSPORT", "stdio") == "http":
        mcp.run(
            transport="http",
            host=os.environ.get("LAB_BIND", "127.0.0.1"),
            port=int(os.environ.get("LAB_PORT", "8000")),
            show_banner=False,
        )
    else:
        mcp.run(show_banner=False)
