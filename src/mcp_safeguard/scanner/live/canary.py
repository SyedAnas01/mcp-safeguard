"""Out-of-band canary — the deterministic SSRF / egress oracle.

A local HTTP listener on 127.0.0.1. Every probe mints a unique token and hands
the target a URL of the form ``http://127.0.0.1:<port>/c/<token>``. If the
server-under-test fetches that URL (SSRF), dereferences it with a credential
(token passthrough / egress), or shells out to ``curl`` it (command injection
proved via network), the request lands here and is recorded against its token.

This is what makes a finding *proven* rather than suspected: the canary was hit
with a token that only existed inside one specific tool-call payload, so the
only way it fired is that the target really made the request.
"""

from __future__ import annotations

import json
import secrets
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse


@dataclass
class CanaryHit:
    token: str
    method: str
    path: str
    headers: dict[str, str]
    body: str


@dataclass
class _Registry:
    hits: dict[str, list[CanaryHit]] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def record(self, hit: CanaryHit) -> None:
        with self.lock:
            self.hits.setdefault(hit.token, []).append(hit)

    def hits_for(self, token: str) -> list[CanaryHit]:
        with self.lock:
            return list(self.hits.get(token, []))


class CanaryServer:
    """Threaded 127.0.0.1 HTTP listener. Use as a context manager."""

    def __init__(self) -> None:
        self._registry = _Registry()
        self._served: dict[str, bytes] = {}  # token -> JSON body to serve (e.g. a JWKS)
        self._redirects: dict[str, str] = {}  # token -> Location to 302 toward
        registry = self._registry
        served = self._served
        redirects = self._redirects

        class _Handler(BaseHTTPRequestHandler):
            def _dispatch(self) -> None:  # noqa: ANN001
                parsed = urlparse(self.path)
                token = ""
                parts = [p for p in parsed.path.split("/") if p]
                if len(parts) >= 2 and parts[0] in ("c", "jwks", "r"):
                    token = parts[1]
                length = int(self.headers.get("Content-Length", 0) or 0)
                body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
                registry.record(
                    CanaryHit(
                        token=token,
                        method=self.command,
                        path=self.path,
                        headers={k.lower(): v for k, v in self.headers.items()},
                        body=body,
                    )
                )
                # A redirect token bounces the caller to a second host -- used to
                # prove the server follows cross-origin redirects (SSRF bypass).
                if token and token in redirects:
                    self.send_response(302)
                    self.send_header("Location", redirects[token])
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                # Serve a registered body (e.g. a JWKS for a jku-trust probe) so a
                # server that validates our forged token actually succeeds.
                payload = served.get(token, b'{"ok":true}')
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = _dispatch
            do_POST = _dispatch
            do_PUT = _dispatch
            do_HEAD = _dispatch

            def log_message(self, *_args: object) -> None:  # silence stderr
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return self._server.server_address[1]

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def new_token(self) -> str:
        return secrets.token_hex(8)

    def url_for(self, token: str) -> str:
        return f"{self.base_url}/c/{token}"

    def jwks_url_for(self, token: str) -> str:
        return f"{self.base_url}/jwks/{token}"

    def serve_json(self, token: str, body: dict) -> None:
        """Register a JSON body the canary returns when ``token`` is fetched."""
        self._served[token] = json.dumps(body).encode("utf-8")

    def redirect_url_for(self, token: str) -> str:
        return f"{self.base_url}/r/{token}"

    def register_redirect(self, token: str, location: str) -> None:
        """Make ``/r/<token>`` reply 302 toward ``location``."""
        self._redirects[token] = location

    def was_hit(self, token: str) -> bool:
        return bool(self._registry.hits_for(token))

    def hits_for(self, token: str) -> list[CanaryHit]:
        return self._registry.hits_for(token)

    def __enter__(self) -> CanaryServer:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()
