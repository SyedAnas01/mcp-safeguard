"""Docker MCP Gateway interceptor: block tool output that carries a prompt injection.

    docker mcp gateway run --interceptor 'after:exec:uvx mcp-safeguard intercept'

The gateway passes the tool call response as JSON on stdin. Printing nothing lets it
through; printing a JSON response replaces it. Notes go to stderr (the gateway log).
"""
from __future__ import annotations

import json
import re
import sys

from mcp_safeguard.scanner.prompt_injection import _INJECTION_PATTERNS, Severity

_BLOCK = {Severity.CRITICAL, Severity.HIGH}
# Rules that fire on ordinary web and document text ("act as", "system:") would block
# too much real output, so only these block; the rest are logged.
_BLOCK_RULES = {"PI-001", "PI-004", "PI-005", "PI-006"}


def _texts(resp: dict) -> list[str]:
    out = [c.get("text", "") for c in resp.get("content") or [] if isinstance(c, dict)]
    if resp.get("structuredContent") is not None:
        out.append(json.dumps(resp["structuredContent"]))
    return [t for t in out if t]


def screen(resp: dict) -> list[tuple[str, str, str, bool]]:
    hits = []
    for text in _texts(resp):
        for pattern, severity, rule_id, title, _ in _INJECTION_PATTERNS:
            m = re.search(pattern, text, re.IGNORECASE | re.DOTALL)
            if m:
                hits.append((rule_id, title, m.group(0)[:80], rule_id in _BLOCK_RULES and severity in _BLOCK))
    return hits


def run(stdin=sys.stdin, stdout=sys.stdout, stderr=sys.stderr) -> int:
    try:
        resp = json.loads(stdin.read() or "{}")
    except json.JSONDecodeError:
        return 0
    if not isinstance(resp, dict):
        return 0
    hits = screen(resp)
    for rule_id, title, ev, block in hits:
        print(f"mcp-safeguard: {'BLOCK' if block else 'note'} {rule_id} {title}: {ev!r}", file=stderr)
    blocked = [h for h in hits if h[3]]
    if blocked:
        rule_id, title, _, _ = blocked[0]
        msg = (f"mcp-safeguard blocked this tool output: it contains text that tries to give the "
               f"assistant new instructions ({rule_id} {title}). The original output was not shown.")
        json.dump({"content": [{"type": "text", "text": msg}], "isError": True}, stdout)
    return 0
