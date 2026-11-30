"""CVE-corpus oracle library — the MCP-native bug classes.

Layered on the four generic oracles in the parent package, these encode the
classes Cognivators' own CVEs and field research keep hitting:

- :mod:`jku_trust` — a server that trusts an attacker-controlled signing-key URL
  (``jku`` / ``jwks_uri``) in a JWT header. Proven by forging a token signed
  with our own key and watching the server fetch our JWKS to validate it.
- :mod:`tool_poisoning` — malicious instructions hidden anywhere in a tool's
  advertised metadata (full-schema poisoning), including ShareLock-style
  directives split across several tools so per-tool scanners miss them.
"""

from __future__ import annotations

from .jku_trust import jku_probes
from .tool_poisoning import scan_tool_poisoning

__all__ = ["jku_probes", "scan_tool_poisoning"]
