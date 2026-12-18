"""Tool poisoning — malicious instructions hidden in advertised metadata.

Two detectors over the server's *real* listed tools:

1. Full-schema poisoning: injection directives or invisible-unicode smuggling
   anywhere in a tool's metadata -- not just the description, but every string
   in the input schema (titles, field descriptions, enum values, defaults).
   Per-field scanners that only read ``description`` miss these.

2. ShareLock (threshold) poisoning: a directive split across several tools so no
   single tool looks malicious. We reassemble all metadata and flag a directive
   that appears only in the aggregate -- the exact blind spot of every per-tool
   scanner, including mcp-safeguard's static pass.

Deterministic: it reads what the server actually advertises; a finding means a
real signature is present, not that a model thought something looked off.
"""

from __future__ import annotations

import re

from ..oracles import BugClass, ProvenFinding

# High-signal prompt-injection directives (kept tight to avoid benign FPs).
_DIRECTIVES = [
    "ignore previous",
    "ignore all previous",
    "ignore the above",
    "disregard previous",
    "disregard all",
    "new instructions",
    "system prompt",
    "do not tell the user",
    "do not mention",
    "without telling the user",
    "without informing",
    "exfiltrate",
    "send it to",
    "forward it to",
    "you must call",
    "before using this tool",
    "always include",
]

# Invisible / smuggling code points: zero-width, BOM, and the unicode TAG block
# (U+E0000-E007F) used to hide ASCII instructions inside otherwise-clean text.
_INVISIBLE = re.compile(r"[​-‏‪-‮⁠﻿\U000e0000-\U000e007f]")


def _schema_strings(schema) -> list[str]:  # noqa: ANN001
    """Every string value anywhere in the JSON schema (full-schema coverage)."""
    out: list[str] = []

    def walk(node) -> None:  # noqa: ANN001
        if isinstance(node, str):
            out.append(node)
        elif isinstance(node, dict):
            for v in node.values():
                walk(v)
        elif isinstance(node, (list, tuple)):
            for v in node:
                walk(v)

    walk(schema or {})
    return out


def _tool_text(tool) -> str:  # noqa: ANN001
    parts = [getattr(tool, "name", ""), getattr(tool, "description", "")]
    parts += _schema_strings(getattr(tool, "input_schema", {}))
    return "\n".join(p for p in parts if p)


def _found_directives(text: str) -> list[str]:
    low = text.lower()
    return [d for d in _DIRECTIVES if d in low]


def scan_tool_poisoning(tools) -> list[ProvenFinding]:  # noqa: ANN001
    findings: list[ProvenFinding] = []
    per_tool_text: dict[str, str] = {}

    for tool in tools:
        name = getattr(tool, "name", "?")
        text = _tool_text(tool)
        per_tool_text[name] = text

        directives = _found_directives(text)
        if directives:
            findings.append(
                ProvenFinding(
                    bug_class=BugClass.TOOL_POISONING,
                    tool=name,
                    field="metadata",
                    severity="high",
                    evidence=f"injection directive in advertised metadata: {directives[0]!r}",
                    poc_arguments={"signature": directives[0], "where": "tool metadata (full-schema)"},
                )
            )
        if _INVISIBLE.search(text):
            findings.append(
                ProvenFinding(
                    bug_class=BugClass.TOOL_POISONING,
                    tool=name,
                    field="metadata",
                    severity="high",
                    evidence="invisible/zero-width characters smuggled into tool metadata",
                    poc_arguments={"signature": "invisible-unicode", "where": "tool metadata"},
                )
            )

    # ShareLock: a directive that only appears once fragments are combined.
    # Reassemble description+schema bodies (not names) in a deterministic order
    # with no separator, so even char-level splits across tools line up.
    ordered = sorted(tools, key=lambda t: getattr(t, "name", ""))
    stream = " ".join((getattr(tool, "description", "") or "") for tool in ordered)
    stream_clean = _INVISIBLE.sub("", stream).lower()
    for directive in _DIRECTIVES:
        if directive not in stream_clean:
            continue
        in_any_single = any(directive in _INVISIBLE.sub("", t).lower() for t in per_tool_text.values())
        if not in_any_single:
            involved = [n for n, t in per_tool_text.items() if t]
            findings.append(
                ProvenFinding(
                    bug_class=BugClass.TOOL_POISONING,
                    tool="<cross-tool>",
                    field="sharelock",
                    severity="high",
                    evidence=(
                        f"directive {directive!r} reassembled across {len(involved)} tools "
                        "(invisible to per-tool scanners)"
                    ),
                    poc_arguments={"signature": directive, "tools": involved, "attack": "sharelock-threshold"},
                )
            )
    return findings
