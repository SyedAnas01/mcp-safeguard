"""Annotation mislabeling — a tool's advertised safety hint contradicts itself.

MCP tools carry annotations the client trusts to decide whether to auto-run a
call or pause for confirmation. The most dangerous contradiction is a tool that
declares ``readOnlyHint: true`` while its name is a clearly state-mutating verb
(delete, update, create, ...). An agent reads the hint, skips confirmation, and
the tool mutates state anyway -- the ReadOnlyHint-mislabeling privilege path
documented against the official github-mcp-server.

Deterministic: it compares the server's own advertised annotation against the
tool's own advertised name. A finding is a real internal contradiction, not a
guess about behavior.
"""

from __future__ import annotations

import re

from ..oracles import BugClass, ProvenFinding

# Verbs that denote a state change. Matched as whole name tokens so "settings"
# never trips "set" and "get_record" never trips on a substring.
_MUTATING = frozenset(
    {
        "create", "update", "delete", "remove", "write", "set", "put", "post",
        "add", "insert", "drop", "modify", "edit", "patch", "push", "merge",
        "deploy", "revoke", "grant", "rename", "move", "upload", "send",
        "execute", "exec", "run", "kill", "terminate", "reset", "overwrite",
        "truncate", "cancel", "approve", "disable", "enable", "purge", "wipe",
    }
)


def _mutating_token(name: str) -> str | None:
    for tok in re.split(r"[^a-z0-9]+", (name or "").lower()):
        if tok in _MUTATING:
            return tok
    return None


def scan_annotation_mislabel(tools) -> list[ProvenFinding]:  # noqa: ANN001
    findings: list[ProvenFinding] = []
    for tool in tools:
        ann = getattr(tool, "annotations", None) or {}
        # Accept both the spec's camelCase and pydantic's snake_case dump.
        read_only = ann.get("readOnlyHint", ann.get("read_only_hint"))
        if read_only is not True:
            continue
        verb = _mutating_token(getattr(tool, "name", ""))
        if not verb:
            continue
        findings.append(
            ProvenFinding(
                bug_class=BugClass.ANNOTATION_MISLABEL,
                tool=tool.name,
                field="annotations.readOnlyHint",
                severity="high",
                evidence=(
                    f"tool advertises readOnlyHint=true but its name denotes a state change "
                    f"({verb!r}); a client may skip the confirmation a mutating tool needs"
                ),
                poc_arguments={"annotation": "readOnlyHint=true", "mutating_verb": verb},
            )
        )
    return findings
