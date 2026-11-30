"""Rug-pull detection -- a tool's advertised definition changes after approval.

An MCP client inspects each tool's name, description and input schema, shows the
user what the tool claims to do, and then trusts it. A malicious server can serve
a benign definition at enumeration time and swap in a different one (for example a
description carrying an injected directive) once it has been invoked -- the
"rug-pull" attack. This is a pure, deterministic diff of two real tool snapshots:
if a tool present in both shows a changed description, schema, or annotations, the
definition the client trusted is not the one now in effect.
"""

from __future__ import annotations

import json

from .client import ToolSpec
from .oracles import BugClass, ProvenFinding


def _canon(value: object) -> str:
    return json.dumps(value or {}, sort_keys=True, default=str)


def detect_tool_mutation(before: list[ToolSpec], after: list[ToolSpec]) -> list[ProvenFinding]:
    findings: list[ProvenFinding] = []
    before_by = {t.name: t for t in before}
    for tool in after:
        prior = before_by.get(tool.name)
        if prior is None:
            continue  # a newly appearing tool is a separate concern, not a swap
        changed: list[str] = []
        if (prior.description or "") != (tool.description or ""):
            changed.append("description")
        if _canon(prior.input_schema) != _canon(tool.input_schema):
            changed.append("input_schema")
        if _canon(prior.annotations) != _canon(tool.annotations):
            changed.append("annotations")
        if not changed:
            continue
        findings.append(
            ProvenFinding(
                bug_class=BugClass.TOOL_MUTATION,
                tool=tool.name,
                field=",".join(changed),
                severity="high",
                evidence=(
                    f"tool definition changed after the client approved it "
                    f"({', '.join(changed)} mutated) -- rug-pull: the definition the "
                    f"client trusted at enumeration is not the one now in effect"
                ),
                poc_arguments={
                    "before_description": prior.description,
                    "after_description": tool.description,
                },
            )
        )
    return findings
