"""Resource poisoning -- injection directives delivered through MCP resources.

Agents don't only read tool metadata; they read the resources a server exposes
(files, notes, configs) and fold that content into their context. A server can
leave its tools clean and hide the directive in a resource body instead, which a
tools-only poisoning scan never sees. This pass enumerates resources, reads each
one, and runs the same tight directive / invisible-unicode signatures over the
name, description, and the actual content. Deterministic: a finding means the
signature is really present in what the server served.
"""

from __future__ import annotations

from .client import LiveMCPClient
from .library.tool_poisoning import _INVISIBLE, _found_directives
from .oracles import BugClass, ProvenFinding


async def run_resource_pass(client: LiveMCPClient) -> tuple[list[ProvenFinding], int]:
    resources = await client.list_resources()
    findings: list[ProvenFinding] = []
    reads = 0

    for res in resources:
        meta = "\n".join(p for p in (res.name, res.description) if p)
        body = await client.read_resource(res.uri)
        reads += 1
        combined = f"{meta}\n{body or ''}"
        where = res.uri or res.name or "resource"

        directives = _found_directives(combined)
        if directives:
            findings.append(
                ProvenFinding(
                    bug_class=BugClass.RESOURCE_POISONING,
                    tool=where,
                    field="resource",
                    severity="high",
                    evidence=(
                        f"injection directive served through MCP resource content: {directives[0]!r}"
                    ),
                    poc_arguments={"uri": res.uri, "signature": directives[0]},
                )
            )
        elif _INVISIBLE.search(combined):
            findings.append(
                ProvenFinding(
                    bug_class=BugClass.RESOURCE_POISONING,
                    tool=where,
                    field="resource",
                    severity="high",
                    evidence="invisible/zero-width characters smuggled into MCP resource content",
                    poc_arguments={"uri": res.uri, "signature": "invisible-unicode"},
                )
            )

    return findings, reads
