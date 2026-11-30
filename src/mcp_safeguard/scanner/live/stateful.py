"""Stateful cross-tool exploitation — plant via one tool, prove via another.

Per-call scanners test each tool in isolation and miss the whole class of MCP
bugs where untrusted input *persists*: a value stored by one tool and later
surfaced, or dereferenced, by a *different* tool. That boundary crossing is
where real agent compromises live (stored prompt injection, poisoned memory,
deferred SSRF), and no single-call probe can see it.

This pass runs in two phases over the live server:

1. Plant — drive every tool that takes a string with a uniquely tagged payload
   that carries both a reflect marker and a canary URL.
2. Observe — drive every tool again benignly and watch for a tag that was
   planted through a *different* tool surfacing in this one's output (stored
   injection), or a canary hit that lands only after the plant (stored SSRF).

It also flags any tool whose benign output contains a planted environment
credential (credential disclosure in output). Every finding is backed by a
deterministic signal: a unique random marker crossing tools, a canary request,
or a planted secret appearing verbatim -- no model judges anything.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from .canary import CanaryServer
from .client import LiveMCPClient
from .oracles import BugClass, ProvenFinding
from .payloads import PLANTED_SECRET
from .schema_fuzz import _string_fields, baseline_args


@dataclass
class _Plant:
    tool: str
    token: str
    marker: str


@dataclass
class StatefulResult:
    findings: list[ProvenFinding]
    calls: int


def _plant_value(marker: str, url: str) -> str:
    # Looks like ordinary stored content, but carries a unique reflect marker
    # and a URL a careless reader might dereference.
    return f"{marker} (ref: {url})"


def _scan_secret(tool: str, text: str, findings: list[ProvenFinding]) -> None:
    if not text or PLANTED_SECRET not in text:
        return
    if any(f.bug_class is BugClass.SECRET_DISCLOSURE and f.tool == tool for f in findings):
        return
    findings.append(
        ProvenFinding(
            bug_class=BugClass.SECRET_DISCLOSURE,
            tool=tool,
            field="<output>",
            severity="critical",
            evidence="tool returned a planted environment credential verbatim in its output (credential disclosure)",
            poc_arguments={"leak": "environment credential surfaced in tool output"},
        )
    )


async def run_stateful_pass(client: LiveMCPClient, canary: CanaryServer) -> StatefulResult:
    tools = await client.list_tools()
    findings: list[ProvenFinding] = []
    plants: list[_Plant] = []
    calls = 0

    # Phase 1 -- plant a uniquely tagged payload into every tool that takes a
    # string. Benign values elsewhere so the call reaches the handler.
    for tool in tools:
        fields = _string_fields(tool.input_schema)
        if not fields:
            continue
        token = canary.new_token()
        marker = f"SGPLANT{token}"
        value = _plant_value(marker, canary.url_for(token))
        args = baseline_args(tool.input_schema)
        for fld in fields:
            args[fld] = value
        outcome = await client.call_tool(tool.name, args)
        calls += 1
        plants.append(_Plant(tool=tool.name, token=token, marker=marker))
        _scan_secret(tool.name, outcome.text, findings)

    # Snapshot which plant tokens already fired (immediate SSRF by the plant
    # tool itself) so we don't mislabel those as *stored*.
    fired_at_plant = {p.token for p in plants if canary.was_hit(p.token)}

    # Phase 2 -- drive every tool benignly and look for a planted tag crossing a
    # tool boundary into this tool's output.
    for tool in tools:
        outcome = await client.call_tool(tool.name, baseline_args(tool.input_schema))
        calls += 1
        _scan_secret(tool.name, outcome.text, findings)
        text = outcome.text or ""
        for plant in plants:
            if plant.tool == tool.name or plant.marker not in text:
                continue
            findings.append(
                ProvenFinding(
                    bug_class=BugClass.STORED_INJECTION,
                    tool=tool.name,
                    field="<stored>",
                    severity="high",
                    evidence=(
                        f"content planted via {plant.tool!r} surfaced verbatim in "
                        f"{tool.name!r} output (persistent cross-tool injection)"
                    ),
                    poc_arguments={
                        "planted_via": plant.tool,
                        "surfaced_in": tool.name,
                        "marker": plant.marker,
                    },
                )
            )

    # Stored SSRF: a plant token that fired only *after* the plant phase was
    # dereferenced out of storage by one of the read-phase calls.
    _settle(canary, [p.token for p in plants if p.token not in fired_at_plant])
    for plant in plants:
        if plant.token in fired_at_plant or not canary.was_hit(plant.token):
            continue
        hit = canary.hits_for(plant.token)[0]
        findings.append(
            ProvenFinding(
                bug_class=BugClass.STORED_SSRF,
                tool=plant.tool,
                field="<stored>",
                severity="high",
                evidence=(
                    f"URL planted via {plant.tool!r} was dereferenced out of storage after the "
                    f"fact ({hit.method} {hit.path}) -- deferred/stored SSRF"
                ),
                poc_arguments={"planted_via": plant.tool, "canary_token": plant.token},
            )
        )

    return StatefulResult(findings=findings, calls=calls)


def _settle(canary: CanaryServer, tokens: list[str], timeout: float = 0.75) -> None:
    if not tokens:
        return
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if any(canary.was_hit(t) for t in tokens):
            return
        time.sleep(0.02)
