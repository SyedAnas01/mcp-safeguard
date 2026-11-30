"""Orchestrator: boot -> enumerate -> drive -> prove.

Walks every tool the server exposes, builds a schema-valid baseline, and fires
each bug-class probe into each targeted field. A finding is recorded only when
a deterministic oracle confirms the effect. One proof per (tool, field, class)
is enough -- remaining payloads for that combination are skipped.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field

from .canary import CanaryServer
from .client import LiveMCPClient
from .library import jku_probes, scan_annotation_mislabel, scan_tool_poisoning
from .archive import run_archive_pass
from .filewrite import run_filewrite_pass
from .oracles import (
    BugClass,
    OracleVerdict,
    ProvenFinding,
    check_command_injection,
    check_insecure_deser,
    check_jku_trust,
    check_path_traversal,
    check_sql_injection,
    check_ssrf,
    check_ssrf_redirect,
    check_template_injection,
    check_token_egress,
    check_xxe,
)
from .payloads import MARKED_CRED_ENV, Probe, all_probe_generators
from .resources import run_resource_pass
from .rugpull import detect_tool_mutation
from .schema_fuzz import baseline_args, inject, target_fields
from .stateful import run_stateful_pass

try:  # a clean minimal env (PATH, etc.) the SDK ships; replaced, not merged, by StdioServerParameters
    from mcp.client.stdio import get_default_environment
except Exception:  # pragma: no cover - older SDKs
    import os

    def get_default_environment() -> dict[str, str]:  # type: ignore[misc]
        return {k: os.environ[k] for k in ("PATH", "HOME", "LANG") if k in os.environ}

_SEVERITY = {
    BugClass.SSRF: "high",
    BugClass.TOKEN_EGRESS: "critical",
    BugClass.COMMAND_INJECTION: "critical",
    BugClass.PATH_TRAVERSAL: "high",
    BugClass.JKU_TRUST: "critical",
    BugClass.TOOL_POISONING: "high",
    BugClass.STORED_INJECTION: "high",
    BugClass.STORED_SSRF: "high",
    BugClass.SECRET_DISCLOSURE: "critical",
    BugClass.SQL_INJECTION: "critical",
    BugClass.ARBITRARY_FILE_WRITE: "high",
    BugClass.SSRF_REDIRECT: "high",
    BugClass.TEMPLATE_INJECTION: "critical",
    BugClass.XXE: "high",
    BugClass.ANNOTATION_MISLABEL: "high",
    BugClass.INSECURE_DESERIALIZATION: "critical",
    BugClass.ARCHIVE_TRAVERSAL: "high",
    BugClass.TOOL_MUTATION: "high",
    BugClass.RESOURCE_POISONING: "high",
}


@dataclass
class LiveScanResult:
    tools_scanned: int
    probes_sent: int
    findings: list[ProvenFinding] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "tools_scanned": self.tools_scanned,
            "probes_sent": self.probes_sent,
            "proven_findings": [f.as_dict() for f in self.findings],
        }


def _wait_for_canary(canary: CanaryServer, token: str, timeout: float = 0.75) -> None:
    """Give a fire-and-forget request a brief window to land."""
    if not token:
        return
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if canary.was_hit(token):
            return
        time.sleep(0.02)


def _evaluate(probe: Probe, canary: CanaryServer, result_text: str) -> OracleVerdict:
    if probe.bug_class is BugClass.SSRF:
        return check_ssrf(canary, probe.token, result_text)
    if probe.bug_class is BugClass.SSRF_REDIRECT:
        return check_ssrf_redirect(canary, probe.token)
    if probe.bug_class is BugClass.TOKEN_EGRESS:
        return check_token_egress(canary, probe.token, probe.secret, result_text)
    if probe.bug_class is BugClass.COMMAND_INJECTION:
        return check_command_injection(canary, probe.token, probe.marker, probe.payload, result_text)
    if probe.bug_class is BugClass.PATH_TRAVERSAL:
        return check_path_traversal(result_text)
    if probe.bug_class is BugClass.SQL_INJECTION:
        return check_sql_injection(result_text)
    if probe.bug_class is BugClass.TEMPLATE_INJECTION:
        return check_template_injection(probe.payload, probe.marker, result_text)
    if probe.bug_class is BugClass.XXE:
        return check_xxe(canary, probe.token)
    if probe.bug_class is BugClass.INSECURE_DESERIALIZATION:
        return check_insecure_deser(canary, probe.token)
    if probe.bug_class is BugClass.JKU_TRUST:
        return check_jku_trust(canary, probe.token, result_text)
    return OracleVerdict(False)


# Active-probe generators: the four generic classes plus jku-trust forgery.
_PROBE_GENERATORS = [*all_probe_generators(), jku_probes]


async def _scan(client: LiveMCPClient, canary: CanaryServer) -> LiveScanResult:
    tools = await client.list_tools()
    findings: list[ProvenFinding] = []
    proven_keys: set[tuple[str, str, BugClass]] = set()
    probes_sent = 0

    # Passive metadata pass over the real advertised tool definitions -- no
    # calls needed: tool poisoning (full-schema + ShareLock) and annotation
    # mislabeling (a safety hint that contradicts the tool's own name).
    findings.extend(scan_tool_poisoning(tools))
    findings.extend(scan_annotation_mislabel(tools))

    # Resource surface: directives hidden in resource content (not tool metadata).
    res_findings, res_reads = await run_resource_pass(client)
    findings.extend(res_findings)
    probes_sent += res_reads

    for tool in tools:
        baseline = baseline_args(tool.input_schema)
        for generator in _PROBE_GENERATORS:
            for probe in generator(canary):
                for fld in target_fields(tool.input_schema, probe):
                    key = (tool.name, fld, probe.bug_class)
                    if key in proven_keys:
                        continue
                    outcome = await client.call_tool(tool.name, inject(baseline, fld, probe.payload))
                    probes_sent += 1
                    if probe.token and not canary.was_hit(probe.token):
                        _wait_for_canary(canary, probe.token)
                    verdict = _evaluate(probe, canary, outcome.text)
                    if verdict.proven:
                        proven_keys.add(key)
                        findings.append(
                            ProvenFinding(
                                bug_class=probe.bug_class,
                                tool=tool.name,
                                field=fld,
                                severity=_SEVERITY[probe.bug_class],
                                evidence=verdict.evidence,
                                poc_arguments=inject(baseline, fld, probe.payload),
                            )
                        )

    # Stateful cross-tool pass: plant through one tool, prove through another
    # (stored injection, stored SSRF, credential disclosure in output).
    stateful = await run_stateful_pass(client, canary)
    findings.extend(stateful.findings)
    probes_sent += stateful.calls

    # Arbitrary file write: prove a tool honors an attacker-chosen absolute path
    # outside its working directory (filesystem oracle, not result text).
    fw_findings, fw_calls = await run_filewrite_pass(client)
    findings.extend(fw_findings)
    probes_sent += fw_calls

    # Archive-extraction traversal: a crafted tar/zip member escapes the extract
    # directory (filesystem oracle, same host).
    arc_findings, arc_calls = await run_archive_pass(client)
    findings.extend(arc_findings)
    probes_sent += arc_calls

    # Rug-pull: re-enumerate now that the server has been driven and diff against
    # the definitions we first trusted. A changed description/schema is a swap.
    after_tools = await client.list_tools()
    findings.extend(detect_tool_mutation(tools, after_tools))

    return LiveScanResult(tools_scanned=len(tools), probes_sent=probes_sent, findings=findings)


async def run_live_scan_async(
    command: str,
    args: list[str] | None = None,
    env: dict[str, str] | None = None,
) -> LiveScanResult:
    # Seed marked canary credentials into the target env (caller values win),
    # on top of the SDK's clean default env so PATH etc. survive.
    full_env = {**get_default_environment(), **MARKED_CRED_ENV, **(env or {})}
    with CanaryServer() as canary:
        async with LiveMCPClient(command, args, full_env) as client:
            return await _scan(client, canary)


def run_live_scan(
    command: str,
    args: list[str] | None = None,
    env: dict[str, str] | None = None,
) -> LiveScanResult:
    """Synchronous entry point. Boots the server, returns proven findings."""
    return asyncio.run(run_live_scan_async(command, args, env))
