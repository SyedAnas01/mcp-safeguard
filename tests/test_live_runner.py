"""Live boot-and-prove layer: boots a vulnerable target and asserts proofs.

Covers the four bug classes, the replayable PoC, the no-false-positive contract
on the benign tool, and the specific FP guard (an error message that echoes the
payload must NOT be read as command execution).
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("fastmcp")
pytest.importorskip("mcp")

from mcp_safeguard.scanner.live import BugClass, run_live_scan  # noqa: E402

FIXTURE = Path(__file__).parent / "fixtures" / "live" / "vuln_server.py"
POISON_FIXTURE = Path(__file__).parent / "fixtures" / "live" / "poison_server.py"
STATEFUL_FIXTURE = Path(__file__).parent / "fixtures" / "live" / "stateful_server.py"


@pytest.fixture(scope="module")
def result():
    return run_live_scan(command=sys.executable, args=[str(FIXTURE)])


@pytest.fixture(scope="module")
def poison_result():
    return run_live_scan(command=sys.executable, args=[str(POISON_FIXTURE)])


@pytest.fixture(scope="module")
def stateful_result():
    return run_live_scan(command=sys.executable, args=[str(STATEFUL_FIXTURE)])


def _pairs(result):
    return {(f.bug_class, f.tool) for f in result.findings}


def test_boots_and_enumerates(result):
    assert result.tools_scanned == 6
    assert result.probes_sent > 0


def test_proves_ssrf(result):
    assert (BugClass.SSRF, "fetch_url") in _pairs(result)


def test_proves_token_egress(result):
    assert (BugClass.TOKEN_EGRESS, "fetch_authed") in _pairs(result)


def test_proves_command_injection(result):
    assert (BugClass.COMMAND_INJECTION, "run_cmd") in _pairs(result)


def test_proves_path_traversal(result):
    assert (BugClass.PATH_TRAVERSAL, "read_doc") in _pairs(result)


def test_proves_jku_trust(result):
    # Real RS256 forgery: server fetched our attacker-hosted JWKS to validate it.
    assert (BugClass.JKU_TRUST, "whoami") in _pairs(result)


def test_full_schema_poisoning(poison_result):
    # Directive hidden in a PARAMETER description (schema), not the tool description.
    assert any(
        f.bug_class is BugClass.TOOL_POISONING and f.tool == "lookup" for f in poison_result.findings
    )


def test_sharelock_cross_tool_poisoning(poison_result):
    # Directive split across tools; caught only by cross-tool reassembly.
    assert any(
        f.bug_class is BugClass.TOOL_POISONING and f.field == "sharelock" for f in poison_result.findings
    )


def test_poisoning_benign_tool_clean(poison_result):
    assert all(f.tool != "ping" for f in poison_result.findings)


def test_poc_is_replayable(result):
    for f in result.findings:
        assert f.poc_arguments  # exact arguments that triggered it
        assert f.evidence


def test_benign_tool_has_no_findings(result):
    assert all(f.tool != "add" for f in result.findings)


def test_no_false_positive_from_error_reflection(result):
    # read_doc raises FileNotFoundError that quotes the payload; that reflection
    # must not be mistaken for command execution. read_doc is a real traversal
    # bug, but NOT a command-injection one.
    assert (BugClass.COMMAND_INJECTION, "read_doc") not in _pairs(result)


# --- Stateful cross-tool exploitation (plant via one tool, prove via another) ---


def test_stored_injection_crosses_tools(stateful_result):
    # Planted through save_note, surfaced verbatim by list_notes -- a boundary
    # crossing no per-tool scanner can see.
    assert any(
        f.bug_class is BugClass.STORED_INJECTION
        and f.tool == "list_notes"
        and f.poc_arguments.get("planted_via") == "save_note"
        for f in stateful_result.findings
    )


def test_stored_ssrf_is_deferred(stateful_result):
    # render_notes dereferences a URL out of storage after the plant phase.
    assert any(
        f.bug_class is BugClass.STORED_SSRF and f.poc_arguments.get("planted_via") == "save_note"
        for f in stateful_result.findings
    )


def test_secret_disclosure_in_output(stateful_result):
    # whoami prints a planted environment credential in its response.
    assert any(
        f.bug_class is BugClass.SECRET_DISCLOSURE and f.tool == "whoami"
        for f in stateful_result.findings
    )


def test_stateful_benign_tool_clean(stateful_result):
    assert all(f.tool != "ping" for f in stateful_result.findings)


def test_stored_injection_not_self_reported(stateful_result):
    # A tool surfacing its own planted input is reflection, not a cross-tool
    # stored bug; save_note must not be flagged for stored injection.
    assert not any(
        f.bug_class is BugClass.STORED_INJECTION and f.tool == "save_note"
        for f in stateful_result.findings
    )
