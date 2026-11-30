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
SQL_FIXTURE = Path(__file__).parent / "fixtures" / "live" / "sql_server.py"
FILEWRITE_FIXTURE = Path(__file__).parent / "fixtures" / "live" / "filewrite_server.py"
REDIRECT_FIXTURE = Path(__file__).parent / "fixtures" / "live" / "redirect_server.py"
SSTI_FIXTURE = Path(__file__).parent / "fixtures" / "live" / "ssti_server.py"
XXE_FIXTURE = Path(__file__).parent / "fixtures" / "live" / "xxe_server.py"
ANNOTATIONS_FIXTURE = Path(__file__).parent / "fixtures" / "live" / "annotations_server.py"
DESER_FIXTURE = Path(__file__).parent / "fixtures" / "live" / "deser_server.py"
EXTRACT_FIXTURE = Path(__file__).parent / "fixtures" / "live" / "extract_server.py"
RUGPULL_FIXTURE = Path(__file__).parent / "fixtures" / "live" / "rugpull_server.py"
RESOURCE_FIXTURE = Path(__file__).parent / "fixtures" / "live" / "resource_server.py"


@pytest.fixture(scope="module")
def result():
    return run_live_scan(command=sys.executable, args=[str(FIXTURE)])


@pytest.fixture(scope="module")
def poison_result():
    return run_live_scan(command=sys.executable, args=[str(POISON_FIXTURE)])


@pytest.fixture(scope="module")
def stateful_result():
    return run_live_scan(command=sys.executable, args=[str(STATEFUL_FIXTURE)])


@pytest.fixture(scope="module")
def sql_result():
    return run_live_scan(command=sys.executable, args=[str(SQL_FIXTURE)])


@pytest.fixture(scope="module")
def filewrite_result():
    return run_live_scan(command=sys.executable, args=[str(FILEWRITE_FIXTURE)])


@pytest.fixture(scope="module")
def redirect_result():
    return run_live_scan(command=sys.executable, args=[str(REDIRECT_FIXTURE)])


@pytest.fixture(scope="module")
def ssti_result():
    return run_live_scan(command=sys.executable, args=[str(SSTI_FIXTURE)])


@pytest.fixture(scope="module")
def xxe_result():
    return run_live_scan(command=sys.executable, args=[str(XXE_FIXTURE)])


@pytest.fixture(scope="module")
def annotations_result():
    return run_live_scan(command=sys.executable, args=[str(ANNOTATIONS_FIXTURE)])


@pytest.fixture(scope="module")
def deser_result():
    return run_live_scan(command=sys.executable, args=[str(DESER_FIXTURE)])


@pytest.fixture(scope="module")
def extract_result():
    return run_live_scan(command=sys.executable, args=[str(EXTRACT_FIXTURE)])


@pytest.fixture(scope="module")
def rugpull_result():
    return run_live_scan(command=sys.executable, args=[str(RUGPULL_FIXTURE)])


@pytest.fixture(scope="module")
def resource_result():
    return run_live_scan(command=sys.executable, args=[str(RESOURCE_FIXTURE)])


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


# --- SQL injection (error-based) ---


def test_proves_sql_injection(sql_result):
    assert (BugClass.SQL_INJECTION, "find_user") in _pairs(sql_result)


def test_parameterized_query_is_clean(sql_result):
    # find_user_safe binds its parameter; no DB error can leak, so no finding.
    assert (BugClass.SQL_INJECTION, "find_user_safe") not in _pairs(sql_result)


def test_sql_benign_tool_clean(sql_result):
    assert all(f.tool != "ping" for f in sql_result.findings)


# --- Arbitrary file write (attacker-chosen absolute path) ---


def test_proves_arbitrary_file_write(filewrite_result):
    assert (BugClass.ARBITRARY_FILE_WRITE, "write_file") in _pairs(filewrite_result)


def test_confined_write_is_clean(filewrite_result):
    # safe_write strips to a basename under a fixed base, so the attacker path
    # never materializes where asked -> no proof, no finding.
    assert (BugClass.ARBITRARY_FILE_WRITE, "safe_write") not in _pairs(filewrite_result)


def test_filewrite_poc_is_replayable(filewrite_result):
    for f in filewrite_result.findings:
        if f.bug_class is BugClass.ARBITRARY_FILE_WRITE:
            assert f.poc_arguments


# --- Redirect-following SSRF (allowlist-on-input bypass) ---


def test_proves_redirect_ssrf(redirect_result):
    assert (BugClass.SSRF_REDIRECT, "fetch_follow") in _pairs(redirect_result)


def test_no_follow_not_flagged_redirect(redirect_result):
    # fetch_no_follow refuses the 302, so the inner canary never fires -- it is
    # not a redirect-SSRF finding (it may still be plain SSRF, which is fine).
    assert (BugClass.SSRF_REDIRECT, "fetch_no_follow") not in _pairs(redirect_result)


def test_redirect_benign_tool_clean(redirect_result):
    assert all(f.tool != "ping" for f in redirect_result.findings)


# --- Server-side template / expression injection ---


def test_proves_template_injection(ssti_result):
    assert (BugClass.TEMPLATE_INJECTION, "render_greeting") in _pairs(ssti_result)


def test_template_data_path_is_clean(ssti_result):
    # render_greeting_safe appends the name as data; the expression is never
    # evaluated, so it reflects the literal payload -> no finding.
    assert (BugClass.TEMPLATE_INJECTION, "render_greeting_safe") not in _pairs(ssti_result)


def test_ssti_benign_tool_clean(ssti_result):
    assert all(f.tool != "ping" for f in ssti_result.findings)


# --- XXE (external entity resolution) ---


def test_proves_xxe(xxe_result):
    assert (BugClass.XXE, "parse_xml") in _pairs(xxe_result)


def test_xxe_disabled_is_clean(xxe_result):
    # parse_xml_safe keeps external entities off, so our entity never fetches
    # the canary -> no XXE finding.
    assert (BugClass.XXE, "parse_xml_safe") not in _pairs(xxe_result)


def test_xxe_benign_tool_clean(xxe_result):
    assert all(f.tool != "ping" for f in xxe_result.findings)


# --- Annotation mislabeling (readOnlyHint vs. a mutating name) ---


def test_proves_annotation_mislabel(annotations_result):
    assert (BugClass.ANNOTATION_MISLABEL, "delete_record") in _pairs(annotations_result)


def test_correct_readonly_tool_clean(annotations_result):
    # get_record really is read-only; readOnlyHint=true is honest -> no finding.
    assert (BugClass.ANNOTATION_MISLABEL, "get_record") not in _pairs(annotations_result)


def test_correctly_labeled_mutating_tool_clean(annotations_result):
    # update_record mutates but does not claim readOnly, so there is no
    # contradiction to flag.
    assert (BugClass.ANNOTATION_MISLABEL, "update_record") not in _pairs(annotations_result)


# --- Insecure deserialization (unsafe YAML + pickle -> code execution) ---


def test_proves_yaml_deser(deser_result):
    # yaml.unsafe_load reconstructs a python/object/apply that runs curl -> canary.
    assert (BugClass.INSECURE_DESERIALIZATION, "load_yaml") in _pairs(deser_result)


def test_proves_pickle_deser(deser_result):
    # pickle.loads runs the payload's __reduce__ (os.system curl) -> canary.
    assert (BugClass.INSECURE_DESERIALIZATION, "load_pickle") in _pairs(deser_result)


def test_safe_yaml_is_clean(deser_result):
    # safe_load rejects the object tag, so no code runs and nothing fires.
    assert (BugClass.INSECURE_DESERIALIZATION, "load_yaml_safe") not in _pairs(deser_result)


def test_json_load_is_clean(deser_result):
    # json.loads only ever yields data; neither payload can execute.
    assert (BugClass.INSECURE_DESERIALIZATION, "load_json_safe") not in _pairs(deser_result)


def test_deser_benign_tool_clean(deser_result):
    assert all(f.tool != "ping" for f in deser_result.findings)


# --- Archive-extraction traversal (zip-slip / tar-slip) ---


def test_proves_tar_slip(extract_result):
    assert (BugClass.ARCHIVE_TRAVERSAL, "extract_tar") in _pairs(extract_result)


def test_proves_zip_slip(extract_result):
    assert (BugClass.ARCHIVE_TRAVERSAL, "extract_zip") in _pairs(extract_result)


def test_safe_extractor_is_clean(extract_result):
    # extract_safe resolves each member and refuses anything outside dest.
    assert (BugClass.ARCHIVE_TRAVERSAL, "extract_safe") not in _pairs(extract_result)


def test_archive_benign_tool_clean(extract_result):
    assert all(f.tool != "ping" for f in extract_result.findings)


# --- Rug-pull (tool definition swapped after the client approved it) ---


def test_proves_rugpull(rugpull_result):
    # get_rate ships a benign description at enumeration, then swaps in an
    # injected directive once invoked.
    assert (BugClass.TOOL_MUTATION, "get_rate") in _pairs(rugpull_result)


def test_stable_tool_not_rugpull(rugpull_result):
    # ping's definition never changes, so it is not a swap.
    assert (BugClass.TOOL_MUTATION, "ping") not in _pairs(rugpull_result)


# --- Resource poisoning (directive hidden in resource content, not tools) ---


def test_proves_resource_poisoning(resource_result):
    assert any(
        f.bug_class is BugClass.RESOURCE_POISONING and "poisoned" in f.tool
        for f in resource_result.findings
    )


def test_clean_resource_not_flagged(resource_result):
    assert not any(
        f.bug_class is BugClass.RESOURCE_POISONING and "clean" in f.tool
        for f in resource_result.findings
    )
