from mcp_safeguard import cli
from mcp_safeguard.scanner.live.oracles import BugClass, ProvenFinding


def test_live_finding_is_verdict_plus_poc_lines():
    f = ProvenFinding(BugClass.SSRF, "fetch_status", "url", "high",
                      "canary hit\nfrom 127.0.0.1", {"url": "http://127.0.0.1:1/x"})
    lines = cli._format_live_finding(f)
    assert "PROVEN" in lines[0] and "ssrf" in lines[0] and "fetch_status(url)" in lines[0]
    assert any('fetch_status({"url": "http://127.0.0.1:1/x"})' in ln for ln in lines)
    assert all("\n" not in ln for ln in lines)


def test_live_boot_failure_is_a_message_not_a_traceback(capsys):
    rc = cli._run_live("/nonexistent/definitely-not-a-binary", [])
    err = capsys.readouterr().err
    assert rc == 2 and "could not boot" in err and "Traceback" not in err
