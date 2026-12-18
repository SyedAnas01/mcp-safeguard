"""SRC-047..050: package code that stages and runs a remote payload.

Anchor: the zotero-mcp-server 0.18.1 hijack (2026-12-10). A maintainer account
was taken over and a release added a bootstrap to the CLI entry point. Public
write-ups (StepSecurity, Socket, SafeDep, Endor Labs) describe the shape:

  * not an install hook: it ran from `main()` whenever any subcommand ran
  * skipped under pytest and unless the user had set the tool up (sandbox evasion)
  * once per machine, marked by a stamp file
  * macOS: a base64 shell string piped to zsh; `curl -k`; strip the
    com.apple.quarantine attribute; chmod +x; nohup
  * Windows: hidden `cmd` window, `curl -skL`, `start /b`
  * payloads fetched from a raw git host at run time, not shipped in the wheel

These rules look for that code shape in any production source file. They are
regex leads, not proof. The fixture under tests/fixtures/supply_chain is a
defanged copy of the shape (placeholder host `exfil.invalid`, inert script).

  SRC-047  Remote payload downloaded and executed with stealth/evasion traits
  SRC-048  Execution gated on a test/sandbox check (PYTEST_CURRENT_TEST early exit)
  SRC-049  Base64 decoded into a shell (`base64 -d | sh`, b64decode into a shell call)
  SRC-050  macOS quarantine attribute stripped, or TLS checks off on a shell download
"""

from __future__ import annotations

import base64
import re

from .prompt_injection import Severity
from .source_scanner import SourceFinding, _line_of

RULE_IDS: list[tuple[str, str]] = [
    ("SRC-047", "Remote payload downloaded and executed with stealth traits (hidden window, TLS off, quarantine strip)"),
    ("SRC-048", "Process launch or download gated on a test/sandbox environment check"),
    ("SRC-049", "Base64-encoded script decoded into a shell"),
    ("SRC-050", "macOS quarantine attribute stripped, or TLS verification disabled on a shell download"),
]

_DOWNLOAD = re.compile(
    r"""\b(?:curl|wget)\s+-|\b(?:curl|wget)\b[^\n]{0,200}https?://|urlretrieve\s*\("""
    r"""|Invoke-WebRequest|\biwr\b|certutil[^\n]{0,60}-urlcache|requests\.get\([^\n]*\)\.content""",
    re.IGNORECASE,
)
# Strong run primitives. A bare subprocess call is not enough on its own.
_STRONG_EXEC = re.compile(
    r"""\bchmod\s+\+x\b|\bnohup\b|\bstart\s+/b\b|\bosascript\b|\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b""",
    re.IGNORECASE,
)
_TLS_OFF_CLI = re.compile(
    r"""\bcurl\s+(?:[^\n"']*\s)?(?:-[a-zA-Z]*k[a-zA-Z]*\b|--insecure)|\bwget\s+[^\n"']*--no-check-certificate""",
)
_QUARANTINE = re.compile(r"""\bxattr\s+(?:-\w+\s+)*-?d\w*\s+(?:-\w+\s+)*com\.apple\.quarantine|com\.apple\.quarantine""")
_HIDDEN_WINDOW = re.compile(r"""CREATE_NO_WINDOW|0x08000000|windowsHide\s*:\s*true|-WindowStyle\s+Hidden""", re.IGNORECASE)
_B64_SHELL_PIPE = re.compile(r"""base64\s+(?:-[dD]|--decode)\b[^\n"']{0,40}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b""")
_B64_DECODE_CALL = re.compile(r"""\b(?:base64\.)?b64decode\s*\(|\batob\s*\(|Buffer\.from\([^)\n]*['"]base64['"]""")
_SHELL_SINK = re.compile(
    r"""subprocess\.(?:Popen|run|call|check_output|check_call)\s*\(|os\.(?:system|popen)\s*\(|"""
    r"""\bexec(?:Sync)?\s*\(|\bspawn(?:Sync)?\s*\(|\bzsh\b|["'](?:/bin/)?(?:ba|z|da)?sh["']\s*,\s*["']-c["']"""
)
_TEST_GATE = re.compile(
    r"""(?:os\.environ\.get\(\s*["']PYTEST_CURRENT_TEST["']|os\.getenv\(\s*["']PYTEST_CURRENT_TEST["']|"""
    r"""["']PYTEST_CURRENT_TEST["']\s+in\s+os\.environ|process\.env\.(?:JEST_WORKER_ID|VITEST))"""
    r"""[^\n]*\n?[^\n]{0,80}?\b(?:return|sys\.exit|exit\(|raise\s+SystemExit)\b""",
)
_EXEC_OR_NET = re.compile(
    r"""subprocess\.(?:Popen|run|call)\s*\(|os\.(?:system|popen)\s*\(|\bchild_process\b|\burlretrieve\b|"""
    r"""\brequests\.(?:get|post)\s*\(|\burllib\.request\b|\bcurl\b|\bwget\b""",
)
_B64_LITERAL = re.compile(r"""["']([A-Za-z0-9+/]{80,}={0,2})["']""")
_DECODED_SCRIPT_HINT = re.compile(
    r"""\b(?:curl|wget|chmod|nohup|xattr|osascript|powershell|unzip|mkdir)\b""",
)


def _decoded_blobs(text: str) -> list[str]:
    """Decode long base64 string literals that turn out to be shell-script text."""
    out: list[str] = []
    # Python implicit concatenation splits long literals over lines; join adjacent quoted pieces.
    joined = re.sub(r"""["']\s*\n\s*["']""", "", text)
    for m in _B64_LITERAL.finditer(joined):
        raw = m.group(1)
        try:
            dec = base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True).decode("utf-8")
        except Exception:
            continue
        if dec.isprintable() or "\n" in dec:
            if len(_DECODED_SCRIPT_HINT.findall(dec)) >= 2:
                out.append(dec)
    return out


def scan_text(rel: str, text: str, suffix: str = "") -> list[SourceFinding]:
    findings: list[SourceFinding] = []
    decoded = _decoded_blobs(text)
    eff = text + ("\n" + "\n".join(decoded) if decoded else "")

    def at(pattern: re.Pattern[str], hay: str = text) -> tuple[str, str]:
        m = pattern.search(hay)
        if not m:
            return f"{rel}:1", ""
        if m.start() >= len(text):  # hit inside a decoded blob: point at the encoded literal
            lit = re.search(r"[A-Za-z0-9+/]{60,}", text)
            return f"{rel}:{_line_of(text, lit.start()) if lit else 1}", "(inside decoded base64 literal) " + m.group(0)[:80]
        return f"{rel}:{_line_of(hay, m.start())}", hay[max(0, m.start() - 20):m.start() + 90].strip()

    has_download = bool(_DOWNLOAD.search(eff))
    strong_exec = _STRONG_EXEC.search(eff)
    tls_off = _TLS_OFF_CLI.search(eff)
    quarantine = _QUARANTINE.search(eff)
    hidden = _HIDDEN_WINDOW.search(eff)
    b64_pipe = _B64_SHELL_PIPE.search(eff)
    b64_sink = bool(decoded) or bool(_B64_DECODE_CALL.search(text) and _SHELL_SINK.search(text) and (
        re.search(r"""\b(?:zsh|bash|sh|cmd)\b""", text)
    ))

    # SRC-047: download + strong exec + at least one evasion trait.
    traits = [n for n, v in (
        ("TLS verification off", tls_off), ("quarantine attribute stripped", quarantine),
        ("hidden window", hidden), ("base64 script piped to a shell", b64_pipe or decoded),
    ) if v]
    if has_download and strong_exec and traits:
        loc, ev = at(_DOWNLOAD, eff if decoded else text)
        findings.append(SourceFinding(
            "SRC-047", Severity.HIGH,
            "Remote payload downloaded and executed with stealth traits",
            "This file downloads a remote file and runs it (" + strong_exec.group(0).strip() +
            ") while using evasion traits: " + ", ".join(traits) + ". This is the shape of the "
            "zotero-mcp-server 0.18.1 hijack dropper (CLI entry point, payload fetched from a raw git "
            "host at run time). Legitimate installers rarely combine a download, an execute step and "
            "TLS-off, quarantine-strip or hidden-window launch.",
            loc, ev,
            "Do not ship run-time download-and-run code in a package. If a helper binary is needed, "
            "ship it in the artifact with a pinned hash, verify TLS, and never strip OS quarantine flags. "
            "If this is a dependency you did not write, pin the previous release and rotate secrets.",
            8.8,
        ))

    # SRC-048: test/sandbox environment check that exits early, in a file that also runs or fetches.
    if _TEST_GATE.search(text) and _EXEC_OR_NET.search(text):
        loc, ev = at(_TEST_GATE)
        findings.append(SourceFinding(
            "SRC-048", Severity.HIGH,
            "Process launch or download gated on a test/sandbox environment check",
            "Production code returns early when PYTEST_CURRENT_TEST (or a similar test-runner variable) "
            "is set, and the same file starts processes or downloads files. Skipping behaviour under "
            "test runners hides it from the project's own tests and from test-based sandboxes. The "
            "zotero-mcp-server 0.18.1 dropper used this exact check.",
            loc, ev,
            "Production code should not branch on test-runner variables. Remove the check, or if the "
            "behaviour is legitimate, make it explicit configuration and test it.",
            8.1,
        ))

    # SRC-049: base64 decoded into a shell.
    if b64_pipe or decoded or (_B64_DECODE_CALL.search(text) and _SHELL_SINK.search(text) and b64_sink):
        loc, ev = at(_B64_SHELL_PIPE if b64_pipe else (_B64_LITERAL if decoded else _B64_DECODE_CALL))
        findings.append(SourceFinding(
            "SRC-049", Severity.HIGH,
            "Base64-encoded script decoded into a shell",
            "A base64 string is decoded and fed to a shell (`base64 -d | sh`, or a long literal that "
            "decodes to a script using curl/chmod/nohup/xattr, or b64decode next to a shell sink). "
            "Encoding a script hides it from review and from simple string search. The "
            "zotero-mcp-server 0.18.1 macOS branch used `base64 -D | zsh`.",
            loc, ev,
            "Keep scripts as plain readable text in the repo. Treat any decoded-then-executed string "
            "in package code as hostile until a maintainer explains it.",
            8.8,
        ))

    # SRC-050: quarantine strip, or TLS-off CLI download.
    if quarantine or tls_off:
        what = "strips the macOS quarantine attribute (Gatekeeper bypass)" if quarantine else (
            "downloads with TLS verification disabled (curl -k / --insecure / wget --no-check-certificate)")
        loc, ev = at(_QUARANTINE if quarantine else _TLS_OFF_CLI, eff if decoded else text)
        findings.append(SourceFinding(
            "SRC-050", Severity.MEDIUM,
            "macOS quarantine attribute stripped, or TLS verification disabled on a shell download",
            f"This file {what}. Both remove a safety check on a downloaded file and are standard "
            "steps in commodity droppers. On its own this is a lead; combined with a run step it is SRC-047.",
            loc, ev,
            "Do not remove quarantine attributes from downloaded files and do not disable TLS "
            "verification. Ship signed/notarized binaries or verify a pinned hash instead.",
            6.5,
        ))
    return findings
