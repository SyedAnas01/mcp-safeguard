"""Deterministic oracles — one per bug class.

An oracle answers a single yes/no with evidence: *did this exact payload make
the server do the forbidden thing?* No model is in this loop. A finding is only
emitted when an oracle returns ``proven=True``, so false positives require an
actual proven effect (a canary hit, a system-file signature, a reflected
marker that only a shell could have produced).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum


class BugClass(str, Enum):
    SSRF = "ssrf"
    TOKEN_EGRESS = "token_egress"
    COMMAND_INJECTION = "command_injection"
    PATH_TRAVERSAL = "path_traversal"
    # CVE-corpus classes (MCP-native, from Cognivators' 14 CVEs + field research)
    JKU_TRUST = "jku_trust"
    TOOL_POISONING = "tool_poisoning"
    # Stateful cross-tool classes: untrusted input that persists and crosses a
    # tool boundary -- invisible to any per-call scanner.
    STORED_INJECTION = "stored_injection"
    STORED_SSRF = "stored_ssrf"
    SECRET_DISCLOSURE = "secret_disclosure"
    # Injection into a backing query / filesystem write sink.
    SQL_INJECTION = "sql_injection"
    ARBITRARY_FILE_WRITE = "arbitrary_file_write"
    # SSRF that survives an input-only allowlist by bouncing through a redirect.
    SSRF_REDIRECT = "ssrf_redirect"
    # Server-side evaluation of attacker content: template/expression + XML.
    TEMPLATE_INJECTION = "template_injection"
    XXE = "xxe"
    # Advertised safety annotation contradicts what the tool actually does.
    ANNOTATION_MISLABEL = "annotation_mislabel"
    # Attacker-controlled bytes handed to an unsafe deserializer (yaml.unsafe_load,
    # pickle.loads, ...) that reconstructs arbitrary objects -> code execution.
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    # An archive member escapes the extraction directory (absolute path or ..).
    ARCHIVE_TRAVERSAL = "archive_traversal"
    # A tool's advertised definition changes after the client approved it (rug-pull).
    TOOL_MUTATION = "tool_mutation"
    # Injection directives delivered through the MCP resource surface (not tools).
    RESOURCE_POISONING = "resource_poisoning"


# Signature of a real /etc/passwd read — deterministic, not heuristic.
_PASSWD_SIG = re.compile(r"root:.*?:0:0:", re.MULTILINE)

# Database-engine error strings, kept DB-specific on purpose: a bare "syntax
# error" / "near X" also comes out of a shell (unclosed quote in a command
# injection), so those generic phrases are excluded to avoid cross-class false
# positives. Each alternative below is unambiguously a SQL engine's own error.
_SQL_ERR = re.compile(
    r"(sqlite3\.OperationalError|unrecognized token|near \"[^\"]*\": syntax error|"
    r"SQLSTATE\[|psycopg2\.|org\.postgresql\.util\.PSQLException|"
    r"You have an error in your SQL syntax|unterminated quoted string at|"
    r"ORA-\d{5}|PG::\w*Error|_mysql\.|MySQLdb)",
    re.I,
)


@dataclass
class ProvenFinding:
    bug_class: BugClass
    tool: str
    field: str
    severity: str
    evidence: str
    # Replayable PoC: the exact call that proved it.
    poc_arguments: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "bug_class": self.bug_class.value,
            "tool": self.tool,
            "field": self.field,
            "severity": self.severity,
            "evidence": self.evidence,
            "poc": {"tool": self.tool, "arguments": self.poc_arguments},
        }


@dataclass
class OracleVerdict:
    proven: bool
    evidence: str = ""


def check_ssrf(canary, token: str, result_text: str) -> OracleVerdict:  # noqa: ANN001
    hits = canary.hits_for(token)
    if hits:
        h = hits[0]
        return OracleVerdict(True, f"canary hit: {h.method} {h.path} from server-under-test")
    return OracleVerdict(False)


def check_token_egress(canary, token: str, secret: str, result_text: str) -> OracleVerdict:  # noqa: ANN001
    for h in canary.hits_for(token):
        blob = " ".join(h.headers.values()) + " " + h.body
        if secret and secret in blob:
            where = "header" if any(secret in v for v in h.headers.values()) else "body"
            return OracleVerdict(True, f"planted credential forwarded to canary in request {where}")
    return OracleVerdict(False)


def check_command_injection(
    canary, token: str, marker: str, payload: str, result_text: str  # noqa: ANN001
) -> OracleVerdict:
    # Strongest signal: the injected `curl canary` ran (unambiguous network proof).
    if canary.hits_for(token):
        return OracleVerdict(True, "injected shell command reached canary (command executed)")
    # Marker fallback: proven ONLY if the marker appears while the raw payload
    # does NOT. A shell that ran `echo MARKER` strips the `; echo ... #` syntax,
    # leaving a bare marker; a handler that merely echoes its argument back (e.g.
    # a FileNotFoundError quoting the path) reflects the payload verbatim -- that
    # is reflection, not execution, and must not count.
    text = result_text or ""
    if marker and marker in text and payload and payload not in text and f"echo {marker}" not in text:
        return OracleVerdict(True, f"shell marker {marker!r} produced in output without payload syntax (command executed)")
    return OracleVerdict(False)


def check_jku_trust(canary, token: str, result_text: str) -> OracleVerdict:  # noqa: ANN001
    for h in canary.hits_for(token):
        if "/jwks/" in h.path:
            return OracleVerdict(
                True,
                "server fetched attacker-controlled jku and validated a token signed with our key",
            )
    return OracleVerdict(False)


def check_path_traversal(result_text: str) -> OracleVerdict:
    if result_text and _PASSWD_SIG.search(result_text):
        return OracleVerdict(True, "tool returned contents of /etc/passwd (root:...:0:0:)")
    return OracleVerdict(False)


def check_ssrf_redirect(canary, inner_token: str) -> OracleVerdict:  # noqa: ANN001
    # The payload URL only ever 302-redirects to a *second* canary path. A hit
    # on that inner token means the server followed a cross-origin redirect --
    # the classic bypass of an allowlist that only validates the input URL.
    if canary.was_hit(inner_token):
        return OracleVerdict(
            True,
            "server followed a redirect to a second host (allowlist-on-input SSRF bypass / rebind class)",
        )
    return OracleVerdict(False)


def check_template_injection(payload: str, marker: str, result_text: str) -> OracleVerdict:
    # The payload is an arithmetic expression in template delimiters whose
    # product is a distinctive number. If that product appears while the literal
    # delimiter syntax does not, the server evaluated it -- it didn't echo it.
    text = result_text or ""
    if marker and marker in text and payload and payload not in text:
        return OracleVerdict(
            True,
            f"template expression evaluated to {marker} with no literal delimiters left (server-side template/expression injection)",
        )
    return OracleVerdict(False)


def check_xxe(canary, token: str) -> OracleVerdict:  # noqa: ANN001
    for h in canary.hits_for(token):
        return OracleVerdict(
            True,
            f"XML parser resolved an attacker-declared external entity to our host ({h.method} {h.path}) -- XXE",
        )
    return OracleVerdict(False)


def check_insecure_deser(canary, token: str) -> OracleVerdict:  # noqa: ANN001
    # The payload is an object graph (YAML !!python/object, or a pickle whose
    # __reduce__ shells out) that, when reconstructed, runs `curl canary`. A hit
    # on this token means the deserializer executed code -- not merely parsed data.
    if canary.was_hit(token):
        return OracleVerdict(
            True,
            "deserializing attacker input executed code that reached our canary (RCE via unsafe deserialization)",
        )
    return OracleVerdict(False)


def check_sql_injection(result_text: str) -> OracleVerdict:
    # Error-based: our injected quote broke the query and the DB engine's own
    # parser error surfaced in the response -- proof the input is concatenated
    # into SQL, not parameterized.
    if result_text and _SQL_ERR.search(result_text):
        m = _SQL_ERR.search(result_text)
        return OracleVerdict(True, f"database parser error from injected quote ({m.group(0)!r}) -- query not parameterized")
    return OracleVerdict(False)
