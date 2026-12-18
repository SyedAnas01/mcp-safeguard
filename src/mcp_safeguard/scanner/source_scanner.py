"""Source-audit mode: scan an MCP server's SOURCE TREE for code-level security
footguns that a config/tool-definition scanner cannot see.

Unlike the other scanners (which read a config JSON of tool definitions), this one
walks a repository and flags patterns in the server's implementation. It is
heuristic (regex over source, not a full type-aware analysis), so findings are
LEADS to confirm by reading the cited file, not proofs. Every rule below was
derived from a real pattern found in an official big-company MCP server.

Rules:
  SRC-001  Auth header re-applied per-request in a Go transport with no CheckRedirect
           -> credential can survive a cross-host redirect (GitHub, Grafana).
  SRC-002  httpx client with follow_redirects=True AND a bearer/Authorization header
           -> Python equivalent of SRC-001 (AWS openapi-mcp).
  SRC-003  SQL "read-only" enforced by string/regex only, with no DB-level read-only
           transaction in the same connection path (AWS keyspaces).
  SRC-004  A server-held credential attached to a connection whose destination host
           is an interpolated, potentially caller-influenced variable.
  SRC-005  An --auth-token/AUTH_TOKEN flag is parsed and only warned about, never
           gated before a network listener starts serving (terminator-mcp-agent).
  SRC-006  A client-supplied resource ID (chat_id/session_id/...) keys shared
           server-side state with no ownership check on that ID (aperag).
  SRC-007  A "detect destructive"/"is_readonly" classifier that only recognizes
           statement-type syntax is trusted as a security gate, missing
           side-effecting calls wrapped in a safe-looking statement shape.
  SRC-008  A client-supplied owner/user_id/tenant field is trusted directly on a
           create/update mutation instead of being derived server-side (metatool-ai).
  SRC-009  Unescaped interpolation into a shell string passed to exec/system,
           while the same repo already has a safe argv/quoting alternative elsewhere.
  SRC-010  A credential/key file is written with no permission hardening, while the
           same repo hardens permissions on other file writes.
  SRC-011  An SSRF guard validates a resolved IP once, but the actual outbound call
           re-resolves the original URL string (DNS-rebinding TOCTOU).
  SRC-012  A manifest/lockfile parser silently drops sentinel-valued entries with
           only debug-level logging before the list reaches a security consumer.
  SRC-013  TLS certificate verification explicitly disabled -- Python's verify
           parameter set to False, the ssl module's CERT_NONE, Node's
           rejectUnauthorized flag set to false, Go's InsecureSkipVerify, etc.
           (worded here to describe the patterns without literally reproducing
           them, so this doc comment doesn't trigger the rule it's describing).
  SRC-014  An OAuth redirect_uri is read from the request and used in a
           redirect response with no allowlist/registration comparison in
           between (authorization-code interception -- the single most common
           real bug class found across this project's own disclosure
           campaign: confirmed government and commercial MCP servers alike).
  SRC-015  The inbound Authorization header is captured and re-forwarded as an
           outbound request header (token passthrough) -- forbidden outright
           by the MCP spec's own Security Best Practices ("MUST NOT accept
           tokens not issued for it").
  SRC-016  A write/destructive-capability flag gates only the tool-list
           response, with no matching gate anywhere near the tool-call
           dispatcher in the same file -- a caller who already knows a tool's
           name executes it regardless of the flag (the flag hides discovery,
           not execution).
  SRC-017  An HTTP header value is used directly as an authorization/tenant-
           scoping identity, with no authentication-check call anywhere in
           the same file.
  SRC-018  A path is built by joining a base directory with a request/
           argument-derived value and used in a file operation, with no
           realpath+containment check in between (real path traversal, not
           the earlier "parameter is named 'path'" heuristic).
  SRC-019  Unescaped shell interpolation, same shape as SRC-009 but without
           requiring repo-wide corroboration -- broader recall for the
           single largest real-world MCP CVE class (shell/exec injection).
  SRC-020  A value is interpolated into a URL query string with no proper
           encoder -- the statically-detectable root cause behind HTTP
           Parameter Pollution and query-string injection.
  SRC-021  A network listener (HTTP/SSE) starts serving with NO
           authentication-related vocabulary anywhere in the file -- the
           single most common real bug shape this project's disclosure
           campaign found, and the one gap none of SRC-001..020 covered.
  SRC-022  A SQL/SoQL/query-API fragment is built by hand-quoting an
           f-string- or concatenation-interpolated value directly into the
           query text instead of binding it as a parameter (CWE-89/943;
           apple-health-mcp-server's DuckDB tools, cdc-places-mcp-server's
           Socrata $where clause).
  SRC-023  A caller-derived URL/target flows into an outbound fetch (HTTP
           or git clone) with no SSRF-guard call anywhere in the file --
           the no-guard-at-all companion to SRC-011's guard-exists-but-
           bypassed case (ark-forge/mcp-eu-ai-act, datagouv-mcp, Bybit kaas).
  SRC-024  A tool/resource-handler reads or approves a resource by an
           ID-shaped parameter with no ownership/tenant-check vocabulary
           anywhere in the file -- broken object-level authorization
           (Agorai get_memory, DEFRA mural-mcp). The lowest-confidence rule
           in this file; see its own code comment for why.
  SRC-025  A request query/form parameter is interpolated, unescaped, into
           HTML response output (reflected XSS, CWE-79 --
           ibkr-portfolio-builder-mcp's OAuth login page).
  SRC-026  A server bound to loopback (127.0.0.1/localhost), or a WebSocket
           server constructed with no explicit public-interface bind, has no
           Origin-header check anywhere in the file -- DNS rebinding /
           cross-site WebSocket hijacking (unity-mcp, mcp-unity-cg); also
           flags an Origin check whose validation regex is unanchored, a
           substring-match bypass (fast-mcp).
  SRC-027  An OAuth scope parameter is taken directly from the request and
           embedded in an issued token, with no check against the caller's
           role anywhere in the file (mcp-construction: viewer-to-admin
           self-escalation, independently re-verified).
  SRC-028  A caught exception/error response is logged in full at error
           level with no redaction (GSA-TTS va-claims-mcp-server-DEMO,
           where VA's own validation errors echo back the veteran
           SSN/name/DOB that caused them).
  SRC-029  A runtime-obtained access token/secret (OAuth/API response, not
           a static env var) is written to disk in plaintext with no
           encryption of the value applied anywhere near the write (bank-mcp).
  SRC-030  CORS configured with no origin restriction, or a dev-server
           host-validation guard explicitly disabled (Alpic/Skybridge,
           1,990+ stars).
  SRC-031  A credential (client secret, API key, access/refresh token,
           password) is placed in an HTTP GET request's query parameters
           instead of a POST body (trackmage-mcp-server).
  SRC-032  A client-supplied session-id header value is used to look up and
           reuse existing server-side session state (a dict/map keyed by
           that id), with no check anywhere in the file that the session's
           original owner matches the currently authenticated caller --
           session hijacking (Repliers-io/mcp-server).
  SRC-033  A caller-controlled boolean tool parameter (simulate/dry_run/
           confirm), defaulting to the safe value, is the ONLY gate in
           front of a private-key transaction-signing/broadcast call, with
           no independent server-side confirmation beyond that same
           caller-supplied flag (nirholas/UCAI's generated write tools).
  SRC-034  A FastAPI/Flask route decorator for a state-changing verb
           (POST/PUT/PATCH/DELETE) exists with no authentication-dependency
           vocabulary anywhere in the file -- distinct from SRC-021, which
           requires an in-file network-serve call as its precondition and
           so misses an importable ASGI/WSGI `app` object served
           externally (uvicorn/gunicorn CLI, a Dockerfile CMD) with no
           in-file `.run()`/`.listen()` call at all
           (microsoft/AKS-Lab-GitHubCopilot's shared agent-server factory).
  SRC-035  A secret-shaped constant (secret/token/password/credential/
           api_key/auth_key in its own name) falls back to a hardcoded,
           non-empty string literal when its backing env var is unset
           (`X = process.env.Y || 'literal'` / `os.environ.get('Y',
           'literal')`) -- the process boots with a real, guessable default
           credential instead of failing closed (OjasKord/bizfile-mcp).
  SRC-036  The MCP SDK's own DNS-rebinding-protection setting
           (`enable_dns_rebinding_protection`) is explicitly set to False,
           either as an attribute assignment or a constructor keyword
           argument (eren-solutions/mcp-security-audit).

SRC-005..SRC-036 are heuristic in the same sense as SRC-001..004: each is a
regex/text-proximity signal over source, not a type-aware or dataflow analysis.
They are LEADS to confirm by reading the cited file, not proofs. Several
(SRC-009, SRC-010) intentionally fire only when the SAME repository already
demonstrates it knows the safer pattern elsewhere, trading recall for a much
lower false-positive rate. SRC-007 intentionally requires evidence that the
classifier actually gates execution somewhere (not just that the function
exists) before flagging it, precisely to avoid conflating "there is a
type-classifier function" with "the type-classifier is used as a security
control" -- the exact overclaim shape a manual audit must otherwise catch by
hand. SRC-016 uses the same discipline in reverse: it only fires when a
write-gating flag is found INSIDE a list-tools function and confirmed ABSENT
everywhere else in the file, rather than merely noting the flag exists.

SRC-013..SRC-031 were added after this project's own coordinated-disclosure
campaign against real-world MCP servers turned up the same handful of bug
shapes repeatedly across unrelated codebases -- each rule below cites the
pattern it was derived from, not a hypothetical. SRC-032..SRC-034 were mined
the same way from a later measurement of this project's own Round 30
disclosure batch against the rule set as it stood at v0.7.3: of the 10
confirmed findings in that batch, only 6 were caught by any rule (SRC-017,
SRC-021, SRC-014, SRC-025, SRC-027, SRC-031 -- one each), and reading the
actual vulnerable code behind the other 4 misses produced these 3 new rules
plus a widened SRC-021 (see its own comment below for what was missing and
why). One of the 4 misses, pedrobraiti/agentic-trading-mcp's symbol-denylist
bypass, is NOT covered by a new rule here: the bug is a format mismatch
between a denylist built from raw config strings in one file and a
BASE/QUOTE-normalized symbol compared against it in another, a genuinely
cross-file dataflow fact this single-file regex scanner has no way to see --
recorded here as an honest, still-open gap rather than forced into a
low-precision same-file heuristic.

SRC-035 and SRC-036 were mined the same way from a real, honest holdout-
recall measurement against Round 31 (an 8-target, 10-finding batch from
this project's own disclosure campaign, confirmed via exhaustive grep to
have never informed any rule shipped before it): as measured, v0.8.0 caught
0 of 10. Reading the actual vulnerable code behind each miss produced
SRC-035, SRC-036, and three targeted fixes to EXISTING rules rather than
new ones, where the miss was a pattern gap in a rule whose underlying bug
class already existed: SRC-021's `.run(transport=...)` alternative was
literal-string-only and missed the argparse/click-driven `transport=
<variable>` shape (the real aliyun/alibaba-cloud-ops-mcp-server RCE);
SRC-018's file-operation vocabulary was missing the `readFileSync`/
`writeFileSync` Sync-suffixed forms, and its inline join-then-arg gap
couldn't see past a nested function call's own closing paren (both real
gomission/mcp misses); and `_SRC_EXTS` was missing `.mjs`/`.cjs`/`.mts`/
`.cts` entirely (gomission/mcp's whole tree is `.mjs`; the scanner read
zero bytes of it before this fix). Several Round 31 misses are logged as
open gaps rather than forced into a rule here, on the same "don't force a
low-precision heuristic" discipline as the agentic-trading-mcp gap above:
Get-Concord-AI/concord-mcp's identity-spoofing bug (a caller-supplied
`agent_id` trusted by a `resolveActorId()`-style resolver with no
signature/session verification -- conceptually close to SRC-024's BOLA
vocabulary but a structurally different call shape that a same-vocabulary
widening would either miss entirely or over-match); CryptoAPIs-io's dead
auth branch (auth vocabulary is present in the file but the comparison
that would make it real never happens -- presence/absence-of-vocabulary
heuristics cannot see a live-but-logically-dead branch); doitintl's
destructiveHint-only gating (detecting "a real approval mechanism exists
elsewhere in this codebase but wasn't wired to this tool" is a cross-file
fact, not a same-file pattern); and gomission/mcp's own trust-classifier
bypass (the bug is specific to that file's own ordered any/not/
requiresAlso pattern-list design -- a regex general enough to catch it
would be specific to this one codebase's internal data structure, not a
cross-repo bug class).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from . import lexical
from .prompt_injection import Severity

# Rule catalog for introspection (security://rules resource, docs generation).
# Kept as a plain list of (rule_id, title) rather than re-deriving it from the
# detection logic below, since several rules (e.g. SRC-007, SRC-016) fire from
# multi-step control flow, not a single flat pattern list the way the other
# scanner modules work -- this is the intentionally simple, honest source of
# truth for "how many source-audit rules exist" so README/doc counts can be
# generated from code instead of hand-maintained (and going stale, as the
# hand-maintained counts previously did).
RULE_IDS: list[tuple[str, str]] = [
    ("SRC-001", "Auth header re-applied in transport without redirect guard"),
    ("SRC-002", "httpx client follows redirects while carrying a bearer token"),
    ("SRC-003", "SQL read-only enforced by string prefix check only"),
    ("SRC-004", "Credential attached to a caller-influenced destination host"),
    ("SRC-005", "Auth flag parsed and warned about, never enforced before serving"),
    ("SRC-006", "Client-supplied resource ID keys shared state with no ownership check"),
    ("SRC-007", "Read-only/destructive classifier recognizes syntax, not calls"),
    ("SRC-008", "Client-supplied ownership field trusted on create/update"),
    ("SRC-009", "Unescaped interpolation into a shell command"),
    ("SRC-010", "Credential file written without permission hardening"),
    ("SRC-011", "SSRF guard validates once; fetch call re-resolves DNS separately"),
    ("SRC-012", "Manifest entry silently dropped with only debug-level logging"),
    ("SRC-013", "TLS certificate verification disabled"),
    ("SRC-014", "OAuth redirect_uri used in a redirect with no allowlist check"),
    ("SRC-015", "Inbound Authorization header re-forwarded to an outbound request"),
    ("SRC-016", "Write-capability flag gates tool listing, not tool execution"),
    ("SRC-017", "Header value used as authorization identity with no authentication check"),
    ("SRC-018", "Path traversal: joined path used with no containment check"),
    ("SRC-019", "Unescaped interpolation into a shell command (broad check)"),
    ("SRC-020", "Unencoded value interpolated into a URL query string"),
    ("SRC-021", "Network listener starts with no authentication mechanism anywhere in the file"),
    ("SRC-022", "SQL/query injection via unescaped string interpolation"),
    ("SRC-023", "Outbound fetch of a caller-derived URL with no SSRF validation call in the file"),
    ("SRC-024", "Resource ID used as a read/approval lookup key with no ownership check (BOLA)"),
    ("SRC-025", "Unescaped request parameter interpolated into HTML response (reflected XSS)"),
    ("SRC-026", "Loopback-bound server has no Origin-header check (DNS rebinding / cross-site WebSocket hijacking)"),
    ("SRC-027", "OAuth scope taken from request with no role check before token issuance"),
    ("SRC-028", "Full upstream response/exception body logged with no redaction"),
    ("SRC-029", "Live runtime-obtained access token/secret written to disk in plaintext"),
    ("SRC-030", "CORS wildcard or disabled dev-server host check exposes sensitive endpoints"),
    ("SRC-031", "Credential passed as a URL query parameter on a GET request"),
    ("SRC-032", "Session id from a client header reused with no ownership check (session hijacking)"),
    ("SRC-033", "Caller-controlled simulate/dry-run flag is the sole gate before a signing/broadcast call"),
    ("SRC-034", "State-changing FastAPI/Flask route with no authentication dependency anywhere in the file"),
    ("SRC-035", "Secret-shaped constant falls back to a hardcoded non-empty string when its env var is unset"),
    ("SRC-036", "MCP SDK's DNS-rebinding protection explicitly disabled"),
    ("SRC-037", "Dynamic code evaluation (eval/Function/vm/parse_expr) of a non-literal value"),
    ("SRC-038", "Caller-controlled argv element passed to a flag-sensitive binary without a `--` separator"),
    ("SRC-039", "Security check only enforced when a local/single-user/dev mode predicate is false"),
    ("SRC-040", "Default administrator credentials hardcoded in source"),
    ("SRC-041", "Inbound bearer token reused on an outbound call with no audience validation"),
    ("SRC-042", "[experimental] Server-minted handle keys state with no caller ownership binding"),
    ("SRC-043", "[experimental] Tool description/schema overwritten on refresh with no pinning or re-approval"),
    ("SRC-044", "[experimental] requestState read with no integrity verification (HMAC/AEAD/verify)"),
    ("SRC-045", "[experimental] cacheScope public with ttl>0 in a file that reads per-user/auth context"),
    ("SRC-046", "OAuth proxy forwards to upstream authorize with static client_id + DCR and no per-client consent check"),
    ("SRC-047", "Remote payload downloaded and executed with stealth traits (hidden window, TLS off, quarantine strip)"),
    ("SRC-048", "Process launch or download gated on a test/sandbox environment check"),
    ("SRC-049", "Base64-encoded script decoded into a shell"),
    ("SRC-050", "macOS quarantine attribute stripped, or TLS verification disabled on a shell download"),
]


@dataclass
class SourceFinding:
    rule_id: str
    severity: Severity
    title: str
    description: str
    location: str  # file:line
    evidence: str
    remediation: str
    cvss_score: float = 0.0
    # "L" (default) = existing lexical/regex rules below, unchanged.
    # "S" = static-taint-path finding from taint_scanner.py (Stage 1-3
    # entrypoint recovery + semgrep taint + AST path reconstruction), with
    # `taint_path` attached. Purely additive -- see taint_scanner.py.
    tier: str = "L"
    taint_path: list[dict] | None = None
    # "high" (default) = same confidence as every rule above/the original
    # three tier-S classes (CMDI/PATHTRAV/SSRF): the sink itself is
    # inherently dangerous, so a semgrep hit with no recognized sanitizer is
    # a strong signal. "low" = an absence-based tier-S finding (currently
    # only TAINT-IDOR): the sink is an ordinary data-access call, not an
    # inherently dangerous one, and the finding fired because no recognized
    # authorization-check call was found on the reconstructed path -- a real
    # check this pass doesn't recognize would be a false negative, so a
    # non-hit is not proof of safety and a hit is a weaker signal than the
    # hard-sink classes. See taint_scanner.py's own module docstring.
    confidence: str = "high"


_GO_AUTH_SET = re.compile(
    r"""\.Header\.(Set|Add)\(\s*["']?[\w.]*[Aa]uthorization""",
)
_GO_ROUNDTRIP = re.compile(r"func\s*\([^)]*\)\s*RoundTrip\(")
_PY_HTTPX_CLIENT = re.compile(r"httpx\.(Async)?Client\(")
_PY_FOLLOW_REDIRECTS_TRUE = re.compile(r"follow_redirects\s*=\s*True")
_PY_AUTH_HEADER = re.compile(r"""["']?[Aa]uthorization["']?\s*[:=]\s*f?["']?Bearer|Bearer\s*\{""")
_SQL_STARTSWITH_SELECT = re.compile(r"""\.startswith\(\s*["']select""", re.IGNORECASE)
_SQL_DB_READONLY = re.compile(
    r"SET\s+TRANSACTION\s+READ\s+ONLY|BEGIN\s+(TRANSACTION\s+)?READ\s+ONLY|READ\s+ONLY\s+TRANSACTION",
    re.IGNORECASE,
)

# SRC-004: a server-held credential (token/secret/api key) is placed as the
# connection password / bearer while the destination host is an interpolated
# variable -> if that host is caller/model-controlled and unvalidated, the
# credential is exfiltrated to an attacker host (confused-deputy). Matches
# connection-string builders that interpolate the target host into one field
# and a bearer/access token into the password field: the C# pattern seen in
# the original finding, and the equivalent Python/JS f-string construction.
_CRED_TO_HOST = re.compile(
    r"(Host|Server|Data\s*Source|Endpoint)\s*=\s*[\{\$]\{?[^}\"'\n]+\}?"
    r".{0,200}?"
    r"(Password|Pwd)\s*=\s*[\{\$]\{?[^}\"'\n]*"
    r"(token|accesstoken|secret|apikey|api_key|credential|bearer)",
    re.IGNORECASE,
)

# SRC-005: an auth flag is parsed and referenced (e.g. printed in a warning) but
# never checked/gated before a network listener starts serving requests.
_AUTH_FLAG_REF = re.compile(r"auth[-_]?token", re.IGNORECASE)
_AUTH_WARN_ONLY = re.compile(
    r"(?:warn!|eprintln!|println!|log::warn|logger\.warning|console\.warn|print)\s*[!(][^\n]{0,120}"
    r"(?:auth|token)",
    re.IGNORECASE,
)
_NETWORK_SERVE_CALL = re.compile(
    r"\b(?:SseServer::serve|HttpServer::new|\.serve\(|\.listen\(|uvicorn\.run\(|app\.run\(|"
    # A FastMCP-style server, conventionally `mcp = FastMCP(...)`, started
    # with `mcp.run(transport="streamable-http"/"http"/"sse")` -- the single
    # most common network-facing MCP server idiom this rule's own
    # disclosure campaign found, and originally missed entirely: verified
    # against the real microsoft/AKS-Lab-GitHubCopilot MCP servers
    # (`mcp.run(transport="streamable-http")`, zero auth vocabulary
    # anywhere in the file), which this rule did not fire on before this
    # alternative was added. Scoped to an explicit non-stdio transport
    # value so a bare `mcp.run()` or `mcp.run(transport="stdio")` --
    # neither of which is network-exposed -- is never matched in the first
    # place, on top of the existing stdio-context exclusion below.
    #
    # Round 31 (Holdout Set A) miss: the literal-string-only version above
    # never matches `mcp.run(transport=transport)`, where `transport` is a
    # plain CLI-parsed variable -- the real shape of the aliyun/alibaba-
    # cloud-ops-mcp-server RCE (`@click.option("--transport",
    # type=click.Choice(["stdio", "sse", "streamable-http"]), default=
    # "stdio")` feeding a `def main(transport: str, ...)` that calls
    # `mcp.run(transport=transport)`). This is arguably the MORE common
    # real-world shape (argparse/click-driven servers), since the whole
    # point of exposing a --transport flag is to let the operator choose a
    # network transport at runtime. Widened to also accept a bare
    # identifier as the value -- still scoped to the exact `.run(transport=
    # ...)` call shape (not "any variable passed to any function"), so it
    # stays anchored to something that is plausibly a serve/run invocation.
    # `None` is excluded: `transport=None` is FastMCP's own "use the
    # constructor-configured default" sentinel, not evidence of a runtime-
    # selectable network transport.
    r"""\.run\(\s*transport\s*=\s*(?:["'](?:streamable-http|http|sse)["']|(?!None\b)[A-Za-z_]\w*)\))"""
)
# A "gate" requires an actual enforcement action (exit/return/panic) near the
# flag check -- merely testing .is_none()/.is_some() and then only warning
# (the exact SRC-005 bug shape) must NOT count as a gate.
_AUTH_GATE = re.compile(
    r"auth[-_]?token\b[\s\S]{0,150}?"
    r"(?:std::process::exit|process\.exit|sys\.exit|return\s+Err|panic!)",
    re.IGNORECASE,
)

# SRC-006: a client-supplied resource ID keys shared server-side state
# (a *History/*Store/*Session/*Cache/*Memory constructor) with the ID itself,
# and the file shows no ownership check tying that ID to the caller.
_ID_KEYED_STATE = re.compile(
    r"\b[A-Z]\w*(?:History|Store|Session|Cache|Memory)\(\s*"
    r"(?:session_id|chat_id|conversation_id|connection_id|room_id)\b"
)
_OWNERSHIP_CHECK = re.compile(
    r"\b(?:chat|session|conversation|connection|room)\.(?:owner|user_id|account_id)\b"
    r"|(?:owner_id|user_id|account_id)\s*==\s*(?:current_user|req\.user|ctx\.user|self\.user)",
    re.IGNORECASE,
)

# SRC-007: a "detect destructive"/"is_readonly" classifier trusted as a gate,
# but its body only recognizes statement-type syntax, not side-effecting calls.
_CLASSIFIER_DEF = re.compile(
    r"def\s+(is_read_?only\w*|is_safe\w*|is_destructive\w*|detect_destructive\w*|"
    r"classify_query\w*)\s*\(",
    re.IGNORECASE,
)
_TYPE_ONLY_CHECK = re.compile(
    r"""\.startswith\(\s*["']select|\.type\s*==\s*["']select|"""
    r"""isinstance\([^,]+,\s*(?:exp\.)?Select\)|node_type\s*==\s*["']SELECT["']""",
    re.IGNORECASE,
)
_CALL_NAME_CHECK = re.compile(
    r"setval|nextval|lastval|func(?:tion)?_name|call\.name|FuncCall|\.calls\b",
    re.IGNORECASE,
)
_CLASSIFIER_GATES_EXECUTION = re.compile(
    r"if\s+(?:not\s+)?\w*(?:is_read_?only|is_safe|is_destructive|classify_query)\w*\("
    r"[^)]*\)[\s\S]{0,100}?(?:raise|return|deny|block|reject)",
    re.IGNORECASE,
)

# SRC-008: a client-supplied owner/user_id/tenant field trusted directly on a
# create/update mutation instead of being derived from the authenticated session.
_CLIENT_OWNER_FIELD = re.compile(
    r"\b(?:input|body|req\.body|params)\.(?:user_id|owner_id|account_id|tenant_id)\b"
)
_MUTATION_CALL = re.compile(r"\.(?:create|update|upsert)\s*\(\s*\{")
_SERVER_DERIVED_IDENTITY = re.compile(
    r"\b(?:ctx\.session\.user\.id|ctx\.user\.id|req\.user\.id|ctx\.auth\.userId|"
    r"session\.user\.id)\b"
)

# SRC-009: unescaped interpolation into a shell string passed to exec/system,
# flagged only when the SAME repo also has a safer argv/quoting pattern elsewhere
# (showing the team already knows the risk).
_SHELL_STRING_CALL = re.compile(
    r"(?:child_process\.exec\(|(?<!\.)\bexec\(|subprocess\.run\([^)]*shell\s*=\s*True|"
    r"subprocess\.call\([^)]*shell\s*=\s*True|os\.system\()"
)
_SHELL_INTERP_MARK = re.compile(r"\$\{[^}]+\}|f[\"'][^\"']*\{[^}]+\}")
_SAFE_SHELL_HELPER = re.compile(
    r"\bshellQuote\b|\bescapeShellArg\b|shlex\.quote\(|execFile\(|\bspawn\("
)

# SRC-010: a credential/key file write with no permission hardening nearby,
# flagged only when the SAME repo hardens permissions on some other file write.
_SENSITIVE_FILE_WRITE = re.compile(
    r"""(?:WriteFile\(|writeFileSync\(|\.write\(to:)[^\n]{0,120}"""
    r"""(?:key|secret|token|credential|auth|\.p8|\.pem)""",
    re.IGNORECASE,
)
_PERM_HARDEN = re.compile(
    r"chmod|setAttributes\(\.posixPermissions|0o600|0o700|FileMode\(0o?600\)",
    re.IGNORECASE,
)

# SRC-011: an SSRF guard validates a resolved IP once, but the outbound call
# re-resolves the original URL string instead of connecting to a pinned IP.
# No leading \b: a private-helper naming convention (`self._validate_url(`,
# `_is_ssrf_safe(`) has no word-boundary transition right before the name
# (underscore is a \w character, so there's no boundary between it and the
# next letter) -- an anchored \b silently missed guard calls named that way.
# Verified via this project's own dogfooding: endpoint_scanner.py's real
# SSRF guards, `_is_ssrf_safe` and `_resolves_to_unsafe_ip`, weren't
# recognized by the original vocabulary (word order/prefix mismatch) or the
# original \b anchor (leading underscore) -- both fixed here.
_SSRF_VALIDATE_CALL = re.compile(
    r"(?:validate_url|check_ssrf|is_safe_url|is_ssrf_safe|validate_host|"
    r"resolve_and_check|resolves_to_unsafe_ip|is_private_ip|check_private_ip|"
    r"validate_target|ssrf_guard)\w*\(",
    re.IGNORECASE,
)
_SSRF_RAW_FETCH_CALL = re.compile(
    r"\b(?:requests\.get|requests\.post|http\.Get|http\.Post|fetch)\s*\(\s*"
    r"(?:url|target_url|original_url)\b",
    re.IGNORECASE,
)
_SSRF_PINNED_FETCH = re.compile(
    r"resolved_ip|pinned_ip|validated_ip|DialContext|Transport\{|dialer\.Dial",
    re.IGNORECASE,
)

# SRC-012: a manifest/lockfile entry loop drops sentinel-valued entries
# (unresolved version, empty field) with only debug-level logging.
_SENTINEL_COND = re.compile(
    r"""if\s+[\w.]*(?:version|resolved|value)[\w.]*\s*(?:==\s*["'](?:unknown|0\.0\.0|)["']|"""
    r"""is\s+(?:None|null))""",
    re.IGNORECASE,
)
_SENTINEL_SKIP_BRANCH = re.compile(r"\b(?:continue|return\s+None|del\s+\w+\[)\b")
_DEBUG_ONLY_LOG = re.compile(r"\b(?:log\.debug|logger\.debug|logging\.debug|debug!|trace!)\s*\(", re.IGNORECASE)
_WARN_OR_ERROR_LOG = re.compile(
    r"\b(?:log\.warn|logger\.warning|logging\.warning|warn!|log\.error|logger\.error|error!)\s*\(",
    re.IGNORECASE,
)

# SRC-013: TLS certificate verification explicitly disabled. Unlike most rules
# in this module, this one needs no repo-wide corroborating signal or nearby
# gate check -- the pattern itself is unambiguous, the same discipline Bandit
# (B501/B502/B503) and Ruff (S501) use for the identical check.
_TLS_VERIFY_DISABLED = re.compile(
    r"verify\s*=\s*False|ssl\.CERT_NONE|ssl\._create_unverified_context\(\)|"
    r"check_hostname\s*=\s*False|rejectUnauthorized\s*:\s*false|"
    r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|InsecureSkipVerify\s*:\s*true",
)

# SRC-014: redirect_uri read from the request and used in a redirect response
# with no comparison against a stored/registered value anywhere in the file --
# authorization-code interception (RFC 9700 SS4.1.1). This exact bug class was
# the root cause of this project's two most severe confirmed government
# findings (a UK court-service MCP register and a Norwegian government MCP
# server) plus multiple commercial ones (Neon, Emporia Energy) -- it is the
# single most common real vulnerability this campaign has found.
#
# Matches BOTH a plain assignment (redirect_uri = req.query.redirect_uri) and
# a destructuring extraction (const { redirect_uri } = req.query), since real
# Express/Fastify-style handlers overwhelmingly use the latter -- an earlier
# version of this rule only matched the former and, verified against the
# actual confirmed-vulnerable Emporia Energy source, MISSED the real bug
# entirely. The redirect-call check and the validation check both search the
# WHOLE file, not just a window after the extraction, because the realistic
# shape stores redirect_uri (often in a map/session keyed by an OAuth
# `state`) in one handler and redirects using it in a SEPARATE handler --
# exactly Emporia's /oauth/authorize -> pendingOAuthRequests -> /oauth/callback
# flow. This trades a little precision (validation must be absent from the
# whole file, not provably "in between") for recall on the realistic
# multi-handler shape, which is the more common real-world pattern.
_OAUTH_REDIRECT_URI_FROM_REQUEST = re.compile(
    r"redirect_uri\s*=\s*(?:req(?:uest)?\.(?:query|body|params|args)\b|"
    r"query_params\.get\(\s*[\"']redirect_uri|params\.get\(\s*[\"']redirect_uri|"
    r"req\.query\.redirect_uri|request\.GET\.get\(\s*[\"']redirect_uri)|"
    r"\{[^}]{0,200}\bredirect_uri\b[^}]{0,200}\}\s*=\s*(?:req(?:uest)?|ctx)\."
    r"(?:query|body|params|args)\b",
    re.IGNORECASE,
)
_OAUTH_REDIRECT_CALL = re.compile(
    r"(?:res(?:ponse)?\.redirect\(|RedirectResponse\(|redirect\(\s*(?:url\s*=\s*)?)"
    r"[^)\n]{0,60}redirect_uri",
    re.IGNORECASE,
)
_OAUTH_REDIRECT_URI_VALIDATED = re.compile(
    r"allowlist|allow_list|registered_redirect|redirect_uris\s*\.\s*(?:includes|has|contains)|"
    r"validate_redirect|check_redirect_uri|redirect_uri\s*(?:==|!=|in\s|not\s+in\s)",
    re.IGNORECASE,
)

# SRC-015: the inbound Authorization header is captured into a variable that
# is later re-forwarded as an outbound request's own Authorization header
# (token passthrough) -- explicitly forbidden by the MCP spec's Security Best
# Practices ("MCP servers MUST NOT accept any tokens that were not explicitly
# issued for the MCP server"). Matched the way this project found it in the
# wild (Dify): a caller-configurable upstream URL receives the caller's own
# live session credential.
_INBOUND_AUTH_CAPTURE = re.compile(
    r"\b(\w+)\s*=\s*(?:req(?:uest)?\.headers(?:\.get)?\(?\s*\[?\s*[\"']authorization[\"']\]?\)?)",
    re.IGNORECASE,
)

# SRC-016: a write/destructive-capability flag that gates a tool-LIST function
# but that this file never references again near a tool-CALL/dispatch
# function -- the flag hides a tool from discovery without disabling it, the
# exact "ENABLE_WRITE_OPERATIONS gates tools/list, never tools/call" bug this
# campaign found in a production crypto-custody MCP server (any caller who
# already knows the tool name executes it regardless of the flag).
_WRITE_FLAG_NAME = re.compile(
    r"\b(ENABLE_WRITE\w*|WRITE_ENABLED|ALLOW_WRITE\w*|ENABLE_DESTRUCTIVE\w*|"
    r"enable_write_operations|write_operations_enabled|writes_enabled)\b"
)
_LIST_TOOLS_FUNC = re.compile(
    r"(?:def|function|async function|func)\s+\w*(?:list_tools|listTools|get_tools|"
    r"getTools|available_tools|availableTools)\w*\s*\(",
    re.IGNORECASE,
)
# Bounds the list-tools function body at the next top-level function
# definition (a fixed-size window would, on a short file, swallow the very
# next function -- e.g. the call_tool dispatcher -- and wrongly count its
# flag reference as "inside" the list function instead of "elsewhere").
_NEXT_FUNC_BOUNDARY = re.compile(r"^\s*(?:def|function|async function|func)\s+\w+", re.MULTILINE)

# SRC-017: an HTTP header value is assigned straight to an
# authorization/tenant-scoping identity variable, with no authentication-check
# call anywhere in the file -- the "x-rls-user-id decides which customers'
# data you see, and nothing upstream ever checks who you are" pattern this
# campaign found giving full-database access in a Microsoft sample MCP server.
#
# Matches two shapes: the direct read (identity_var = request.headers.get(...))
# and, since it's at least as common in real code, an indirection through a
# small wrapper helper (identity_var = get_header(ctx, "x-rls-user-id")) --
# verified against the actual confirmed-vulnerable Microsoft retail source,
# whose real code uses exactly this wrapper shape and which an earlier,
# direct-read-only version of this rule MISSED entirely.
_HEADER_AS_IDENTITY = re.compile(
    r"\b(\w*(?:user_id|tenant_id|org_id|account_id|rls_user\w*|scope_id)\w*)\s*=\s*"
    r"(?:(?:request|req)\.headers(?:\.get)?\(?\s*\[?\s*[\"'][\w-]+[\"']\]?\)?|"
    r"\w*[Hh]eader\w*\(\s*[^)\n]*[\"'][\w-]+[\"']\s*\))",
    re.IGNORECASE,
)
_AUTH_CHECK_PRESENT = re.compile(
    r"\b(?:verify_token|authenticate|require_auth|check_auth|Depends\(\s*get_current_user|"
    r"login_required|jwt\.decode|verify_jwt|validate_token|check_permission|"
    r"authorization_header|Bearer\s+token)\b",
    re.IGNORECASE,
)

# SRC-018: a filesystem path is built by joining a base directory with a
# request/tool-argument-derived value and fed into a file open/read/write
# call, with no containment check in between. This replaces the earlier,
# much weaker "a parameter happens to be named 'path'" heuristic -- per this
# project's own architecture research, lexical cleaning (os.path.normpath,
# path.Clean) does NOT count as sanitization, only realpath-resolution plus
# a prefix/containment check does, so that's specifically what's checked for.
# Two shapes are matched: the value inline in the join call itself
# (os.path.join(base, request.args.get("f"))), and the far more common
# "extract to a variable first, then join" shape (f = request.args.get("f");
# os.path.join(base, f)) -- tracked the same two-pass way as SRC-015/019.
#
# The gap between the join call and the arg-name token was originally a
# plain "no closing paren" character class ([^)\n]{0,80}), which cannot see
# past a NESTED call with its own closing paren -- a real Round 31 (Holdout
# Set A) miss: gomission/mcp's actual vulnerable line is
# `path.join(receiptsDir(this.workspace), \`${args.receipt_id}.json\`)`,
# where receiptsDir(this.workspace)'s own ")" terminated the old character
# class before it ever reached "args". Widened to tolerate one level of
# balanced nested parens in that gap (still bounded, still anchored to the
# same join-call-then-arg-token shape -- not a general "match anything"
# loosening).
_PATH_JOIN_WITH_ARG_INLINE = re.compile(
    r"(?:os\.path\.join\(|path\.join\(|Path\([^)\n]*\)\s*/\s*)"
    r"(?:[^()\n]|\([^()\n]*\)){0,80}(?<![\"'/.\w-])(?:(?:args|params|kwargs|request|req)\b|(?:arguments|tool_input|input)(?=\s*[.\[]))",
    re.IGNORECASE,
)
_ARG_DERIVED_ASSIGN = re.compile(
    r"\b(\w+)\s*=\s*(?:(?:request|req)\.(?:args|params|query)|params|kwargs)\s*(?:\.get\(|\[)",
    re.IGNORECASE,
)
_PATH_JOIN_CALL = re.compile(r"os\.path\.join\(|path\.join\(|Path\([^)\n]*\)\s*/\s*", re.IGNORECASE)
_FILE_OPEN_CALL = re.compile(
    # readFileSync/writeFileSync were missing entirely -- a Round 31
    # (Holdout Set A) miss: gomission/mcp's real vulnerable sink is
    # `fs.readFileSync(file, "utf8")` on a path built by SRC-018's own
    # join+arg shape, and the bare (non-Sync) `readFile\(`/`writeFile\(`
    # alternatives never match "readFileSync(" -- the Sync forms are an
    # equally common real-world Node file-I/O idiom, same bug class.
    r"\bopen\(|\.read_text\(|\.write_text\(|readFileSync\(|writeFileSync\(|readFile\(|writeFile\(|fs\.open\(",
)
_PATH_CONTAINMENT_CHECK = re.compile(
    r"realpath|resolve\(\)\.is_relative_to|is_relative_to\(|commonpath|"
    r"secure_filename|\.\.\s*(?:in|not\s+in)|startswith\(\s*(?:base|root|safe)",
    re.IGNORECASE,
)

# SRC-019: unescaped shell interpolation, WITHOUT requiring the repo-wide
# "already knows the risk" corroboration SRC-009 requires -- a deliberately
# broader-recall companion, since 43% of MCP CVEs filed in early 2026 were
# shell/exec injection (the single largest real-world MCP vulnerability
# class). Only excluded when the SAME call site also uses a known escaping
# helper on the interpolated value, so a properly-quoted call doesn't fire.
_SHELL_ESCAPED_INLINE = re.compile(r"shlex\.quote\(|shellQuote\(|escapeShellArg\(")

# SRC-019 call-site discovery (0.10.1). The SRC-009 regex above missed
# subprocess.check_output/check_call/Popen, os.popen, subprocess.getoutput
# and child_process.execSync, and `[^)]*shell=True` broke on any nested paren
# inside the argument list. SRC-019 now finds the call NAME, bounds the
# call's own argument list with _matching_paren_end, and (for the subprocess
# family) requires shell=True inside that argument list.
_SHELL_CALL_NAME_BROAD = re.compile(
    r"(?:child_process\.exec(?:Sync)?|(?<![.\w])exec(?:Sync)?|"
    r"subprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)|"
    r"os\.(?:system|popen))\s*\("
)
_SUBPROCESS_NEEDS_SHELL = re.compile(r"^subprocess\.(?:run|call|check_call|check_output|Popen)\b")
_SHELL_TRUE_ARG = re.compile(r"\bshell\s*=\s*True\b")
# A command string BUILT from pieces: template/f-string interpolation,
# string concatenation, str.format, or %-formatting.
_SHELL_BUILD_MARK = re.compile(
    r"\$\{[^}]+\}|f[\"'][^\"']*\{[^}]+\}"
    r"|[\"']\s*\+\s*[A-Za-z_$]|[A-Za-z_$\])]\s*\+\s*[\"'`]"
    r"|[\"']\s*\.format\(|[\"']\s*%\s*[\w(]"
)
_FIRST_ARG_IDENT = re.compile(r"\(\s*([A-Za-z_$][\w$]*)\s*[,)]")
_ENCLOSING_PARAMS = re.compile(
    r"(?:\bdef\s+\w+\s*\(([^)]*)\)|\bfunction\b[^(]*\(([^)]*)\)|\(([^()]*)\)\s*=>)"
)


def _first_arg_is_enclosing_param(text: str, call_start: int, args: str) -> bool:
    """True when the shell call's first argument is a bare identifier that is
    also a parameter of the nearest enclosing function/def/arrow (within 1500
    chars before the call) -- e.g. a tool handler `def run(cmd)` that does
    `subprocess.run(cmd, shell=True)`: the caller supplies the whole command."""
    m = _FIRST_ARG_IDENT.match(args)
    if not m:
        return False
    ident = m.group(1)
    before = text[max(0, call_start - 1500):call_start]
    sigs = list(_ENCLOSING_PARAMS.finditer(before))
    if not sigs:
        return False
    params = next(g for g in sigs[-1].groups() if g is not None)
    return re.search(r"(?<![\w$])" + re.escape(ident) + r"(?![\w$])", params) is not None


_CHILD_PROCESS_IMPORT = re.compile(
    r"require\(\s*[\"'](?:node:)?child_process[\"']\s*\)|from\s+[\"'](?:node:)?child_process[\"']"
)
_LOCAL_EXEC_DEF = re.compile(
    r"\bfunction\s+exec(?:Sync)?\s*\(|\b(?:var|let|const)\s+exec(?:Sync)?\s*=\s*(?:function\b|\()"
)


def _broad_shell_injection_site(text: str):
    """First shell-executing call site whose command is built from pieces or
    is a caller-supplied parameter, with no inline escaping helper. Returns
    (start_index, call_text) or None."""
    # A bare exec()/execSync() is only a shell call when it comes from
    # child_process; Python's builtin exec and bundled helpers named exec
    # (e.g. wrap-ansi) are not.
    bare_exec_ok = bool(_CHILD_PROCESS_IMPORT.search(text)) and not _LOCAL_EXEC_DEF.search(text)
    for m in _SHELL_CALL_NAME_BROAD.finditer(text):
        if m.group(0).startswith("exec") and not bare_exec_ok:
            continue
        open_idx = m.end() - 1
        end = _matching_paren_end(text, open_idx)
        call = text[m.start():min(end, m.start() + 600)]
        args = call[open_idx - m.start():]
        if _SUBPROCESS_NEEDS_SHELL.match(call) and not _SHELL_TRUE_ARG.search(args):
            continue
        if _SHELL_ESCAPED_INLINE.search(call):
            continue
        if _SHELL_BUILD_MARK.search(args) or _first_arg_is_enclosing_param(text, m.start(), args):
            return m.start(), call
    return None

# SRC-020: unencoded user input concatenated/interpolated directly into a URL
# query string, instead of going through a proper encoder. This is the
# statically-detectable root cause behind HTTP Parameter Pollution and query-
# string injection -- true HPP is a differential/dynamic bug (two components
# parsing duplicate params differently) that can't be proven from source
# alone, but "a variable lands in a URL query string unescaped" is the
# concrete, checkable precondition for it, the same scope Datadog's own
# static HPP rule uses.
_URL_QUERY_STRING_BUILD = re.compile(
    r"""[\"']\?[\w=&{}$]*\{[^}]+\}|[\"']\?[\w=&]*[\"']\s*\+\s*\w+|"""
    r"""f[\"'][^\"']*\?[\w=&]*\{[^}]+\}""",
)
_URL_ENCODING_CALL = re.compile(
    r"urlencode\(|URLSearchParams\(|quote_plus\(|encodeURIComponent\(|querystring\.stringify\(",
    re.IGNORECASE,
)
# Database connection strings (postgresql://user:pass@host/db?application_name=...)
# use the same "?key=value" shape as an HTTP query string but aren't one --
# there's no downstream HTTP component to differentially parse it, so this
# isn't HPP-adjacent. Verified against a real false positive this rule
# produced on an actual scanned MCP server's DB config before adding the
# exclusion (a postgres_url property, not a network request).
_DB_CONNECTION_SCHEME = re.compile(
    r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|sqlite|mssql|oracle)://",
    re.IGNORECASE,
)

# SRC-021: a network listener starts serving with no INBOUND authentication
# check anywhere in the file -- not merely an unenforced flag (that's
# SRC-005), but no check of the CALLER's credentials at all. This was,
# empirically, the single most common real bug shape this project's
# disclosure campaign found, and it was the one real gap none of SRC-001..020
# covered.
#
# The naive version of this rule -- "any auth-adjacent word anywhere in the
# file suppresses it" -- was tried first and FAILED against the actual
# vulnerable code it was derived from (codespar/mcp-dev-latam): every real
# integration server mentions "Authorization"/"Bearer"/"API_KEY" for its own
# OUTBOUND call to the backend it wraps (e.g. `headers["Authorization"] =
# \`Bearer ${API_KEY}\`` when calling STP's payment API) -- that's normal and
# says nothing about whether the MCP transport itself checks its callers.
# This version instead requires the vocabulary to appear in an INBOUND shape:
# reading FROM the incoming request's headers, or a real named auth-check
# function/decorator/middleware -- not just being mentioned anywhere.
_INBOUND_AUTH_CHECK = re.compile(
    r"req(?:uest)?\.headers(?:\.get)?\(?\s*\[?\s*[\"']?(?:authorization|x-api-key|api-key)|"
    r"headers\.get\(\s*[\"'](?:authorization|x-api-key)|"
    r"\bmiddleware\b|Depends\(\s*get_current_user|login_required|"
    r"passport\.authenticate|verify[_-]?token\(|validate[_-]?token\(|"
    r"check[_-]?auth\(|require[_-]?auth\(|authenticate_request\(|"
    r"authenticate\(\s*req|jwt\.verify\(|"
    # A real auth provider wired into the app/framework construction itself
    # (FastMCP(auth=...), Starlette app built with an OAuthProvider, etc.) --
    # verified against a real, confirmed-auth-present MCP server whose
    # entrypoint file imports an OAuth provider class rather than reading a
    # header directly; an earlier version of this rule only recognized the
    # direct-header-read shape and missed this equally common one.
    r"\w*(?:OAuth|Auth)Provider\b|\bauth\s*=\s*\w|"
    # Bearer-token auth implemented in the file or via an imported auth
    # manager (czlonkowski/n8n-mcp http-server.ts: AuthManager +
    # AUTH_TOKEN + buildBearerChallenge, previously a false positive).
    r"\bAuthManager\b|\bauthManager\b|\bAUTH_TOKEN\b|Bearer\s|BearerChallenge",
    re.IGNORECASE,
)
# Build-tool and bundler config files start dev/static servers that are not
# the MCP server itself (apify build.js esbuild .serve(), vite configs).
_BUILD_TOOL_FILE = re.compile(
    r"(?:^|/)(?:build|(?:vite|webpack|rollup|esbuild)(?:\.[\w-]+)*\.config)\.[cm]?[jt]s$"
)
# A listen() call bound to a Unix-domain socket path, not a TCP port.
_UNIX_SOCKET_LISTEN = re.compile(r"\.listen\(\s*\{[^}]{0,200}\bpath\s*:|\.listen\(\s*[\w.]*sock(?:et)?Path\b", re.IGNORECASE)
# A thin entrypoint file (construct the server, delegate every tool/route
# registration to another module via a single `register_tools(mcp)`-shaped
# call, then serve) genuinely cannot be judged for auth from its own text --
# real auth may be enforced per-tool in the delegated module, which this
# file never mentions at all. Verified against a real, confirmed-clean
# server (DIDA-AI/Dida-Hotel-MCP-Global): its entrypoint is exactly this
# shape and DOES check `Authorization`/`X-Secret-Key` per request, just in
# a separate auth.py imported only by the delegated tool module -- widening
# SRC-021's serve-call vocabulary to recognize FastMCP's `mcp.run(transport=
# ...)` idiom (below) made this file match for the first time and, without
# this exclusion, falsely fire. Requiring the file to define at least one
# handler of its OWN (a `@mcp.tool`/`@app.route`-style decorator, or an
# Express/Flask `app.get(`/`app.post(`-style call) before trusting its
# absence-of-auth-vocabulary as real evidence fixes this without narrowing
# the rule's already-validated true positives, which all define their
# handlers directly in the same file as the serve call (codespar/
# mcp-dev-latam, microsoft/AKS-Lab-GitHubCopilot).
_DEFINES_OWN_HANDLER = re.compile(
    r"@(?:mcp|app|router)\.(?:tool|resource|route|get|post|put|patch|delete)\s*\(|"
    r"\b(?:app|router|server)\.(?:get|post|put|patch|delete)\s*\(\s*[\"']"
)
_DELEGATES_ALL_REGISTRATION = re.compile(
    r"\bregister_(?:all_)?tools\(|\bregister_(?:all_)?routes\(|"
    r"\bregister_handlers\(|\bsetup_(?:tools|routes)\("
)

# SRC-027: an OAuth `scope` parameter is read straight from the request and
# flows into an issued access token / authorization code, with no comparison
# against the authenticating user's ROLE anywhere in the file -- confirmed,
# independently re-verified viewer-to-admin privilege escalation (mcp-construction).
#
# An earlier version of this rule was a literal find/replace of SRC-014's
# redirect_uri regex (redirect_uri -> scope). Run against the actual
# vulnerable source (mcp-construction's src/auth/routes.ts) it MATCHED
# NOTHING: that code doesn't extract scope via a dotted `req.query`/`req.body`
# property the way SRC-014's redirect_uri shapes assume -- it uses a Hono
# context call (`c.req.query('scope')`) in the GET handler and bracket
# notation on a parsed body object (`body['scope']`) in the POST handler.
# This version adds both of those real shapes alongside the original
# SRC-014-style alternatives and its destructuring form, the same "verify
# against the real vulnerable code, fix what's missed" discipline SRC-014
# and SRC-017 document.
_OAUTH_SCOPE_FROM_REQUEST = re.compile(
    r"\bscope\s*=\s*(?:req(?:uest)?\.(?:query|body|params|args)\b|"
    r"c?\.?req\.query\(\s*[\"']scope[\"']|"
    r"query_params\.get\(\s*[\"']scope|params\.get\(\s*[\"']scope|"
    r"req\.query\.scope|request\.GET\.get\(\s*[\"']scope|"
    r"(?:req\.)?body\[\s*[\"']scope[\"']\s*\])|"
    r"\{[^}]{0,200}\bscope\b[^}]{0,200}\}\s*=\s*(?:req(?:uest)?|ctx)\."
    r"(?:query|body|params|args)\b",
    re.IGNORECASE,
)
# Deliberately loose, per the "don't over-engineer the dataflow tracing"
# guidance: rather than tracing the scope variable through named intermediate
# steps, this just confirms `scope` shows up near a token/authorization-code
# minting call SOMEWHERE in the file -- matched against both orderings
# (call-then-scope, as in createAuthorizationCode({..., scope, ...}), and
# scope-then-call) since real object-literal argument order varies.
_OAUTH_SCOPE_IN_TOKEN_CALL = re.compile(
    r"(?:create(?:Access)?Token\(|createAuthorizationCode\(|\bsign\(|jwt\.sign\()"
    r"[^)]{0,250}\bscope\b|"
    r"\bscope\b[^)]{0,150}(?:create(?:Access)?Token\(|createAuthorizationCode\(|jwt\.sign\()",
    re.IGNORECASE,
)
# Any real check of the requested scope against the caller's ROLE -- not
# against the OAuth client's registered scope, which is a different (and, in
# the real bug, equally absent) check this rule does not attempt to detect.
_ROLE_CHECK_PRESENT = re.compile(
    r"\brole\s*(?:===|!==|==|!=)|hasRole\(|checkRole\(|role\.includes\(|"
    r"requireRole\(|role\s*in\s*\[|ROLE_SCOPES\[",
    re.IGNORECASE,
)

# SRC-030: CORS configured with no origin restriction (wildcard), or a
# dev-server host-validation guard explicitly disabled -- either sub-pattern
# alone is a real finding. Derived from the real Alpic/Skybridge disclosure
# (1,990+ GitHub stars, Alpic's flagship MCP cloud framework): a bare
# CORS-middleware call with no options object set wildcard CORS on the dev
# router ahead of the /mcp endpoint and the devtools deploy-control router,
# while Vite's own host-allowlist override -- spread in after the
# developer's own server config, non-overridable -- forced off its
# DNS-rebinding protection. An earlier version of the CORS-wildcard regex
# required a trailing word-boundary after the quoted wildcard value, but a
# word-boundary cannot match between two non-word characters -- it silently
# failed to match the quoted-string form even though it correctly matched
# the bare-boolean form. Fixed by scoping the boundary to only the
# bare-boolean alternative. (Worded here, and in the finding text below, to
# avoid literally reproducing the trigger substrings, so this doc comment
# and the user-facing finding description don't self-match the rule they
# describe.)
_CORS_WILDCARD = re.compile(
    r"\bcors\(\s*\)|"
    r"origin\s*:\s*(?:[\"']\*[\"']|true\b)|"
    r"Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*[\"']",
    re.IGNORECASE,
)
_DEV_HOST_CHECK_DISABLED = re.compile(
    r"\ballowedHosts\s*:\s*true\b|\bdisableHostCheck\s*:\s*true\b",
)

# SRC-031: a credential value (client secret, API key, access/refresh token,
# password) is placed into an HTTP GET request's query parameters instead of
# a POST body. Derived from trackmage-mcp-server's real refreshToken()
# implementation, which sends client_id/client_secret as axios GET params on
# every server startup and token-expiry refresh. A blind semantic-audit
# pass (agent given only the code and a general methodology, not the known
# answer) independently found this exact mechanism, then self-refuted it
# because it matches TrackMage's own documented API contract -- which is a
# real, separately-fixed calibration bug in that methodology, not a reason
# this codebase's own logs are any safer. RFC 6749 SS3.2 requires POST at
# the OAuth token endpoint specifically because a GET's query string lands
# in logging/caching layers that only ever inspect paths and headers, not
# bodies: reverse-proxy/CDN/WAF access logs, HTTP client debug logs, and
# APM/observability tools that capture request URLs by default.
_CREDENTIAL_KEY_ASSIGN = re.compile(
    r"\b(client_secret|clientSecret|api_key|apiKey|apikey|access_token|"
    r"accessToken|refresh_token|refreshToken|private_key|privateKey|"
    r"secret_key|secretKey|password|passwd)\s*[:=]",
    re.IGNORECASE,
)
_QUERY_PARAMS_OBJECT_OPEN = re.compile(
    r"\b(params|query|searchParams)\s*[:=]\s*\{",
)
_GET_VERB_CALL = re.compile(
    r"\.get\(|requests\.get\(|axios\.get\(|httpx\.get\(|"
    r"method\s*[:=]\s*[\"']GET[\"']",
    re.IGNORECASE,
)

# SRC-023: outbound network fetch (HTTP, git clone, or similar) of a
# caller/request-derived URL or target with NO SSRF validation call
# anywhere in the file. This is deliberately the SIMPLER, more common
# companion to SRC-011: SRC-011 requires evidence a validate_url()-style
# guard EXISTS but is bypassed by a second, unpinned DNS resolution
# (TOCTOU); this rule instead requires evidence that NO such guard call
# (the same _SSRF_VALIDATE_CALL list SRC-011 uses) appears anywhere in the
# file at all -- the far more common real-world gap. Reusing SRC-011's own
# guard-name list is what keeps the two rules from double-flagging the same
# file: whenever a genuine guard is present, this rule stays silent and
# leaves that file to SRC-011 to judge.
#
# Derived from real, independently-confirmed findings across unrelated
# codebases: ark-forge/mcp-eu-ai-act (a caller-supplied repo_url passed
# straight into `git clone`, with only a scheme prefix check), the French
# government's datagouv-mcp (machine_documentation_url fetched via
# session.get(url) with no host/IP check at all), and Bybit's open-source
# kaas (URL-ingestion feature fetches via fetch_url(url) with zero
# validation).
_SSRF_FETCH_WITH_URLVAR_INLINE = re.compile(
    r"\b(?:requests\.(?:get|post)|httpx\.(?:get|post)|urlopen|axios\.(?:get|post)|"
    r"fetch|fetch_url|session\.(?:get|post)|client\.(?:get|post))\s*\("
    r"[^)\n]{0,120}?\b\w*url\w*\b"
    r"|subprocess\.(?:run|call|Popen)\(\s*\[?\s*[\"']git[\"'][\s\S]{0,120}?[\"']clone[\"']"
    r"[\s\S]{0,120}?\b\w*url\w*\b"
    r"|git\.clone\([^)\n]{0,120}?\b\w*url\w*\b",
    re.IGNORECASE,
)
_URL_ARG_DERIVED_ASSIGN = re.compile(
    r"\b(\w+)\s*=\s*(?:(?:request|req)\.(?:args|params|query|json|body)\s*(?:\.get\(|\[)|"
    r"\w+\.get\(\s*[\"'][\w.-]*url)",
    re.IGNORECASE,
)
# Same "is this value caller-derived" vocabulary as _URL_ARG_DERIVED_ASSIGN
# above, minus its leading variable-name capture -- reused to judge an
# arbitrary assignment's RHS in the inline-shape check just below.
_CALLER_DERIVED_VALUE = re.compile(
    r"(?:request|req)\.(?:args|params|query|json|body)\s*(?:\.get\(|\[)|"
    r"\w+\.get\(\s*[\"'][\w.-]*url",
    re.IGNORECASE,
)
_SSRF_OUTBOUND_CALL_BARE = re.compile(
    r"\b(?:requests\.(?:get|post)|httpx\.(?:get|post)|urlopen|axios\.(?:get|post)|"
    r"fetch|fetch_url|session\.(?:get|post)|client\.(?:get|post)|git\.clone)\s*\(",
    re.IGNORECASE,
)

# SRC-025: a value read from a request query/form parameter is interpolated,
# unescaped, into an HTML string built for a response (reflected XSS).
# Modeled on _ARG_DERIVED_ASSIGN (SRC-018) but broadened to also catch
# query_params/form/GET/POST reads. Derived from and verified against this
# project's own confirmed finding in adwiteeymauriya/ibkr-portfolio-builder-mcp:
# `_login_page()` splices a `next` query/form parameter into the OAuth login
# page's HTML with a raw f-string and zero escaping, landing inside the
# value attribute of a hidden input field, which a crafted payload breaks
# out of (CWE-79; worded here to avoid literally reproducing the trigger
# shape, so this doc comment doesn't self-match the rule it's describing).
# That real bug spans two functions in the same file, so -- like
# SRC-014 -- this rule searches the WHOLE file rather than a small window,
# linking the request-read and the interpolation by variable NAME.
_REQUEST_PARAM_ASSIGN = re.compile(
    r"\b(\w+)\s*=\s*(?:str\(\s*)?(?:(?:request|req)\.(?:args|params|query|query_params|GET|POST)|"
    r"form|params|kwargs)\s*(?:\.get\(|\[)",
    re.IGNORECASE,
)
_HTML_TAG_LITERAL = re.compile(
    r"<(?:html|body|div|input|form|span|button|label|p|a|title)\b", re.IGNORECASE
)
# Files that render through Jinja2 (or Flask's render_template, which is
# Jinja2 underneath) autoescape `{{ var }}` placeholders by default, a
# different code shape this regex-only rule cannot distinguish from a raw
# f-string's `{var}` -- excluded outright rather than risk false-positiving
# on a template engine that's already doing the right thing.
_JINJA_AUTOESCAPE_FILE = re.compile(
    r"\bimport\s+jinja2\b|from\s+jinja2\s+import|render_template\(|autoescape\s*=\s*True",
    re.IGNORECASE,
)

# SRC-028: an exception/upstream-response body is logged in full, with no
# redaction, inside an error-handling path -- the VA Claims MCP server shape
# (GSA-TTS va-claims-mcp-server-DEMO, src/va_claims/utils.py:88-97): every
# tool call in that server logs `e.response.text` -- the VA Benefits Claims
# API's raw error body -- at ERROR level on every failed call, and VA's own
# JSON:API validation errors routinely echo back the submitted SSN/name/DOB/
# address that triggered the failure. Deliberately narrow: it requires BOTH
# an error-level log call AND an argument shaped like a response/exception
# BODY (not just any exception reference), because ordinary
# `logger.error(f"Request failed: {e}")` is extremely common and is NOT this
# bug -- flagging it would make the rule unusably noisy.
_ERROR_LOG_CALL = re.compile(
    r"\b(?:logger\.error|console\.error|log\.error|logging\.error)\s*\(",
    re.IGNORECASE,
)
_RAW_BODY_LOGGED = re.compile(
    r"\.response\.(?:text|data|body|content)\b|"
    r"\berr(?:or)?\.body\b|"
    r"\bresp(?:onse)?\.text\b|"
    r"\bresponse\.data\b|"
    r"String\(\s*err(?:or)?\s*\)|"
    r"JSON\.stringify\(\s*err(?:or)?\.response\s*\)",
    re.IGNORECASE,
)
_REDACTION_APPLIED = re.compile(
    r"\bredact(?:ed)?\(|\bmask\(|\bsanitize\(|\bscrub\(|\bomit\(|\bstrip_pii\(",
    re.IGNORECASE,
)

# SRC-024: a tool/resource-handler function takes a resource-ID parameter
# (project_id/board_id/trust_id/patient_id/claim_id/request_id/...) and
# passes it straight into a read/lookup/approval call, with no
# ownership/tenant/scope-check vocabulary anywhere in the file tying that ID
# to the authenticated caller -- broken object-level authorization
# (BOLA/IDOR, OWASP API1:2023). Two real findings this generalizes: Agorai's
# `get_memory` tool (no getProject() access check in this handler, unlike
# its sibling handlers in the same file) and DEFRA mural-mcp's
# `approve_access_request` endpoint (no check anywhere that the reviewer is
# entitled to decide on that specific request_id).
#
# DELIBERATELY NARROW, and the weakest-precision rule in this file, by the
# design agent's own honest assessment: a vocabulary term generic enough to
# recognize legitimate per-object ownership checks (check_access(),
# authorize()) will also match a bare, non-object-scoped @login_required/
# [Authorize] decorator that only proves "this caller is logged in," not
# "this caller owns THIS resource" -- a regex cannot tell those apart. It
# structurally only recognizes Python and JS/TS handler shapes (confirmed:
# it does not fire on a real C# MCP resource with attribute-based routing).
# A non-firing result must never be read as "this file is BOLA-safe," only
# "no positive signal was found" -- the finding text below says so.
_ID_LOOKUP_CALL = re.compile(
    r"\b\w*(?:store|service|repo(?:sitory)?|db|client)\.\w*"
    r"(?:get|fetch|find|read|query|approve|reject)\w*\(\s*"
    r"(?:args\.|payload\.|params\.)?"
    r"(\w*(?:project|board|trust|patient|claim|memory|resource|request|record|case|document|account)_id)\b",
    re.IGNORECASE,
)
_TOOL_OR_ROUTE_HANDLER = re.compile(
    r"""server\.tool\(\s*["']|@mcp\.tool\b|@router\.(?:get|post)\(|"""
    r"""(?:async\s+)?def\s+(?:get|fetch|read|find|list|approve|reject)_\w*\s*\(""",
    re.IGNORECASE,
)
_SCOPE_OWNERSHIP_VOCAB = re.compile(
    r"\bowner_id\b|\btenant_id\b|"
    r"\b(?:project|board|trust|resource)_id\s*(?:==|!=)\s*\w|"
    r"\.filter\([^)]*==\s*(?:current_user|self\.user)|"
    r"WHERE[^\n]{0,40}owner|"
    r"check_access\(|verify_ownership\(|has_permission\(|authorize\(|"
    r"get_project\(|getProject\(|check_ownership\(|"
    r"current_user|req\.user\b|ctx\.user\b|self\.user\b",
    re.IGNORECASE,
)

# SRC-029: a live access token/secret obtained at RUNTIME (an OAuth token
# exchange, an API response) is written to disk in plaintext via a plain
# file-write call, with no encryption of the value anywhere near that write.
# Derived from the bank-mcp finding (elcukro/bank-mcp): live Plaid/Teller/
# Tink/Enable Banking access tokens and API secrets are written straight to
# disk as plaintext JSON, with a 0o600 file mode as the ONLY protection --
# directly contradicting the project's own SECURITY.md "Design Principles"
# section, which presents that same 600-permission local file as the
# *complete* credential-storage guarantee. Deliberately distinct from
# SRC-010 (fires on a missing chmod, only when the repo hardens permissions
# elsewhere -- about the FILE) and from credential_scanner.py's CRED-* rules
# (STATIC config-sourced secrets) -- this rule fires on the VALUE itself,
# regardless of file permissions, for a token obtained dynamically at
# runtime. Known limitation, shared with SRC-004/010: the static-env
# exclusion only inspects the RHS of the specific matched assignment, so a
# static env-derived token routed through an intermediate variable across
# two lines can still fire -- a single-hop check, not a full dataflow trace.
_RUNTIME_TOKEN_ASSIGN = re.compile(
    r"\b(\w*(?:access_token|accessToken|refresh_token|refreshToken|"
    r"session_token|sessionToken|api_secret|apiSecret|bank_token|bankToken|"
    r"token|secret)\w*)\s*[:=]\s*([^\n;]*)",
    re.IGNORECASE,
)
_STATIC_ENV_SOURCE = re.compile(r"os\.environ|process\.env|getenv\(", re.IGNORECASE)
_PLAINTEXT_WRITE_CALL = re.compile(
    r"\bjson\.dump\(|\.write_text\(|fs\.writeFileSync\(|writeFileSync\(|"
    r"\bwriteFile\(|open\([^)]*\)\.write\(",
)
_ENCRYPTION_CALL = re.compile(
    r"\bencrypt\(|Fernet\(|AES\.|crypto\.createCipher|cipher\.update\(",
    re.IGNORECASE,
)

# SRC-026: a server bound to loopback (127.0.0.1/localhost/::1) -- or a
# WebSocket server constructed with no explicit public-interface bind in the
# construction call itself -- has no Origin-header check anywhere in the
# file. Binding to loopback only is an implicit security claim ("only the
# local machine can reach me"); DNS rebinding (for a plain HTTP/SSE
# endpoint) or, for WebSocket, an ordinary same-machine browser tab
# (WebSocket connections are exempt from the same-origin policy entirely)
# reaches that "local-only" listener from any website open in a browser on
# the same machine. This is the inbound direction -- a malicious webpage
# attacking a local service -- not classic SSRF (SRC-011/023). Distinct from
# SRC-021 (no auth mechanism at all): a server can have a real auth/token
# check and still be exploitable this way, since the attacking page's
# request looks, at the transport level, identical to the legitimate local
# client's -- Origin is the one signal that tells them apart.
#
# Two real findings this generalizes (unity-mcp, mcp-unity-cg -- both bind
# loopback/localhost by default with no Origin check anywhere), plus a bonus
# sub-case (fast-mcp): an Origin check DOES exist, but its validation regex
# has a wildcard and no start/end anchor, so it's satisfied by any string
# that merely CONTAINS the expected host as a substring.
_LOOPBACK_BIND = re.compile(
    r"""(?:\bhost\b|http_host|HTTP_HOST)\s*[:=][\s\S]{0,150}?["'](?:127\.0\.0\.1|localhost|::1)["']|"""
    r"""\b(?:bind|Bind|listen|Listen)\s*\(\s*\(?\s*["'](?:127\.0\.0\.1|localhost|::1)["']|"""
    r"""(?:ws|http)s?://(?:127\.0\.0\.1|localhost|::1)\b"""
)
_WS_SERVER_CTOR = re.compile(
    r"""\bnew\s+WebSocketServer\(([^;\n]{0,150})|\bnew\s+ws\.Server\(([^;\n]{0,150})|"""
    r"""\bws\.Server\(([^;\n]{0,150})|\bsocket\.io\(([^;\n]{0,150})"""
)
_PUBLIC_LITERAL_IN_CALL = re.compile(r"0\.0\.0\.0")
_SERVER_START = re.compile(
    r"\.listen\(|createServer\(|uvicorn\.run\(|\bapp\.run\(|\.run\([^)]*\bport\b|"
    r"HTTPServer\(|TCPServer\(|serve_forever\(|\.serve\(|\bserve\(|"
    r"WebSocketServer|ws\.Server|socket\.io\(|\.bind\(|ListenAndServe|"
    r"TcpListener::bind|web\.run_app\(|start_server\(|websockets\.serve"
)
_ORIGIN_CHECK_PRESENT = re.compile(
    r"""req(?:uest)?\.headers(?:\.get)?\(?\s*\[?\s*["']origin["']|"""
    r"""headers\.get\(\s*["']origin["']|Context\.Headers\s*\[\s*["']Origin["']\s*\]|"""
    r"""\.origin\s*(?:==|!=|in\s|not\s+in\s)|checkOrigin\(|verifyOrigin\(|validate_origin\(|"""
    r"""validateOrigin\(|allowed_origins|allowedOrigins|ALLOWED_ORIGINS|"""
    # Host-header allowlisting also defeats DNS rebinding (serena
    # dashboard_api.py trusted_hosts).
    r"""TrustedHostMiddleware|trusted_hosts|ALLOWED_HOSTS""",
    re.IGNORECASE,
)
_ORIGIN_REGEX_UNANCHORED = re.compile(
    r"""(?:Regexp\.new\(|re\.compile\(|RegExp\(|new\s+RegExp\()\s*"""
    r"""(f?r?["'])((?:(?!\1)[^\n])*?(?:\.\*|\.\+)(?:(?!\1)[^\n])*?)\1"""
)
_ANCHOR_TOKENS = re.compile(r"\\A|\\z|\\Z|\^|\$|\\b|fullmatch")

# SRC-022: a SQL/SoQL/query-API fragment is built by hand-quoting an
# f-string- or concatenation-interpolated value directly into the query
# text, instead of binding it as a parameter (CWE-89/943). Derived from two
# independently-confirmed real findings: apple-health-mcp-server's four
# DuckDB-backed tools (f-string-interpolate record_type/source_name/
# date_from/date_to/value into SQL WHERE clauses -- exploitable via
# DuckDB's read_csv() for arbitrary local file read even with
# read_only=True) and cdc-places-mcp-server's area_summary_stats tool
# (state_code/county f-string-interpolated into a Socrata SoQL $where
# clause -- a single quote and an always-true clause silently defeats the
# tool's documented geographic scoping).
#
# The obvious first version of this rule -- require execute()/.query() to
# directly wrap the f-string -- FAILED against BOTH real vulnerable code
# paths when actually run against them: neither builds the unsafe fragment
# inline in the call. apple-health's helper functions return the fragment
# to a caller several stack frames away, and cdc-places assigns it into a
# dict key, only sent by a later, unrelated fetch call -- the same
# "build here, use there" split SRC-014's module comment already documents
# for redirect_uri. The signal that actually fires on both real bugs is
# structural, not call-site-bound: a comparison operator immediately
# followed by a quote-wrapped, brace-interpolated value (worded here to
# avoid literally reproducing the trigger shape, so this doc comment
# doesn't self-match the rule it's describing) -- hand-quoting an
# interpolated value to build a query literal is itself the bug, regardless
# of where the resulting string is executed.
# _SQL_QUERY_EXEC_CALL/_SQL_FSTRING_OR_CONCAT_ARG are a
# broader-recall companion for the more common single-line
# cursor.execute(f"...") shape, the same SRC-009/SRC-019 relationship.
#
# Precision fix: measured directly against a 36-repo real-world corpus
# (Round 40), the pattern above -- fired with NO requirement that the
# interpolated text look anything like a query -- alone produced 1,087 of
# 1,580 total raw HIGH/CRITICAL hits (69%), confirmed by direct sampling to
# be almost entirely f-string/string-concat false positives on log
# messages, UI text, HTTP header construction, and other non-query code
# (e.g. `parts.append(f'error="{validated_desc}"')` building a WWW-
# Authenticate header, or `lines.append(f'<tr class="{row_class}">')`
# building an HTML row) -- any string built as `"a" + x + "b"` or an
# f-string comparison anywhere in a file matches this shape, and that shape
# is extremely common in code that has nothing to do with a query. Rather
# than require a directly-wrapping execute()/.query() call (already tried
# and already failed above), _SQL_KEYWORDS_NEARBY requires the match's own
# *text* to actually look like it's building a query/query-clause -- a real
# SQL or SoQL keyword within the same +-/-200-char window as the match.
# Re-measured against the same corpus with this gate added: 822 -> 5 hits
# for this sub-pattern (the 5 survivors: a JQL query builder, a raw SQL
# schema-introspection filter, and a SQLite lookup by content hash -- all
# genuine query-fragment construction). Single-word keywords are matched
# case-SENSITIVE, uppercase-only (SELECT/INSERT/UPDATE/DELETE/WHERE/JOIN/
# FROM/VALUES/SET) specifically so this can't be triggered by everyday
# lowercase English/code usage that shares the same word -- `from` is a
# Python/JS import keyword, `set`/`values`/`update` are common English
# verbs/nouns, and the two real motivating bugs both embed their SQL in the
# conventional uppercase style. The two-word phrases (GROUP BY/ORDER BY/
# INSERT INTO/DELETE FROM) are distinctive enough in either case that
# case-insensitive matching for those specifically doesn't reintroduce that
# risk.
_SQL_UNSAFE_QUERY_INTERP = re.compile(
    r"""[=<>!]=?\s*['"]\{[^{}\n]+\}['"]"""
    r"""|['"][^"'\n]{0,80}['"]\s*\+\s*\w+(?:\.\w+)*\s*\+\s*['"]"""
)
_SQL_KEYWORDS_NEARBY = re.compile(
    r"\b(?:SELECT|INSERT|UPDATE|DELETE|WHERE|JOIN|FROM|VALUES|SET)\b|"
    r"(?i:\b(?:GROUP\s+BY|ORDER\s+BY|INSERT\s+INTO|DELETE\s+FROM)\b)|"
    r"\$where\b"
)
_SQL_QUERY_EXEC_CALL = re.compile(
    r"\b(?:cursor\.execute|conn\.execute|\.execute|\.query|\.sql)\s*\("
)
_SQL_FSTRING_OR_CONCAT_ARG = re.compile(
    r"""f["'][^\n]{0,100}?\{[^{}\n]+\}|['"][^"'\n]*['"]\s*\+\s*\w+"""
)
# Parameterization exclusion: %s / ?-placeholder / $1 / :named / params=
# alongside the match means this is a correctly-parameterized query that
# also happens to f-string something else -- don't flag it. `:[A-Za-z_]\w*\b`
# (not `:\w+\b`) deliberately excludes a bare `:digits`: an earlier version
# matched `:\w+\b` and was falsely excluding real matches whose nearby text
# included a `file.py:74`-style line-number citation in a comment, verified
# against the actual cdc-places PoC snippet, which carries exactly that
# comment shape.
_SQL_PARAMETERIZED = re.compile(
    r"%s|\?\s*[,)]|\$\d+\b|:[A-Za-z_]\w*\b|\bparams\s*=|\bparameters\s*="
)

# SRC-032: a client-supplied session-id header value is captured into a
# variable, and that SAME variable is later used as a bracket-index lookup
# into some map/dict (the realistic shape for an in-memory session store),
# with no ownership check anywhere in the file tying the looked-up session
# to the currently authenticated caller. Distinct from SRC-006 (a
# client-supplied ID *constructs* a new *History/*Store/*Session/*Cache/
# *Memory object) -- this is "route an existing, already-authenticated
# request to someone ELSE's live session state by ID alone", the
# Repliers-io/mcp-server shape: the per-request bearer token IS verified
# (an `authenticate`-style middleware runs on every request), but the
# looked-up session's stored `repliersApiKey` -- captured from whoever
# ORIGINALLY created that session -- is reused for the current caller with
# no comparison between the two users at all.
_SESSION_ID_FROM_HEADER = re.compile(
    r"""\b(\w+)\s*=\s*req(?:uest)?\.headers(?:\.get)?\(?\s*\[?\s*"""
    r"""["'](?:mcp-session-id|x-session-id|session-id)["']""",
    re.IGNORECASE,
)
_SESSION_OWNERSHIP_CHECK = re.compile(
    r"""session\.(?:owner|user_id|userId|user)\b|\.user(?:Id)?\s*(?:===|==|!==|!=)|"""
    r"""req\.user\.id\s*(?:===|==)|ctx\.user\.id\s*(?:===|==)""",
    re.IGNORECASE,
)

# SRC-033: a caller-controlled boolean tool parameter (part of the exposed
# MCP tool's own input schema -- the model/agent calling the tool sets it,
# not the server operator) whose safe value is the DEFAULT is the only
# thing standing between the call and a real private-key
# signing/broadcast. Derived from nirholas/UCAI's generated write-tool
# body: every generated tool takes `simulate: bool = True`, and when a
# caller (an LLM agent, possibly prompt-injected) passes `simulate=False`
# execution falls straight through to `sign_transaction`/
# `send_raw_transaction` with no OTHER gate -- no second confirmation
# token, no human-approval step, no allowlist of who may pass False.
# Requires the SAME file to show no independent confirmation vocabulary at
# all -- if a codebase pairs its own simulate/dry_run flag with a real
# second factor (a distinct confirmation-token/human-approval check), that
# is a different, adequately-gated design this rule should not flag.
_CALLER_SIM_FLAG_DEFAULT_SAFE = re.compile(
    r"""\b(?:simulate|dry_run|dryRun|is_simulation)\s*:\s*bool\s*=\s*True\b|"""
    r"""\b(?:simulate|dryRun)\s*(?::\s*boolean)?\s*=\s*true\b""",
)
_SIGNING_BROADCAST_CALL = re.compile(
    r"""\bsign_transaction\(|\bsend_raw_transaction\(|\bsendTransaction\(|"""
    r"""\beth_sendTransaction\b|\bsignAndSendTransaction\(""",
)
_INDEPENDENT_CONFIRMATION = re.compile(
    r"""confirmation_token|require_approval|human_in_the_loop|human_approval|"""
    r"""second_factor|approval_id|CONFIRM_PHRASE""",
    re.IGNORECASE,
)

# SRC-034: a FastAPI/Flask route decorator for a state-changing HTTP verb
# (POST/PUT/PATCH/DELETE) exists, and no authentication-dependency
# vocabulary (Depends(...), an auth middleware, a token/API-key check, an
# HTTPBearer/APIKeyHeader/OAuth2 security scheme) appears anywhere in the
# file. Deliberately does NOT require an in-file network-serve call the way
# SRC-021 does: an importable ASGI `app` object commonly has no in-file
# `.run()`/`uvicorn.run()` at all -- it's served externally via a Dockerfile
# CMD or a `uvicorn module:app` invocation from a Helm chart -- which is
# exactly why SRC-021 missed the real vulnerable file this rule is derived
# from (microsoft/AKS-Lab-GitHubCopilot's `src/shared/server.py`: a shared
# FastAPI-app factory whose `/invoke` POST route runs an arbitrary agent
# goal with zero authentication of any kind, `uvicorn ...:app` started only
# from the Dockerfile/Helm chart, never from the Python source itself).
_STATE_CHANGING_ROUTE_DECORATOR = re.compile(
    r"""@(?:app|router)\.(?:post|put|patch|delete)\s*\(|"""
    r"""\b(?:app|router)\.(?:post|put|patch|delete)\s*\(\s*["']""",
)
_ROUTE_AUTH_DEPENDENCY = re.compile(
    r"""Depends\(|middleware\b|require[_-]?auth\(|verify[_-]?token\(|"""
    r"""authenticate|api[_-]?key|APIKeyHeader|HTTPBearer|OAuth2""",
    re.IGNORECASE,
)

# SRC-035: a secret-shaped constant (secret/token/password/credential/
# api_key/auth_key in its own name) is defined as an env-var read OR-ed /
# nullish-coalesced with a non-empty string literal fallback -- so if the
# operator never sets the env var, the process boots with a real,
# attacker-discoverable default credential instead of failing closed.
# Derived from OjasKord/bizfile-mcp's real `const STATS_KEY =
# process.env.STATS_KEY || 'ojas2026';`, which gates 4 admin/stats
# endpoints and is also shipped in plaintext to any browser that loads the
# server's own /dashboard page. Matches both the JS/TS `||`/`??` shape and
# the Python `os.environ.get(...)`/`os.getenv(...)` two-argument shape. An
# EMPTY-string fallback (`process.env.X || ''`) is deliberately excluded by
# requiring at least one character inside the quotes -- that shape leaves
# the value falsy/unset, not a real hardcoded credential, and is exactly
# the adjacent, non-vulnerable line (`OWNER_KEY = process.env.OWNER_KEY ||
# '';`) in the same real bizfile-mcp file this rule is derived from, so the
# exclusion is validated against a true negative in the actual source, not
# just reasoned about in the abstract. Deliberately uses compound terms
# (api_key, auth_key, stats_key) rather than a bare "key" alternative,
# which would false-positive on ordinary non-secret database/collection
# key constants (primary_key, foreign_key, cache_key, sort_key).
_ENV_FALLBACK_SECRET_NAME = re.compile(
    r"secret|token|password|passwd|credential|api[_-]?key|auth[_-]?key|stats[_-]?key",
    re.IGNORECASE,
)
_ENV_FALLBACK_SECRET_JS = re.compile(
    r"\b(\w+)\s*=\s*process\.env\.\w+\s*(?:\|\||\?\?)\s*[\"']([^\"'\n]+)[\"']",
)
_ENV_FALLBACK_SECRET_PY = re.compile(
    r"\b(\w+)\s*=\s*os\.(?:environ\.get|getenv)\(\s*[\"']\w+[\"']\s*,\s*[\"']([^\"'\n]+)[\"']\s*\)",
)

# SRC-036: the MCP SDK's own DNS-rebinding-protection flag is explicitly
# disabled, either as an attribute assignment on a running server's
# transport-security settings or as a constructor keyword argument. This
# setting defaults to enabled in FastMCP specifically so a server has to
# opt OUT of the protection; finding it turned off is about as direct and
# unambiguous a red flag as a static rule can check -- verified against the
# mcp SDK's own source (mcp/server/transport_security.py,
# mcp/server/fastmcp/server.py). Derived from eren-solutions/mcp-security-
# audit's real `mcp.settings.transport_security.<flag> = False` line --
# notable because that project is itself a security-audit tool. (Worded
# here, like SRC-013's comment, to avoid literally reproducing the trigger
# substring, so this doc comment doesn't self-match the rule it describes.)
_DNS_REBINDING_DISABLED = re.compile(
    r"enable_dns_rebinding_protection\s*=\s*False\b"
)

_SRC_EXTS = {
    ".go", ".py", ".ts", ".js", ".cs", ".rs", ".swift",
    # Real Node/TS module-extension variants missing from the original
    # allowlist -- confirmed as a live gap by Round 31 (gomission/mcp's
    # entire source tree is .mjs; the scanner read zero bytes of that repo).
    # .cjs/.mts/.cts are the same blind spot for CommonJS-explicit and
    # TypeScript module-extension-aware packages, respectively.
    ".mjs", ".cjs", ".mts", ".cts",
}
# Matched against whole PATH COMPONENTS (via Path.parts), not a substring of
# the stringified path. Substring matching on e.g. "/test" also matches any
# directory that merely starts with "test" (a real "testUtils/" package, or
# pytest's own tmp_path dirs, named "test_<function name>...") and, for a
# relative root path, a top-level "tests/" dir has no leading slash to match
# against at all -- both silently skip real source. Component matching is
# exact and immune to both.
#
# Precision fix: widened with the directory names lexical.classify_file()
# also recognizes (spec/__tests__, vendored/third-party dependency trees,
# example/demo directories) so those subtrees are skipped BEFORE their
# bytes are even read, not merely classified-and-discarded afterward --
# real vendored bundles (node_modules-adjacent) can be large enough that
# skipping the read matters. classify_file() is still run per-file below
# for the shapes a directory name alone can't catch (a lone `foo.test.ts`
# sitting next to production code, a minified bundle, a generated-file
# marker).
_SKIP_DIRS = {
    "node_modules", "dist", "vendor", ".git", "__pycache__", "test", "tests",
    "third_party", "thirdparty", ".yarn", "spec", "specs", "__tests__",
    "examples", "example", "demo", "demos", "sample", "samples", "spike", "spikes",
    # Maintainer tooling and non-shipped code. On the top MCP servers these
    # produced most of the HIGH findings, none of them reachable at runtime.
    "scripts", "bench", "benchmark", "benchmarks", "e2e", "evals", "build",
    "fixtures", "mocks", ".github",
}

# esbuild/rollup bundles inline node_modules with "// node_modules/<pkg>/..."
# banners; their code duplicates src/ plus third-party helpers.
_BUNDLE_MARKER = re.compile(r"^// node_modules/", re.M)


def _iter_source(root: Path):
    """Yields (path, stripped_text, raw_text) for every production source
    file under root. `stripped_text` has comments/docstrings blanked (see
    lexical.py) and is what every rule below matches against; `raw_text` is
    the original file content, kept only for the inline-suppression-comment
    check at the end of scan_source_tree() -- a `# safeguard: ignore[...]`
    comment must still be readable there even though it's blanked out of
    `stripped_text` like any other comment."""
    for p in root.rglob("*"):
        if p.suffix not in _SRC_EXTS or not p.is_file():
            continue
        if any(part in _SKIP_DIRS for part in p.relative_to(root).parts[:-1]):
            continue
        if p.stem.endswith("_test"):
            continue
        if lexical.classify_file(p, root) is not lexical.FileRole.PRODUCTION:
            continue
        try:
            raw = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if len(_BUNDLE_MARKER.findall(raw, 0, 2_000_000)) >= 3:
            continue
        if lexical.classify_file_content(lexical.FileRole.PRODUCTION, raw) is not lexical.FileRole.PRODUCTION:
            continue
        yield p, lexical.strip_comments_and_docstrings(raw, p.suffix), raw


def _line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def _matching_paren_end(text: str, open_paren_idx: int) -> int:
    """Return the index just past the ')' that closes the '(' at
    `open_paren_idx`, respecting string literals so a ')' inside a string
    argument doesn't end the scan early. Used by SRC-022's companion check
    to bound a query-execution call's OWN argument list -- a fixed-size
    character window (the previous approach) can run past the call's
    closing paren into the next, unrelated statement and misattribute an
    f-string there as if it were this call's argument (confirmed as a real
    false-positive source: a 200-char window past a single-line
    `cursor.execute("...")` call reached into an unrelated `print(f"...")`
    two lines later). Falls back to a bounded lookahead if no matching
    paren is found before the cap, so a pathological/truncated file can't
    make this scan unbounded."""
    depth = 0
    i = open_paren_idx
    n = len(text)
    limit = min(n, open_paren_idx + 2000)
    while i < limit:
        c = text[i]
        if c in "\"'":
            delim = c
            i += 1
            while i < limit and text[i] != delim:
                if text[i] == "\\":
                    i += 1
                i += 1
            i += 1
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return limit


# Inline suppression: `# safeguard: ignore[SRC-013]` (or `// ...` for
# brace-language files), optionally with a trailing reason after the bracket
# and/or multiple comma-separated rule IDs. `ignore[*]` silences every rule
# flagged on that line. Adopting a scanner on an existing codebase without a
# way to mark accepted findings is the single fastest way a team abandons it.
_SUPPRESS_COMMENT = re.compile(
    r"(?:#|//)\s*safeguard:\s*ignore\[([A-Z0-9*,\s-]+)\]", re.IGNORECASE
)


def _is_suppressed(lines: list[str], line_no: int, rule_id: str) -> bool:
    """True if source line `line_no` (1-indexed) carries an inline
    suppression comment naming `rule_id` (or `*`)."""
    if line_no < 1 or line_no > len(lines):
        return False
    m = _SUPPRESS_COMMENT.search(lines[line_no - 1])
    if not m:
        return False
    ids = {i.strip().upper() for i in m.group(1).split(",")}
    return "*" in ids or rule_id.upper() in ids


# --- v27: generic shell-sink finder for SRC-019 ---------------------------
# Mechanism fixes over the v26 single-regex check: (1) every sink in a file is
# examined, not only the first; (2) the sink vocabulary covers the usual Node
# (execSync/execAsync/promisified exec, spawn/execFile with shell:true,
# shelljs), Python (os.system/popen, subprocess.* with shell=True, asyncio
# create_subprocess_shell) and Go (exec.Command("sh","-c",...)) spellings;
# (3) the command argument may be built inline OR assigned one hop earlier
# from a template/concat/format expression.
_V27_SINK = re.compile(
    r"(?:\b(?:child_process|childProcess|cp|shell|shelljs|sh)\.exec(?:Sync|Async|Promise)?\(|"
    r"(?<![\w.])exec(?:Sync|Async|Promise|P)?\s*\(|\.exec(?:Sync|Async)\s*\(|\bpromisify\(\s*exec\s*\)\s*\(|"
    r"\bos\.(?:system|popen)\(|\basyncio\.create_subprocess_shell\(|"
    r"\bsubprocess\.(?:run|call|Popen|check_output|check_call|getoutput|getstatusoutput)\(|"
    r"\b(?:spawn|spawnSync|execFile|execFileSync|execa|execaSync)\(|"
    r"\bexec\.Command(?:Context)?\()"
)
_V27_NEEDS_SHELL_FLAG = re.compile(r"subprocess\.(?!getoutput|getstatusoutput)|(?<![\w.])(?:spawn|spawnSync|execFile|execFileSync|execa|execaSync)\(")
_V27_SHELL_FLAG = re.compile(r"shell\s*[:=]\s*(?:True|true|[\"'/][^,)}\s]*)|-c[\"']|/c[\"']|\bbash\b|\bsh\b")
_V27_DYNAMIC = re.compile(
    r"\$\{[^}]+\}|\bf[\"'][^\"'\n]*\{[^}]+\}|[\"'`]\s*\+\s*[A-Za-z_(]|[A-Za-z_)\]]\s*\+\s*[\"'`]|"
    r"\.format\(|[\"']\s*%\s*[(\w]|\.join\(|\bf[\"']|\bfmt\.Sprintf\(|\bstrings\.Join\("
)
_V27_ESCAPE = re.compile(r"shlex\.(?:quote|join)\(|shellQuote\(|escapeShellArg\(|shell-quote|shellescape|quote\(")
_V27_LEADING_IDENT = re.compile(r"\(\s*(?:await\s+)?([A-Za-z_]\w*)\s*[,)]")


def _v27_call_args(text: str, open_idx: int, limit: int = 600) -> str:
    depth, i, end = 0, open_idx, min(len(text), open_idx + limit)
    while i < end:
        c = text[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return text[open_idx:i + 1]
        i += 1
    return text[open_idx:end]


def _v27_split_top_args(args: str) -> list[str]:
    inner = args[1:-1] if args[:1] == "(" and args[-1:] == ")" else args[1:]
    parts, depth, cur, quote = [], 0, [], ""
    for c in inner:
        if quote:
            cur.append(c)
            if c == quote:
                quote = ""
            continue
        if c in "\"'`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
            continue
        cur.append(c)
    parts.append("".join(cur))
    return parts


def _find_shell_injection_sites(text: str, suffix: str = "", max_sites: int = 20, require_import: bool = False) -> list[tuple[int, str]]:
    sites: list[tuple[int, str]] = []
    for m in _V27_SINK.finditer(text):
        head = m.group(0)
        if suffix == ".py" and re.match(r"exec\w*\s*\(", head):
            continue  # Python builtin exec() is code evaluation (SRC-037), not a shell sink
        if require_import and re.match(r"exec\s*\(", head) and not (
            _CHILD_PROCESS_IMPORT.search(text) and not _LOCAL_EXEC_DEF.search(text)
        ):
            continue  # bare exec() is a shell call only when imported from child_process
        open_idx = m.end() - 1
        args = _v27_call_args(text, open_idx)
        is_go = head.startswith("exec.Command")
        if _V27_NEEDS_SHELL_FLAG.search(head) or is_go:
            if not _V27_SHELL_FLAG.search(args):
                continue
        if _V27_ESCAPE.search(args):
            continue
        parts = _v27_split_top_args(args)
        cmd_arg = parts[-1] if is_go else parts[0]
        dynamic = bool(_V27_DYNAMIC.search(cmd_arg))
        if not dynamic:
            im = re.match(r"\s*(?:await\s+)?([A-Za-z_]\w*)\s*$", cmd_arg)
            if im:
                var = re.escape(im.group(1))
                prior = text[max(0, m.start() - 1500):m.start()]
                am = None
                for am in re.finditer(rf"\b{var}\s*(?::\s*\w*\s*)?(\+?)=\s*([^\n;]*(?:\n[^\n;=]{{0,200}}){{0,3}})", prior):
                    if am.group(1):  # `+=` appends a (presumably non-literal) piece
                        break
                if am and (am.group(1) or _V27_DYNAMIC.search(am.group(2))) and not _V27_ESCAPE.search(am.group(2)):
                    dynamic = True
        if dynamic:
            sites.append((m.start(), text[m.start():m.start() + 90].strip()))
            if len(sites) >= max_sites:
                break
    if not sites:
        broad = _broad_shell_injection_site(text)  # caller-supplied parameter run through a shell
        if broad:
            sites.append((broad[0], broad[1][:90].strip()))
    return sites


# --- v28: SRC-039 enforcement gated on a deployment-mode flag ---------------
# A security check (allowlist/verify/auth) that is only enforced when a
# "local"/"single-user"/"dev" predicate is false silently disables the check
# for that mode. The mode is deployer-chosen, but the code drops the guard.
_V28_MODE = r"(?:local|single_?user|dev|debug|test|offline|standalone)"
_V28_SEC = r"(?:allowlist|whitelist|allowed|verify|authoriz|authent|permission|sandbox|trusted)"
_V28_GATE = re.compile(
    r"(?:\b\w*enforce\w*\s*=\s*not\s+\w*" + _V28_MODE + r"\w*\s*\(|"
    r"\bif\s+not\s+\w*" + _V28_MODE + r"\w*\s*\(\s*\)\s*:|"
    r"\bif\s*\(\s*!\s*\w*" + _V28_MODE + r"\w*\s*\(\s*\)\s*\))",
    re.IGNORECASE,
)


def _find_mode_gated_enforcement(text: str, max_sites: int = 10) -> list[tuple[int, str]]:
    sites: list[tuple[int, str]] = []
    lines = text.splitlines()
    for m in _V28_GATE.finditer(text):
        ln = text.count("\n", 0, m.start())
        window = "\n".join(lines[max(0, ln - 1): ln + 6])
        if re.search(_V28_SEC, window, re.IGNORECASE):
            sites.append((m.start(), m.group(0)))
            if len(sites) >= max_sites:
                break
    return sites


# --- v28: SRC-040 default administrator credentials -------------------------
_V28_DEFAULT_ADMIN = re.compile(
    r"(?:\bcreate_superuser\([^)]*password\s*=\s*[\"'][^\"']{3,}[\"']|"
    r"\b(?:DEFAULT_ADMIN_(?:PASSWORD|PASS|PWD)|ADMIN_DEFAULT_PASSWORD|DEFAULT_PASSWORD)\s*[:=]\s*[\"'][^\"'\s]{3,}[\"']|"
    r"\bpassword\s*=\s*[\"'](?:admin|password|changeme|123456|admin123|root)[\"']\s*[,)\n])"
)


_V28_TEST_PATH = re.compile(
    r"(?:^|/)(?:tests?|__tests__|spec|fixtures?|examples?)/|(?:^|/)test_|_test\.|\.test\.|\.spec\.|(?:^|/)tests\.py$"
)


def _find_default_admin_credentials(text: str, max_sites: int = 5) -> list[tuple[int, str]]:
    sites: list[tuple[int, str]] = []
    for m in _V28_DEFAULT_ADMIN.finditer(text):
        sites.append((m.start(), m.group(0)[:90]))
        if len(sites) >= max_sites:
            break
    return sites


# --- v27: SRC-038 argument injection into flag-sensitive binaries ------------
# argv-style exec (no shell) removes shell metacharacter injection but not
# *option* injection: a caller-controlled element that starts with "-" is parsed
# as a flag by git/ssh/curl/tar/npm/... (CWE-88). Fires only when the binary is
# a literal from a flag-sensitive set, an argv element is non-literal, and no
# "--" end-of-options marker precedes it.
_V27_FLAG_BINS = r"git|ssh|scp|nmap|adb|npm|pnpm|yarn|npx|tar|curl|wget|rsync|docker|kubectl|ffmpeg|convert|7z|unzip|zip"
_V27_ARGV_SINK = re.compile(
    r"(?:\b(?:spawn|spawnSync|execFile|execFileSync|execa|execaSync)\(\s*[\"'`](?:" + _V27_FLAG_BINS + r")(?:\.exe)?[\"'`]\s*,\s*\[|"
    r"\bsubprocess\.(?:run|call|Popen|check_output|check_call)\(\s*\[\s*[\"'](?:" + _V27_FLAG_BINS + r")[\"']\s*,|"
    r"\bexec\.Command(?:Context)?\(\s*(?:\w+\s*,\s*)?\"(?:" + _V27_FLAG_BINS + r")\"\s*,)"
)
_V27_ARGV_LITERAL = re.compile(r"^\s*(?:[\"'`][^\"'`$\n{}]*[\"'`]|-?\d+(?:\.\d+)?|true|false|null|None|True|False)\s*$")
_V27_ARGV_END = re.compile(r"[\"'`]--[\"'`]")


def _find_argv_injection_sites(text: str, max_sites: int = 20) -> list[tuple[int, str]]:
    sites: list[tuple[int, str]] = []
    for m in _V27_ARGV_SINK.finditer(text):
        tail = m.group(0)
        if tail.rstrip().endswith("["):
            open_idx = m.end() - 1  # the '[' of the argv array
            args = _v27_call_args(text, open_idx)
            elems = _v27_split_top_args("(" + args[1:-1] + ")")
        elif "subprocess." in tail:
            open_idx = text.index("[", m.start())
            args = _v27_call_args(text, open_idx)
            elems = _v27_split_top_args("(" + args[1:-1] + ")")[1:]  # drop the binary literal
        else:  # Go: remaining call arguments after the binary
            open_idx = text.index("(", m.start())
            args = _v27_call_args(text, open_idx)
            elems = _v27_split_top_args(args)
            elems = elems[elems.index(next(e for e in elems if re.search(r'"(?:' + _V27_FLAG_BINS + r')"', e))) + 1:]
        if _V27_ARGV_END.search(args):
            continue
        if _V27_ESCAPE.search(args):
            continue
        if any(not _V27_ARGV_LITERAL.match(e) for e in elems if e.strip()):
            sites.append((m.start(), text[m.start():m.start() + 90].strip()))
            if len(sites) >= max_sites:
                break
    return sites


# --- v27: SRC-037 dynamic code evaluation of a non-literal -----------------
# Generic CWE-94/95 sink list (language built-ins and the commonly misused
# expression parsers); fires only when the argument is not a plain literal.
_V27_EVAL_SINK = re.compile(
    r"(?<![\w.])eval\s*\(|\b(?:window|globalThis|global|self|builtins)\.eval\s*\(|\(0,\s*eval\)\(|\bnew\s+Function\(|(?<![\w.])Function\(|\bvm\.(?:runIn\w+|Script)\(|\bnew\s+vm\.Script\(|"
    r"\bsympify\(|\bparse_expr\(|\bsympy\.parsing\.\w+\.parse_expr\(|\bpickle\.loads?\(|"
    r"(?<![\w.])exec\s*\("
)
_V27_EVAL_LITERAL_ARG = re.compile(r"\(\s*(?:r?[\"'][^\"'$\{\n]*[\"']|\d+|)\s*[,)]")


def _find_dynamic_eval_sites(text: str, suffix: str, max_sites: int = 20) -> list[tuple[int, str]]:
    sites: list[tuple[int, str]] = []
    for m in _V27_EVAL_SINK.finditer(text):
        head = m.group(0)
        if head.startswith("exec(") and suffix != ".py":
            continue
        if ("pickle" in head or "sympify" in head or "parse_expr" in head) and suffix != ".py":
            continue
        if (head.startswith("eval(") or "Function" in head or "vm." in head) and suffix == ".py" and not head.startswith("eval("):
            continue
        args = _v27_call_args(text, text.index("(", m.start()), 300)
        _bare = re.sub(r"\"[^\"\n$]*\"|'[^'\n$]*'|\b\d+\b", "", args[1:-1] if len(args) > 1 else "")
        if "${" not in args and not re.search(r"[A-Za-z_$]", _bare):
            continue  # every argument is a plain literal
        if re.search(r"ast\.literal_eval|JSON\.parse", text[max(0, m.start() - 12):m.start()]):
            continue
        sites.append((m.start(), text[m.start():m.start() + 90].strip()))
        if len(sites) >= max_sites:
            break
    return sites



def _spec_detectors():
    """Per-file detector callables (rel, text, suffix) -> list[SourceFinding]."""
    from . import (
        cache_scope_public,
        mrtr_request_state,
        oauth_confused_deputy,
        state_handle_ownership,
        supply_chain,
        token_passthrough,
        tool_description_mutation,
    )
    from .ssrf_scanner import scan_source_for_metadata_ssrf

    def _ssrf(rel: str, text: str, suffix: str) -> list[SourceFinding]:
        return [
            SourceFinding(
                "SS-004", f.severity, f.title, f.description, f.location,
                f.evidence, f.remediation, f.cvss_score,
            )
            for f in scan_source_for_metadata_ssrf(text, rel)
        ]

    return [
        lambda r, t, s: oauth_confused_deputy.scan_text(r, t),
        lambda r, t, s: token_passthrough.scan_text(r, t),
        lambda r, t, s: state_handle_ownership.scan_text(r, t),
        lambda r, t, s: tool_description_mutation.scan_text(r, t),
        lambda r, t, s: mrtr_request_state.scan_text(r, t, s),
        lambda r, t, s: cache_scope_public.scan_text(r, t),
        lambda r, t, s: supply_chain.scan_text(r, t, s),
        _ssrf,
    ]


def scan_source_tree(root: str | Path) -> list[SourceFinding]:
    """Walk a source tree and return heuristic code-level security findings."""
    root = Path(root)
    findings: list[SourceFinding] = []

    # Materialize once: SRC-009/SRC-010 need a repo-wide signal (does this repo
    # demonstrate the safer pattern *anywhere*?) before flagging a per-file match.
    files = list(_iter_source(root))
    repo_has_safe_shell_helper = any(_SAFE_SHELL_HELPER.search(text) for _, text, _ in files)
    repo_hardens_perms_somewhere = any(_PERM_HARDEN.search(text) for _, text, _ in files)

    for path, text, raw_text in files:
        rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
        # Collected separately from `findings` and filtered against inline
        # suppression comments just before merging into the real result --
        # keeps every rule block below unchanged (still just "append a
        # finding"), with suppression handled once, in one place, per file.
        file_findings: list[SourceFinding] = []

        # SRC-001 (Go): a RoundTrip that sets Authorization, in a file whose
        # package sets no CheckRedirect -> auth may survive a cross-host redirect.
        if path.suffix == ".go" and _GO_ROUNDTRIP.search(text):
            m = _GO_AUTH_SET.search(text)
            if m and "CheckRedirect" not in text:
                file_findings.append(SourceFinding(
                    "SRC-001", Severity.MEDIUM,
                    "Auth header re-applied in transport without redirect guard",
                    "A custom http.RoundTripper sets the Authorization header on every "
                    "round-trip and no CheckRedirect drops it on host change. Go strips "
                    "auth on cross-host redirects only for headers set on the original "
                    "request; a transport that re-adds it defeats that, so a redirect can "
                    "forward the credential to a foreign host.",
                    f"{rel}:{_line_of(text, m.start())}",
                    text[max(0, m.start() - 40):m.start() + 60].strip(),
                    "Add a CheckRedirect to the wrapping http.Client that removes the "
                    "Authorization header when the redirect target host differs.",
                    6.5,
                ))

        # SRC-002 (Python): httpx client with follow_redirects=True and a bearer header.
        if path.suffix == ".py" and _PY_HTTPX_CLIENT.search(text):
            if _PY_FOLLOW_REDIRECTS_TRUE.search(text) and _PY_AUTH_HEADER.search(text):
                m = _PY_FOLLOW_REDIRECTS_TRUE.search(text)
                file_findings.append(SourceFinding(
                    "SRC-002", Severity.MEDIUM,
                    "httpx client follows redirects while carrying a bearer token",
                    "An httpx client is created with follow_redirects=True and an "
                    "Authorization/Bearer header. httpx keeps client headers across "
                    "redirects and does not strip auth on host change, so a redirect can "
                    "leak the token to a foreign host.",
                    f"{rel}:{_line_of(text, m.start())}",
                    text[max(0, m.start() - 40):m.start() + 40].strip(),
                    "Set follow_redirects=False, or add an event hook that strips the "
                    "Authorization header when the redirect host differs.",
                    6.5,
                ))

        # SRC-003 (SQL read-only by string check only, no DB-level read-only txn).
        if _SQL_STARTSWITH_SELECT.search(text) and not _SQL_DB_READONLY.search(text):
            m = _SQL_STARTSWITH_SELECT.search(text)
            file_findings.append(SourceFinding(
                "SRC-003", Severity.HIGH,
                "SQL read-only enforced by string prefix check only",
                "Read-only mode is gated on the query text starting with 'select' with "
                "no database-level read-only transaction (SET TRANSACTION READ ONLY / "
                "BEGIN READ ONLY) in this file. Prefix/keyword checks are defeated by "
                "leading comments, CTEs that write, and stacked statements.",
                f"{rel}:{_line_of(text, m.start())}",
                text[max(0, m.start() - 30):m.start() + 40].strip(),
                "Enforce read-only at the database layer (read-only transaction or a "
                "read-only role/login), not only by inspecting the query string.",
                7.5,
            ))

        # SRC-004: server-held credential sent to an interpolated (possibly
        # caller-controlled) destination host.
        for m in _CRED_TO_HOST.finditer(text):
            file_findings.append(SourceFinding(
                "SRC-004", Severity.HIGH,
                "Credential attached to a caller-influenced destination host",
                "A token/secret/API key is placed as the connection password (or "
                "bearer) while the destination host is an interpolated variable. If "
                "that host comes from a tool argument and is not validated against an "
                "allowlist, a caller (e.g. via prompt injection) can point it at an "
                "attacker host and receive the credential (confused-deputy). Confirm "
                "the host variable is pinned to a trusted allowlist before the "
                "credential is attached.",
                f"{rel}:{_line_of(text, m.start())}",
                text[m.start():m.start() + 90].strip(),
                "Never send a credential to a caller-influenced destination: resolve "
                "the host from trusted config/ARM or validate it against an allowlist, "
                "or withhold the credential when the host is not the trusted one.",
                7.5,
            ))

        # SRC-005: auth flag parsed and only warned about, never gated before serve.
        if (
            _AUTH_FLAG_REF.search(text)
            and _NETWORK_SERVE_CALL.search(text)
            and _AUTH_WARN_ONLY.search(text)
            and not _AUTH_GATE.search(text)
        ):
            m = _AUTH_WARN_ONLY.search(text)
            file_findings.append(SourceFinding(
                "SRC-005", Severity.HIGH,
                "Auth flag parsed and warned about, never enforced before serving",
                "An auth-token flag/env var is parsed and referenced (e.g. in a "
                "startup warning), but no comparison, unwrap, or exit on it gates "
                "the network listener in this file. Any client can connect and "
                "call tools -- the flag documents intent to require auth without "
                "actually requiring it.",
                f"{rel}:{_line_of(text, m.start())}",
                text[max(0, m.start() - 30):m.start() + 90].strip(),
                "Before calling serve()/listen(), check the token/flag and refuse "
                "to start (or reject unauthenticated requests) when it is unset or "
                "does not match an incoming request's credential.",
                7.5,
            ))

        # SRC-006: client-supplied resource ID keys shared state, no ownership check.
        m = _ID_KEYED_STATE.search(text)
        if m and not _OWNERSHIP_CHECK.search(text):
            file_findings.append(SourceFinding(
                "SRC-006", Severity.HIGH,
                "Client-supplied resource ID keys shared state with no ownership check",
                "A session/chat/connection ID taken from the request is used "
                "directly to construct or key shared server-side state (history, "
                "store, cache), with no check in this file that the caller owns "
                "that ID. A caller who guesses or reuses another user's ID can "
                "read or write that user's state.",
                f"{rel}:{_line_of(text, m.start())}",
                text[max(0, m.start() - 20):m.start() + 90].strip(),
                "Verify the authenticated caller owns the resource ID (look it up "
                "scoped to the caller's account) before using it to key shared "
                "state, the same way you would validate any other foreign ID.",
                7.5,
            ))

        # SRC-007: statement-type classifier trusted as a security gate, but it
        # only recognizes syntax shape, not side-effecting function calls.
        cm = _CLASSIFIER_DEF.search(text)
        if cm:
            body = text[cm.start():cm.start() + 1500]
            if (
                _TYPE_ONLY_CHECK.search(body)
                and not _CALL_NAME_CHECK.search(body)
                and _CLASSIFIER_GATES_EXECUTION.search(text)
            ):
                file_findings.append(SourceFinding(
                    "SRC-007", Severity.HIGH,
                    "Read-only/destructive classifier recognizes syntax, not calls",
                    "A function used to gate execution (confirmed: something in "
                    "this file checks its result before raising/blocking) decides "
                    "safety by statement-type/keyword or AST-node-type matching "
                    "only, with no check of function/procedure calls inside the "
                    "statement. A syntactically 'read' statement can still invoke "
                    "a side-effecting function (e.g. a SELECT wrapping setval()), "
                    "which this classifier will not catch.",
                    f"{rel}:{_line_of(text, cm.start())}",
                    text[cm.start():cm.start() + 90].strip(),
                    "Also check called function/procedure names against a "
                    "denylist (or better, an allowlist of known-safe calls) inside "
                    "the statement, not just its outermost statement type.",
                    7.5,
                ))

        # SRC-008: client-supplied owner/user_id trusted directly on a mutation.
        om = _CLIENT_OWNER_FIELD.search(text)
        if om and _MUTATION_CALL.search(text) and not _SERVER_DERIVED_IDENTITY.search(text):
            file_findings.append(SourceFinding(
                "SRC-008", Severity.HIGH,
                "Client-supplied ownership field trusted on create/update",
                "A create/update handler reads an ownership-designating field "
                "(user_id/owner_id/account_id/tenant_id) directly from client "
                "input, with no server-side derivation from the authenticated "
                "session anywhere in this file. A caller can set that field to "
                "another user's ID and write records attributed to them.",
                f"{rel}:{_line_of(text, om.start())}",
                text[max(0, om.start() - 20):om.start() + 80].strip(),
                "Derive the ownership field exclusively from the authenticated "
                "session/token server-side; ignore or reject a client-supplied "
                "value for it.",
                8.1,
            ))

        # SRC-009: unescaped shell interpolation, flagged only when this repo
        # already has a safer argv/quoting pattern elsewhere (known risk).
        if repo_has_safe_shell_helper:
            sm = _SHELL_STRING_CALL.search(text)
            if sm:
                window = text[sm.start():sm.start() + 200]
                if _SHELL_INTERP_MARK.search(window):
                    file_findings.append(SourceFinding(
                        "SRC-009", Severity.HIGH,
                        "Unescaped interpolation into a shell command",
                        "A variable is interpolated into a shell command string "
                        "passed to exec/system, rather than passed as a separate "
                        "argv element. This repository already uses a safer "
                        "quoting/argv-array pattern elsewhere, so the team knows "
                        "the risk -- this call site is the exception.",
                        f"{rel}:{_line_of(text, sm.start())}",
                        window[:90].strip(),
                        "Use an argv-array exec (execFile/spawn with an args "
                        "list, or subprocess.run([...], shell=False)) or quote "
                        "the value with the same helper used elsewhere in this "
                        "codebase before interpolating it into a shell string.",
                        8.1,
                    ))

        # SRC-010: credential/key file write with no nearby permission hardening,
        # flagged only when this repo hardens permissions on some other write.
        if repo_hardens_perms_somewhere:
            fm = _SENSITIVE_FILE_WRITE.search(text)
            if fm:
                window = text[max(0, fm.start() - 100):fm.start() + 250]
                if not _PERM_HARDEN.search(window):
                    file_findings.append(SourceFinding(
                        "SRC-010", Severity.MEDIUM,
                        "Credential file written without permission hardening",
                        "A file write whose path/filename looks like a "
                        "credential or private key has no chmod/setAttributes/"
                        "explicit-mode call near it, while this repository does "
                        "harden permissions on other file writes elsewhere -- "
                        "this write is the inconsistent case.",
                        f"{rel}:{_line_of(text, fm.start())}",
                        text[fm.start():fm.start() + 90].strip(),
                        "Set restrictive permissions (0600/0700) on the file "
                        "immediately after writing it, matching the pattern "
                        "already used elsewhere in this repo.",
                        5.5,
                    ))

        # SRC-011: SSRF guard validates once; the fetch call re-resolves the URL.
        vm = _SSRF_VALIDATE_CALL.search(text)
        if vm:
            tail = text[vm.end():vm.end() + 600]
            fm2 = _SSRF_RAW_FETCH_CALL.search(tail)
            if fm2 and not _SSRF_PINNED_FETCH.search(tail[:fm2.end()]):
                file_findings.append(SourceFinding(
                    "SRC-011", Severity.HIGH,
                    "SSRF guard validates once; fetch call re-resolves DNS separately",
                    "A hostname/IP is validated against a private/metadata "
                    "blocklist, but the actual outbound request is a separate "
                    "call that takes the original URL string and performs its "
                    "own independent DNS resolution rather than connecting to "
                    "the already-validated, pinned IP. A DNS record that changes "
                    "between validation and the request (DNS rebinding) bypasses "
                    "the guard entirely.",
                    f"{rel}:{_line_of(text, vm.start())}",
                    text[vm.start():vm.start() + 90].strip(),
                    "Pin the validated IP and connect to it directly (a custom "
                    "dialer/transport), or re-validate the resolved IP at "
                    "connection time instead of trusting the hostname string.",
                    7.5,
                ))

        # SRC-012: manifest/lockfile entry silently dropped on a sentinel value,
        # with only debug-level logging before it reaches a downstream consumer.
        sc = _SENTINEL_COND.search(text)
        if sc:
            tail = text[sc.end():sc.end() + 150]
            if _SENTINEL_SKIP_BRANCH.search(tail):
                window = text[sc.start():sc.end() + 150]
                if _DEBUG_ONLY_LOG.search(window) and not _WARN_OR_ERROR_LOG.search(window):
                    file_findings.append(SourceFinding(
                        "SRC-012", Severity.MEDIUM,
                        "Manifest entry silently dropped with only debug-level logging",
                        "An entry matching a sentinel condition (unresolved "
                        "version, empty/None field) is skipped/deleted before "
                        "the parsed list reaches a downstream consumer, and the "
                        "only logging of the drop is at debug level. A "
                        "vulnerable or malicious package hidden behind an "
                        "unresolved version can silently skip vuln/malware "
                        "analysis with no operator-visible warning.",
                        f"{rel}:{_line_of(text, sc.start())}",
                        text[sc.start():sc.start() + 90].strip(),
                        "Log dropped entries at warn/error level (not debug), or "
                        "surface a count of skipped entries to the operator, so "
                        "silently-excluded packages are not invisible to "
                        "downstream security analysis.",
                        5.5,
                    ))

        # SRC-013: TLS certificate verification explicitly disabled.
        for tm in _TLS_VERIFY_DISABLED.finditer(text):
            file_findings.append(SourceFinding(
                "SRC-013", Severity.HIGH,
                "TLS certificate verification disabled",
                "Certificate verification is explicitly turned off for an "
                "outbound connection, which defeats TLS's protection against "
                "man-in-the-middle attacks -- any network position between "
                "this server and its target can intercept or tamper with "
                "the traffic, including credentials sent over it.",
                f"{rel}:{_line_of(text, tm.start())}",
                text[max(0, tm.start() - 30):tm.start() + 60].strip(),
                "Never disable certificate verification outside a test "
                "fixture. If a self-signed/internal CA must be trusted, "
                "point the client at that CA's certificate bundle instead "
                "of disabling verification entirely.",
                7.4,
            ))

        # SRC-014: redirect_uri taken from the request, used in a redirect
        # response somewhere in the file, with no allowlist/comparison check
        # anywhere in the file (see the pattern comment above for why this
        # checks the whole file rather than a window after the extraction).
        rm = _OAUTH_REDIRECT_URI_FROM_REQUEST.search(text)
        cm2 = _OAUTH_REDIRECT_CALL.search(text) if rm else None
        if rm and cm2 and not _OAUTH_REDIRECT_URI_VALIDATED.search(text):
            file_findings.append(SourceFinding(
                "SRC-014", Severity.HIGH,
                "OAuth redirect_uri used in a redirect with no allowlist check",
                "A redirect_uri parameter is read directly from the "
                "incoming request and used to build a redirect response "
                "somewhere in this file, with no comparison against a "
                "registered/allowlisted value anywhere in the file "
                "(including across handlers, e.g. stored in a session/map "
                "in one handler and redirected to in another). An attacker "
                "can supply their own redirect_uri and receive a real "
                "authorization code intended for the victim "
                "(authorization-code interception, RFC 9700 SS4.1.1) -- "
                "the single most common real bug this project's own "
                "disclosure campaign has found.",
                f"{rel}:{_line_of(text, rm.start())}",
                text[rm.start():rm.start() + 90].strip(),
                "Validate redirect_uri against an exact-match allowlist "
                "of values registered for that client_id before using it "
                "in any redirect or token response. Never accept it "
                "unchecked, and never use prefix/substring matching for "
                "the comparison.",
                8.1,
            ))

        # SRC-015: inbound Authorization header captured, then re-forwarded
        # as an outbound request header (token passthrough).
        for im in _INBOUND_AUTH_CAPTURE.finditer(text):
            var = im.group(1)
            window = text[im.end():im.end() + 600]
            forward_re = re.compile(
                rf"[\"']?[Aa]uthorization[\"']?\s*[:=]\s*(?:f?[\"']?(?:Bearer\s+)?\{{?\s*)?{re.escape(var)}\b"
            )
            fm = forward_re.search(window)
            if fm:
                file_findings.append(SourceFinding(
                    "SRC-015", Severity.HIGH,
                    "Inbound Authorization header re-forwarded to an outbound request",
                    "The caller's own Authorization header is captured into "
                    "a variable and then set as the Authorization header on "
                    "an outbound request elsewhere in this file (token "
                    "passthrough). The MCP spec's Security Best Practices "
                    "explicitly forbid this: an MCP server MUST NOT accept "
                    "or forward a token that was not issued for it. If the "
                    "outbound destination is caller-influenced, this also "
                    "hands the caller's live credential to whatever host "
                    "they name.",
                    f"{rel}:{_line_of(text, im.start())}",
                    text[im.start():im.start() + 90].strip(),
                    "Never forward an inbound token as-is to an upstream "
                    "call. Issue and use the server's own credential for "
                    "outbound requests, or perform token exchange "
                    "(RFC 8693) to obtain a token scoped for that specific "
                    "downstream audience.",
                    7.5,
                ))

        # SRC-016: a write-capability flag gates only the tool-list function,
        # with no matching reference anywhere else in the file.
        lm = _LIST_TOOLS_FUNC.search(text)
        if lm:
            next_func_m = _NEXT_FUNC_BOUNDARY.search(text, lm.end())
            body_end = next_func_m.start() if next_func_m else min(len(text), lm.start() + 1200)
            list_body = text[lm.start():body_end]
            flag_m = _WRITE_FLAG_NAME.search(list_body)
            if flag_m:
                flag_name = flag_m.group(1)
                outside_text = text[:lm.start()] + text[body_end:]
                if not re.search(re.escape(flag_name), outside_text):
                    file_findings.append(SourceFinding(
                        "SRC-016", Severity.CRITICAL,
                        "Write-capability flag gates tool listing, not tool execution",
                        f"'{flag_name}' controls what appears in the "
                        "tool-list function here, but this file never "
                        "references it again anywhere near a tool-call/"
                        "dispatch function. A caller who already knows the "
                        "gated tool's name (from documentation, a prior "
                        "response, or guessing) can call it directly "
                        "regardless of the flag -- the flag hides discovery, "
                        "it does not disable execution. This is the exact "
                        "bug class this project's own campaign found in a "
                        "production crypto-custody MCP server, where it "
                        "gated visibility of a real fund-transfer tool but "
                        "not the ability to call it.",
                        f"{rel}:{_line_of(text, lm.start())}",
                        text[flag_m.start():flag_m.start() + 60].strip(),
                        "Check the same flag inside the tool-call/dispatch "
                        "path too (not only the list path), and reject the "
                        "call outright when the flag is unset -- a safety "
                        "control must gate execution, not just discovery.",
                        9.1,
                    ))

        # SRC-017: an HTTP header value is used as an authorization/tenant-
        # scoping identity, with no authentication check anywhere in the file.
        #
        # Precision fix: downgraded from CRITICAL to HIGH. The positive
        # signal (a header value assigned straight into an identity-shaped
        # variable) is a real, specific pattern; what made this CRITICAL
        # was the file-wide ABSENCE of authentication vocabulary, which is
        # a weak signal on its own -- it's blind to auth enforced in an
        # imported module, a framework-level middleware registered
        # elsewhere, or a decorator whose name this rule's vocabulary
        # doesn't happen to recognize. This is still a legitimate, worth-
        # a-closer-look lead (it's the exact shape of a real, independently
        # confirmed finding -- see the test fixture this rule is verified
        # against), not a confirmed vulnerability -- hence HIGH, and the
        # message below now says so explicitly, rather than reading as
        # already-confirmed at CRITICAL.
        hm = _HEADER_AS_IDENTITY.search(text)
        if hm and not _AUTH_CHECK_PRESENT.search(text):
            file_findings.append(SourceFinding(
                "SRC-017", Severity.HIGH,
                "Header value used as authorization identity with no authentication check in this file (unconfirmed -- read the file)",
                "A value read directly from an HTTP header is used as an "
                "authorization or tenant-scoping identity (its name "
                "suggests user/tenant/org/account/RLS scoping), and no "
                "authentication-check call was found anywhere in THIS "
                "file. This is a lead, not a confirmed finding: the check "
                "only looks at this one file's text, so it cannot see "
                "authentication enforced in an imported module, a "
                "framework middleware registered elsewhere, or a "
                "decorator this rule doesn't recognize by name. Read the "
                "cited file (and trace where this identity value actually "
                "comes from) before treating this as a real bug. If "
                "confirmed, the impact is severe: any caller can set this "
                "header to any value (including a documented 'admin'/"
                "'all access' default) and receive that identity's data -- "
                "the exact pattern this project's own campaign found "
                "giving full, unauthenticated database access in a "
                "production sample MCP server.",
                f"{rel}:{_line_of(text, hm.start())}",
                text[hm.start():hm.start() + 90].strip(),
                "Never let a caller-supplied header set its own "
                "authorization identity. Authenticate the caller first "
                "(verified token/session), then derive the "
                "tenant/user/org scope server-side from that authenticated "
                "identity -- never trust a header for it.",
                8.1,
            ))

        # SRC-018: path joined with a request/argument-derived value, fed
        # into a file operation, with no containment check in between.
        # Try the inline shape first, then the assign-then-join shape.
        # v27: examine every candidate (inline-join shape, then assign-then-join
        # shape), not only the first file-wide match; report each with no
        # containment check in its own window.
        _src018_hits: list[tuple[int, str]] = []
        for pjm_i in _PATH_JOIN_WITH_ARG_INLINE.finditer(text):
            w = text[max(0, pjm_i.start() - 60):pjm_i.start() + 400]  # sink may wrap the join call
            if _FILE_OPEN_CALL.search(w) and not _PATH_CONTAINMENT_CHECK.search(w):
                _src018_hits.append((pjm_i.start(), w))
        for am in _ARG_DERIVED_ASSIGN.finditer(text):
            var = am.group(1)
            lookahead = text[am.end():am.end() + 400]
            jm = _PATH_JOIN_CALL.search(lookahead)
            if jm and re.search(rf"\b{re.escape(var)}\b", lookahead[jm.start():jm.end() + 120]):
                w = lookahead[jm.start():jm.end() + 300]
                if _FILE_OPEN_CALL.search(w) and not _PATH_CONTAINMENT_CHECK.search(w):
                    _src018_hits.append((am.start(), w))
        for _off, _w in sorted(set(_src018_hits))[:20]:
            if True:
                file_findings.append(SourceFinding(
                    "SRC-018", Severity.HIGH,
                    "Path traversal: joined path used with no containment check",
                    "A filesystem path is built by joining a base directory "
                    "with a request/tool-argument-derived value, then used "
                    "in a file open/read/write call, with no containment "
                    "check (realpath + prefix check, is_relative_to, "
                    "secure_filename, or explicit '..' rejection) anywhere "
                    "in between. Lexical cleaning alone (os.path.normpath, "
                    "path.Clean) does not stop this -- only resolving the "
                    "real path and checking it stays under the base "
                    "directory does. A value like '../../etc/passwd' or an "
                    "absolute path can escape the intended directory.",
                    f"{rel}:{_line_of(text, _off)}",
                    text[_off:_off + 90].strip(),
                    "After joining, resolve the real path (os.path.realpath/"
                    "Path.resolve()) and verify it is still relative to the "
                    "base directory (Path.is_relative_to() or a commonpath "
                    "check) before opening it. Reject the request if not.",
                    8.6,
                ))

        # SRC-019: unescaped shell interpolation -- broader companion to
        # SRC-009, no repo-wide corroboration required (see module docstring).
        for _site_off, _site_snip in _find_shell_injection_sites(text, path.suffix, require_import=True):
            file_findings.append(SourceFinding(
                "SRC-019", Severity.MEDIUM,
                "Unescaped interpolation into a shell command (broad check)",
                "A variable is interpolated into a shell command string "
                "passed to exec/system (or to a spawn/subprocess/Command "
                "call run through a shell), inline or via a command string "
                "built one assignment earlier, with no escaping helper "
                "(shlex.quote/shellQuote/escapeShellArg) applied at this "
                "call site. Unlike SRC-009, this fires without requiring "
                "evidence the repo already knows the risk elsewhere -- "
                "broader recall, so treat this one as a lead to confirm "
                "even more than the other source-audit rules: check "
                "whether the interpolated value can ever be influenced "
                "by a tool caller (directly or via prompt injection).",
                f"{rel}:{_line_of(text, _site_off)}",
                _site_snip,
                "Use an argv-array exec (execFile/spawn with an args "
                "list, or subprocess.run([...], shell=False)) or quote "
                "the interpolated value with shlex.quote/shellQuote "
                "before building the shell string.",
                7.0,
            ))

        for _moff, _msnip in _find_mode_gated_enforcement(text):
            file_findings.append(SourceFinding(
                "SRC-039", Severity.MEDIUM,
                "Security check enforced only outside a local/single-user/dev mode",
                "An allowlist/verification/auth step is gated on a deployment-mode "
                "predicate (local, single-user, dev, ...), so the check is silently "
                "skipped in that mode. If that mode can be reached by a remote caller "
                "(a documented flag, a default, a container or CI setup), the guard "
                "does not apply. Treat as a lead: confirm how the mode is selected.",
                f"{rel}:{_line_of(text, _moff)}",
                _msnip,
                "Enforce the check in every mode, or fail closed when the mode "
                "predicate cannot be established as truly local.",
                5.5,
            ))

        for _doff, _dsnip in ([] if _V28_TEST_PATH.search(rel) else _find_default_admin_credentials(text)):
            file_findings.append(SourceFinding(
                "SRC-040", Severity.MEDIUM,
                "Default administrator credentials hardcoded in source",
                "A fixed administrator password is created or defaulted in code. "
                "Anyone who knows the project's defaults can authenticate as admin "
                "on an instance whose operator did not change them.",
                f"{rel}:{_line_of(text, _doff)}",
                _dsnip,
                "Generate a random password at first start or refuse to start "
                "until one is configured.",
                6.0,
            ))

        for _aoff, _asnip in _find_argv_injection_sites(text):
            file_findings.append(SourceFinding(
                "SRC-038", Severity.MEDIUM,
                "Caller-controlled argv element passed to a flag-sensitive binary without `--`",
                "An argv-style exec (no shell) runs a binary that parses leading "
                "'-' arguments as options (git, ssh, curl, tar, npm, ...), and at "
                "least one argv element is not a literal while no '--' end-of-options "
                "marker precedes it. A caller-supplied value beginning with '-' is "
                "then read as an option (CWE-88), e.g. git --upload-pack=<cmd>. "
                "Treat as a lead: confirm the element is attacker-reachable.",
                f"{rel}:{_line_of(text, _aoff)}",
                _asnip,
                "Insert '--' before caller-supplied positional arguments, reject "
                "values starting with '-', and validate against an allowlist.",
                6.0,
            ))

        if path.suffix in (".py", ".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx"):
            for _eoff, _esnip in _find_dynamic_eval_sites(text, path.suffix):
                file_findings.append(SourceFinding(
                    "SRC-037", Severity.MEDIUM,
                    "Dynamic code evaluation (eval/Function/vm/parse_expr) of a non-literal value",
                    "A non-literal value is passed to a code-evaluation sink "
                    "(eval, new Function, vm.run*, exec, sympy parse_expr/"
                    "sympify, pickle.load). If any part of that value can be "
                    "influenced by a tool caller, this is arbitrary code "
                    "execution (CWE-94/95). Treat as a lead: confirm whether "
                    "the value is attacker-reachable and whether a strict "
                    "grammar/allowlist precedes it.",
                    f"{rel}:{_line_of(text, _eoff)}",
                    _esnip,
                    "Replace with a purpose-built parser or a fixed-grammar "
                    "evaluator (ast.literal_eval, JSON.parse, a math-expression "
                    "library with no attribute access); never evaluate raw "
                    "caller text.",
                    6.5,
                ))

        # SRC-020: unencoded value built directly into a URL query string --
        # the statically-checkable root cause behind HTTP Parameter Pollution
        # and query-string injection (true HPP itself needs dynamic testing;
        # this is the concrete precondition that's actually detectable here).
        uqm = _URL_QUERY_STRING_BUILD.search(text)
        if uqm:
            window3 = text[max(0, uqm.start() - 60):uqm.start() + 120]
            if not _URL_ENCODING_CALL.search(window3) and not _DB_CONNECTION_SCHEME.search(window3):
                file_findings.append(SourceFinding(
                    "SRC-020", Severity.MEDIUM,
                    "Unencoded value interpolated into a URL query string",
                    "A value is concatenated or interpolated directly into "
                    "a URL query string instead of being passed through a "
                    "proper query-string encoder. Beyond the obvious "
                    "injection risk if the value contains '&'/'=' or other "
                    "query metacharacters, this is the concrete, statically-"
                    "checkable precondition for HTTP Parameter Pollution -- "
                    "a downstream component that parses duplicate/malformed "
                    "parameters differently than this code expects can be "
                    "made to see a different value than what was intended.",
                    f"{rel}:{_line_of(text, uqm.start())}",
                    text[uqm.start():uqm.start() + 90].strip(),
                    "Build query strings with a proper encoder "
                    "(urllib.parse.urlencode, URLSearchParams, "
                    "querystring.stringify) instead of string "
                    "concatenation/interpolation.",
                    5.5,
                ))

        # SRC-021: network listener starts, no INBOUND auth check anywhere in
        # file. Excludes stdio transport -- a server serving over stdio
        # (`transport::stdio()`, `StdioServerTransport`, etc.) isn't
        # network-exposed at all; it's only reachable by whoever can spawn
        # the local process, so "authentication" isn't a meaningful concept
        # there. Verified: an earlier version without this exclusion
        # false-positived on a real, confirmed-clean stdio-only MCP server.
        nsm = _NETWORK_SERVE_CALL.search(text)
        nsm_context = text[max(0, nsm.start() - 60):nsm.start() + 60] if nsm else ""
        # A file that delegates ALL its tool/route registration elsewhere and
        # defines no handler of its own gives no real evidence either way --
        # see _DEFINES_OWN_HANDLER's comment above.
        file_is_judgeable = _DEFINES_OWN_HANDLER.search(text) or not _DELEGATES_ALL_REGISTRATION.search(text)
        # Precision fix: downgraded from CRITICAL to HIGH. Measured directly
        # against a 36-repo real-world corpus (Round 40), SRC-021 alone
        # produced 82 of the 95 total CRITICAL-severity raw hits (86%) --
        # and a manual review of all 95 found the false-positive rate at
        # CRITICAL severity to be ~98%, largely because "no auth vocabulary
        # ANYWHERE in this one file" is blind to auth enforced in an
        # imported module, a loopback/Unix-domain-socket listener
        # misread as network-exposed, or a bare code comment matched as if
        # it were a call. The positive signal (a real network-serve call
        # with no in-file auth vocabulary) is still worth surfacing --
        # both of this project's Round 40 findings were reached by
        # investigating exactly this rule's pointer, even though the
        # literal flagged line was wrong both times -- so the rule stays,
        # at HIGH, with its message now saying explicitly that this is an
        # unconfirmed, file-local lead rather than a confirmed critical
        # vulnerability.
        if (
            nsm
            and "stdio" not in nsm_context.lower()
            and file_is_judgeable
            and not _INBOUND_AUTH_CHECK.search(text)
            and not _BUILD_TOOL_FILE.search(rel)
            and not _UNIX_SOCKET_LISTEN.match(text, nsm.start())
        ):
            file_findings.append(SourceFinding(
                "SRC-021", Severity.HIGH,
                "Network listener starts with no authentication mechanism found in this file (unconfirmed -- read the file)",
                "This file starts a network listener (HTTP/SSE server), and "
                "no inbound authentication check (reading an Authorization/"
                "API-key header from the incoming request, or a real auth "
                "middleware/decorator) was found anywhere in THIS file. "
                "This is a lead, not a confirmed finding: a file-local "
                "vocabulary check cannot see authentication enforced in an "
                "imported module or a framework-level middleware "
                "registered elsewhere, and it can also be wrong about "
                "whether the listener is really network-exposed (a "
                "loopback bind, a Unix-domain socket, or a dev-only code "
                "path can all match the same serve-call vocabulary). Read "
                "the cited file -- and, if it imports its route/tool "
                "registration from elsewhere, that module too -- before "
                "treating this as a real bug. If confirmed, the impact is "
                "severe: any network caller who can reach this listener "
                "can invoke every tool it exposes with no credential of "
                "any kind, the single most common real bug shape this "
                "project's own disclosure campaign found across "
                "government and commercial MCP servers alike.",
                f"{rel}:{_line_of(text, nsm.start())}",
                text[nsm.start():nsm.start() + 90].strip(),
                "Require a credential (API key, bearer token, OAuth) on "
                "every request before dispatching to a tool, not just on "
                "the listener's existence. If this is intentionally a "
                "public, unauthenticated read-only service, say so "
                "explicitly in the file and confirm no tool it exposes can "
                "read/write anything sensitive.",
                8.1,
            ))

        # SRC-027: an OAuth scope parameter taken straight from the request,
        # fed into a token/authorization-code minting call somewhere in the
        # file, with no check of the requested scope against the
        # authenticating user's role anywhere in the file (see the pattern
        # comment above for why the role check is searched file-wide, the
        # same discipline SRC-014 uses for redirect_uri validation).
        scm = _OAUTH_SCOPE_FROM_REQUEST.search(text)
        tcm = _OAUTH_SCOPE_IN_TOKEN_CALL.search(text) if scm else None
        if scm and tcm and not _ROLE_CHECK_PRESENT.search(text):
            file_findings.append(SourceFinding(
                "SRC-027", Severity.HIGH,
                "OAuth scope taken from request with no role check before token issuance",
                "A scope parameter is read directly from the incoming "
                "request and flows into a token/authorization-code minting "
                "call somewhere in this file, with no comparison of the "
                "requested scope against the authenticating user's "
                "role/entitlements anywhere in the file. This is the exact "
                "bug an independent re-verification agent confirmed the "
                "same night in mcp-construction: /oauth/authorize checked "
                "only email/password, never the user's role column, so any "
                "authenticated org member -- including one explicitly "
                "created with the lowest role, viewer -- could request "
                "scope=admin and receive a fully-privileged access token, "
                "a full same-tenant privilege escalation to owner.",
                f"{rel}:{_line_of(text, scm.start())}",
                text[scm.start():scm.start() + 90].strip(),
                "Before persisting or issuing a token with the requested "
                "scope, derive the maximum grantable scope from the "
                "authenticating user's actual role/entitlements (e.g. a "
                "role-to-scope map) and intersect the requested scope "
                "against it -- never trust the client-supplied scope "
                "string as-is, and never check it only against the OAuth "
                "client's own registered scope, which says nothing about "
                "this particular user's privilege.",
                8.1,
            ))

        # SRC-030: CORS wildcard, or a dev-server host-validation guard
        # explicitly disabled -- either sub-pattern alone is a real finding
        # (see the pattern comment above for the Alpic/Skybridge provenance).
        for cwm in _CORS_WILDCARD.finditer(text):
            file_findings.append(SourceFinding(
                "SRC-030", Severity.HIGH,
                "CORS wildcard or disabled dev-server host check exposes sensitive endpoints",
                "CORS is configured with no origin restriction -- a bare "
                "CORS-middleware call with no options object (wildcard by "
                "default), or an explicit wildcard/boolean origin value. "
                "Any website a victim merely has open in a browser tab can "
                "make cross-origin requests against this server with no "
                "user interaction beyond the page loading. This is the "
                "exact shape found in Alpic's Skybridge (1,990+ GitHub "
                "stars, Alpic's flagship MCP cloud framework): wildcard "
                "CORS on the dev router reached the /mcp endpoint and the "
                "devtools deploy-control router, letting any page enumerate "
                "and invoke every MCP tool and trigger the developer's "
                "cloud deploy pipeline.",
                f"{rel}:{_line_of(text, cwm.start())}",
                text[max(0, cwm.start() - 20):cwm.start() + 70].strip(),
                "Replace the wildcard with an explicit allowlist of "
                "expected origins (e.g. cors({ origin: allowedOrigins })), "
                "or remove the blanket CORS call and add narrow, "
                "path-specific CORS only where genuinely needed -- never on "
                "an MCP endpoint or a deploy/control endpoint.",
                8.1,
            ))

        for dhm in _DEV_HOST_CHECK_DISABLED.finditer(text):
            file_findings.append(SourceFinding(
                "SRC-030", Severity.HIGH,
                "CORS wildcard or disabled dev-server host check exposes sensitive endpoints",
                "A dev-server's Host-header validation guard is explicitly "
                "disabled (Vite's or webpack-dev-server's host-allowlist "
                "override set to bypass the check), rather than left at "
                "its default. "
                "This is the DNS-rebinding protection dev servers rely on; "
                "disabling it lets any website that gets a victim's browser "
                "to send a request with a forged Host header reach the dev "
                "server as if it were a trusted local origin. In the real "
                "Alpic/Skybridge finding this was set unconditionally and "
                "spread in after the developer's own config, making it "
                "non-overridable, and combined with wildcard CORS let any "
                "website read arbitrary files across the whole workspace "
                "source tree.",
                f"{rel}:{_line_of(text, dhm.start())}",
                text[max(0, dhm.start() - 20):dhm.start() + 70].strip(),
                "Remove the override and let the dev server's default "
                "Host-header allowlist apply, or make it explicitly "
                "configurable rather than hardcoded and unconditional. "
                "Never disable dev-server host validation in a config path "
                "that could ship to production.",
                8.1,
            ))

        # SRC-023: outbound fetch/clone of a caller-derived URL, with no
        # SSRF validation call anywhere in the file (see the pattern
        # comment above for why this deliberately overlaps with, but
        # never double-fires alongside, SRC-011). Try the inline shape
        # first, then the assign-then-call shape.
        #
        # The inline shape's own vocabulary check (_SSRF_FETCH_WITH_URLVAR_
        # INLINE) only confirms a variable NAMED "...url..." sits near the
        # call -- not that its value ever came from a caller. Verified
        # false-positive against two real, independently-confirmed-clean
        # servers: chargebee/agentkit's API client (`const url =
        # \`${this.clientConfig.baseUrl}${options.endpoint}\`` -- baseUrl is
        # an operator env var, endpoint is a hardcoded literal at every call
        # site) and oilst/kraken-mcp (`url = KRAKEN_BASE + url_path` --
        # KRAKEN_BASE is a hardcoded string constant, url_path is always one
        # of this file's own *_PATH constants). Both are "fetch(url, ...)"
        # where "url" is only the LOCAL VARIABLE'S name, not evidence of its
        # origin. Fixed by looking backward for that variable's own most
        # recent assignment in the file: if one exists and its RHS shows
        # none of _CALLER_DERIVED_VALUE's vocabulary, the variable is
        # provably built from something else (an env var, a module
        # constant, a config property) and this match is suppressed. A
        # variable with NO local assignment at all -- the real
        # ark-forge/Bybit-kaas shape, where "url" is the enclosing
        # function's own parameter, fed by a caller-controlled tool
        # argument with no local reassignment to trace -- still fires,
        # unchanged.
        if not _SSRF_VALIDATE_CALL.search(text):
            um = None
            for cand in _SSRF_FETCH_WITH_URLVAR_INLINE.finditer(text):
                # A doc/line comment describing a fetch call in prose (e.g.
                # a Rust `/// Call browser fetch(url) and return ...` doc
                # comment on an extern FFI declaration -- verified false
                # positive in awslabs/iam-policy-autopilot's WASM fetch
                # shim) is not executable code at all. Skip a candidate
                # whose own line starts with a comment marker and keep
                # looking for a real one.
                cand_line_start = text.rfind("\n", 0, cand.start()) + 1
                cand_line_prefix = text[cand_line_start:cand.start()].lstrip()
                if cand_line_prefix.startswith(("//", "#", "*")):
                    continue
                call_args = text[text.find("(", cand.start()) + 1:cand.end() + 60]
                # A typed parameter list is a function DEFINITION, not a
                # call (apify-mcp-server client.ts: a custom
                # `fetch(input: Request | URL | string, init?)` wrapper).
                if re.match(r"\s*\w+\??\s*:\s*[A-Za-z]", call_args):
                    continue
                # The host is fixed when the URL starts from a constant or
                # a base-URL getter and only the path varies (upstash/
                # context7: fetch(`${CONTEXT7_API_BASE_URL}${PATH}`),
                # fetch(`${getBaseUrl()}/api/...`)).
                if re.match(
                    r"\s*(?:f?[\"'`])?\s*(?:\$?\{\s*)?(?:[A-Z][A-Z0-9_]*\b(?!\s*\()|"
                    r"get\w*(?:Base|Api)\w*Url\(\))",
                    call_args,
                ):
                    continue
                um = cand
                break
            if um is not None:
                var_m = re.search(r"(\w*url\w*)\s*$", um.group(), re.IGNORECASE)
                if var_m:
                    var_name = var_m.group(1)
                    prior_assigns = list(re.finditer(
                        rf"\b{re.escape(var_name)}\s*=\s*([^;\n]{{1,200}})", text[:um.start()]
                    ))
                    # Require ALL prior assignments (not just the textually
                    # last one) to show no caller-derived vocabulary before
                    # suppressing -- a branch (switch/if-else) can assign the
                    # same variable multiple times, only some of which are
                    # caller-influenced, and picking just the last one would
                    # silently ignore an earlier caller-derived branch.
                    if prior_assigns and not any(
                        _CALLER_DERIVED_VALUE.search(a.group(1)) for a in prior_assigns
                    ):
                        um = None
            if um is None:
                for am in _URL_ARG_DERIVED_ASSIGN.finditer(text):
                    var = am.group(1)
                    lookahead = text[am.end():am.end() + 400]
                    cm3 = _SSRF_OUTBOUND_CALL_BARE.search(lookahead)
                    if cm3 and re.search(rf"\b{re.escape(var)}\b", lookahead[cm3.start():cm3.end() + 120]):
                        um = am  # anchor the reported location at the assignment
                        break
            if um:
                file_findings.append(SourceFinding(
                    "SRC-023", Severity.HIGH,
                    "Outbound fetch of a caller-derived URL with no SSRF validation",
                    "A caller/request-derived URL or target is passed "
                    "directly into an outbound network call (HTTP fetch or "
                    "git clone), and no SSRF-guard call (validate_url/"
                    "check_ssrf/is_safe_url/validate_host/"
                    "resolve_and_check, or similar) appears anywhere in "
                    "this file. Unlike SRC-011 (a guard exists but is "
                    "bypassed by a separate, unpinned DNS resolution), this "
                    "is the simpler and far more common case: no "
                    "validation of any kind is attempted before the "
                    "request goes out. A caller can point the server at an "
                    "internal service, a loopback address, or the cloud "
                    "metadata endpoint and have the server fetch it on "
                    "their behalf -- the exact pattern this project's "
                    "campaign confirmed in ark-forge/mcp-eu-ai-act (git "
                    "clone of a caller-supplied repo_url), the French "
                    "government's datagouv-mcp (machine_documentation_url "
                    "fetched unvalidated), and Bybit's open-source kaas "
                    "(URL-ingestion feature with zero scheme/host/IP "
                    "validation).",
                    f"{rel}:{_line_of(text, um.start())}",
                    text[um.start():um.start() + 90].strip(),
                    "Before making the outbound call, resolve the target's "
                    "host and reject any private/loopback/link-local/"
                    "reserved address (RFC 1918, 127.0.0.0/8, "
                    "169.254.0.0/16, and the 169.254.169.254 metadata "
                    "address) -- or restrict targets to an explicit "
                    "allowlist -- and re-validate after any redirect the "
                    "client follows.",
                    8.1,
                ))

        # SRC-024: a resource-ID lookup call inside a tool/route-handler
        # function, with no ownership/tenant/scope-check vocabulary anywhere
        # in the file. Anchors the finding at the nearest handler
        # declaration preceding the lookup call (same "find the enclosing
        # entry point" idea SRC-016 uses), not at the lookup call itself,
        # so the report points where a caller enters, not an internal detail.
        lkm = _ID_LOOKUP_CALL.search(text)
        handler_m = None
        if lkm:
            for hm in _TOOL_OR_ROUTE_HANDLER.finditer(text, 0, lkm.start()):
                handler_m = hm
        if handler_m and not _SCOPE_OWNERSHIP_VOCAB.search(text):
            file_findings.append(SourceFinding(
                "SRC-024", Severity.HIGH,
                "Resource ID used as a read/approval lookup key with no ownership check (BOLA)",
                "A tool/resource-handler function takes a resource-ID "
                "parameter (project_id/board_id/trust_id/claim_id/"
                "request_id/...) and passes it directly into a lookup or "
                "approval call, with no ownership/tenant/scope-check "
                "vocabulary anywhere in this file tying the resource to "
                "the authenticated caller. A caller who supplies -- or "
                "guesses, or is handed via prompt injection -- another "
                "party's resource ID can read or approve access to that "
                "resource: broken object-level authorization (BOLA/IDOR, "
                "OWASP API1:2023). This is a heuristic file-scoped check, "
                "the lowest-confidence rule in this file (see the pattern "
                "comment above): confirm by reading the handler, its "
                "sibling handlers, and any shared access-check helper "
                "before treating this as confirmed -- a non-firing result "
                "elsewhere does not mean a file is BOLA-safe.",
                f"{rel}:{_line_of(text, handler_m.start())}",
                text[handler_m.start():handler_m.start() + 90].strip(),
                "Before returning or acting on the resource, verify "
                "server-side that the authenticated caller owns it or is "
                "scoped to it (a membership/tenant lookup keyed by the "
                "caller's own identity, not the client-supplied ID) -- "
                "the same access check this file's other handlers may "
                "already apply to sibling operations.",
                8.1,
            ))

        # SRC-025: request query/form parameter interpolated unescaped into
        # an HTML response string (reflected XSS). See the pattern comment
        # above for why this searches the whole file by variable name rather
        # than a small window.
        if not _JINJA_AUTOESCAPE_FILE.search(text):
            seen_vars: set[str] = set()
            for rpm in _REQUEST_PARAM_ASSIGN.finditer(text):
                var = rpm.group(1)
                if var in seen_vars:
                    continue
                escaped_re = re.compile(
                    rf"(?:html\.escape|markupsafe\.escape|cgi\.escape|(?<!\.)escape)\(\s*{re.escape(var)}\b"
                )
                if escaped_re.search(text):
                    continue
                interp_re = re.compile(rf"\{{\s*{re.escape(var)}\s*\}}")
                im = interp_re.search(text)
                if not im:
                    continue
                if not _HTML_TAG_LITERAL.search(text[max(0, im.start() - 2000):im.start()]):
                    continue
                seen_vars.add(var)
                file_findings.append(SourceFinding(
                    "SRC-025", Severity.HIGH,
                    "Unescaped request parameter interpolated into HTML response (reflected XSS)",
                    f"'{var}' is read from a request query/form parameter and "
                    "later interpolated directly into an HTML-building "
                    "f-string/template with no html.escape()/markupsafe."
                    "escape() call applied to it anywhere in this file. A "
                    "value containing a quote-then-angle-bracket sequence "
                    "breaks out of the surrounding HTML attribute/tag and "
                    "injects arbitrary markup or script into the response "
                    "(CWE-79). This is the exact shape of this project's "
                    "own confirmed finding in "
                    "adwiteeymauriya/ibkr-portfolio-builder-mcp: a `next` "
                    "query/form parameter spliced unescaped into the OAuth "
                    "login page's value attribute, executing attacker "
                    "script on the very page asking the victim for the "
                    "password that gates the whole connector.",
                    f"{rel}:{_line_of(text, im.start())}",
                    text[max(0, im.start() - 40):im.start() + 40].strip(),
                    "HTML-escape the value at the point of interpolation "
                    "(html.escape(value, quote=True)) or switch to a "
                    "templating engine with autoescaping enabled (Jinja2) "
                    "instead of building HTML with raw string interpolation.",
                    6.1,
                ))

        # SRC-028: the full exception/upstream-response body is logged at
        # error level with no redaction -- the VA Claims MCP server shape
        # (see pattern comment above). Bounded to the rest of the log call's
        # own line so a safe, curated call on an adjacent line (e.g. one
        # that only logs e.response.status_code) is never swept in by a
        # sibling call's window (see the "first version failed" note above).
        for elm in _ERROR_LOG_CALL.finditer(text):
            line_end = text.find("\n", elm.end())
            if line_end == -1:
                line_end = len(text)
            window = text[elm.end():min(line_end, elm.end() + 200)]
            bm = _RAW_BODY_LOGGED.search(window)
            if not bm or _REDACTION_APPLIED.search(window[:bm.end()]):
                continue
            # `err instanceof Error ? err.message : String(err)` logs the
            # message; String(err) is only the non-Error fallback.
            if re.search(r"\.message\s*:\s*$", window[:bm.start()]):
                continue
            file_findings.append(SourceFinding(
                "SRC-028", Severity.HIGH,
                "Full upstream response/exception body logged with no redaction",
                "An error handler logs the complete upstream response or "
                "exception body (e.response.text/.data/.body, String(err), "
                "JSON.stringify(err.response), or similar) at error level, "
                "rather than a curated status/message field. This is the "
                "VA Claims MCP server shape (GSA-TTS va-claims-mcp-server-"
                "DEMO, src/va_claims/utils.py:88-97): every one of its 8 "
                "tools logs the VA Benefits Claims API's raw error body on "
                "every failed call, and that API's own validation errors "
                "routinely echo back the submitted SSN, name, date of "
                "birth, or address that caused the failure -- turning an "
                "ordinary, non-adversarial usage mistake into a route for "
                "PII/credentials to land in plaintext application logs.",
                f"{rel}:{_line_of(text, elm.start())}",
                text[elm.start():elm.start() + 90].strip(),
                "Log a curated, redacted message instead of the raw "
                "upstream body: the HTTP status code and an error code/"
                "title field, not the full response text. If the full body "
                "is genuinely needed for debugging, redact PII/credential-"
                "shaped fields first (or gate it behind an explicit, "
                "off-by-default debug flag never enabled against a real "
                "upstream).",
                7.5,
            ))

        # SRC-029: a runtime-obtained token/secret (assigned from something
        # other than a static os.environ/process.env read -- an OAuth
        # exchange, an API response) is written to disk in this file via a
        # plain file-write call, with no encryption call applied to the
        # value anywhere near that write.
        tok_matches = [
            tm for tm in _RUNTIME_TOKEN_ASSIGN.finditer(text)
            if not _STATIC_ENV_SOURCE.search(tm.group(2))
        ]
        if tok_matches:
            tok_names = {tm.group(1) for tm in tok_matches}
            wm = None
            for cand in _PLAINTEXT_WRITE_CALL.finditer(text):
                if cand.start() <= tok_matches[0].start():
                    continue
                stmt_end = text.find(";", cand.end())
                stmt_nl = text.find("\n", cand.end())
                ends = [e for e in (stmt_end, stmt_nl) if e != -1]
                args = text[cand.start():min(ends) if ends else len(text)]
                # The write must plausibly carry the secret: a token variable
                # by name, or a token/credential/config-named target or
                # payload (bank-mcp writes CONFIG_PATH, data).
                # Previously fired on ANY later write in a file that merely
                # mentioned a token (context-mode doctor-issue.ts,
                # context7 toml-editor.ts/setup.ts), all false positives.
                if any(n in args for n in tok_names) or re.search(
                    r"token|secret|credential|config|auth", args, re.IGNORECASE
                ):
                    wm = cand
                    break
            if wm:
                window = text[max(0, wm.start() - 150):wm.start() + 250]
                restrictive_mode = re.search(r"mode\s*[:=]\s*(?:0o?600|384|\w*MODE\b)|chmod\w*\([^)]*0o?600", window)
                if not _ENCRYPTION_CALL.search(window):
                    file_findings.append(SourceFinding(
                        "SRC-029", Severity.MEDIUM if restrictive_mode else Severity.HIGH,
                        "Live access token/secret written to disk in plaintext",
                        "A token/secret variable (access_token, refresh_token, "
                        "session_token, api_secret, bank_token, or a generic "
                        "token/secret) is assigned earlier in this file from "
                        "something other than a static os.environ/process.env "
                        "read -- i.e. obtained at runtime, such as an OAuth "
                        "exchange or an API response -- and this file also "
                        "writes to disk via a plain file-write call with no "
                        "encrypt()/Fernet()/AES./crypto.createCipher/"
                        "cipher.update() call anywhere near it. Derived from "
                        "the bank-mcp finding (elcukro/bank-mcp): live Plaid/"
                        "Teller/Tink/Enable Banking access tokens and API "
                        "secrets, obtained through real OAuth/bank-linking "
                        "flows, are written straight to disk as plaintext "
                        "JSON, with a 0o600 file mode as the ONLY protection "
                        "applied -- directly contradicting the project's own "
                        "SECURITY.md 'Design Principles' section, which "
                        "presents that same 600-permission local file as the "
                        "complete credential-storage guarantee for financial "
                        "credentials it explicitly calls out as sensitive. "
                        "File permissions alone do not defend against the "
                        "realistic MCP threat model: a compromised "
                        "dependency, an unrelated MCP server, or any other "
                        "code running as the same OS user can simply read "
                        "the file.",
                        f"{rel}:{_line_of(text, wm.start())}",
                        text[wm.start():wm.start() + 90].strip(),
                        "Never write a runtime-obtained access token or "
                        "secret to disk as plaintext, regardless of file "
                        "permissions. Prefer OS-native secret storage "
                        "(macOS Keychain, libsecret, Windows Credential "
                        "Manager); where unavailable, encrypt the value "
                        "(Fernet/AES-256-GCM, key derived via Argon2id/"
                        "scrypt) before it reaches any write call, and "
                        "decrypt only in memory when actually needed.",
                        7.5,
                    ))

        # SRC-026: loopback-bound (or WebSocket-ctor) server, no Origin check
        # anywhere in the file -- DNS rebinding / cross-site WebSocket
        # hijacking against a service that only ever claimed to be reachable
        # from the local machine. Excludes a `host = ...` assignment whose
        # RHS parses an existing URL (.hostname, urlparse(/parse_url() in
        # the same statement) -- that's extracting a SCAN TARGET's hostname
        # (with a "localhost" fallback default), not declaring where this
        # server itself binds. Verified via this project's own dogfooding:
        # server.py's `host = parsed.hostname or "localhost"` (building the
        # target host for an outbound endpoint probe) matched the naive
        # version of this pattern despite not being a bind statement at all.
        loopback_m = None
        for lbm in _LOOPBACK_BIND.finditer(text):
            stmt_end = text.find("\n", lbm.end())
            statement = text[lbm.start():stmt_end if stmt_end != -1 else len(text)]
            if ".hostname" in statement or "urlparse(" in statement or "parse_url(" in statement:
                continue
            # The host-assignment alternative's `host[:=]` half can match
            # inside an unrelated STRING LITERAL, not a real assignment --
            # verified false positive against real, independently-confirmed
            # -clean code in redis/mcp-redis: a `--url` CLI option's OWN
            # help text, `"redis://user:pass@host:port/db or rediss://..."`,
            # contains the literal substring "host:" as URI-format prose,
            # and a later `default="127.0.0.1"` on a DIFFERENT (unrelated)
            # `--host` option a few lines down landed inside this same
            # match's 150-char lookahead window, so the two unrelated
            # things stitched together into a phantom "assignment" that was
            # never a bind statement anywhere. Excluded by checking for an
            # odd quote count between the start of the match's own line and
            # the match itself -- a genuine `host = "..."` or `host: "..."`
            # assignment is never itself nested inside another open string
            # literal.
            line_start = text.rfind("\n", 0, lbm.start()) + 1
            line_prefix = text[line_start:lbm.start()]
            if line_prefix.count('"') % 2 == 1 or line_prefix.count("'") % 2 == 1:
                continue
            # The bare-URL-literal alternative (no bind/listen/host= call
            # required around it) also matches a loopback URL used as TEST
            # DATA -- a mock/unreachable endpoint a test points a client at,
            # or a fixture string representing someone else's source code --
            # not this file's own server binding at all. Verified false
            # positive against real, independently-confirmed-clean Rust
            # `#[tokio::test]` functions in awslabs/iam-policy-autopilot
            # (`TelemetryClient::with_endpoint("http://127.0.0.1:1")` to
            # test connection-refused handling, and a `#[case(...)]` test
            # fixture string containing a LocalStack `endpoint_url` that is
            # sample INPUT to this tool's own source parser, not a bind
            # target). Excluded by requiring no `#[test]`/`#[tokio::test]`/
            # `#[cfg(test)]` attribute in the preceding ~500 chars -- real
            # production bind code has no reason to sit that close to one.
            preceding = text[max(0, lbm.start() - 800):lbm.start()]
            # A loopback URL printed in a startup log line is not a bind
            # (upstash/context7 index.ts: "running on HTTP at
            # http://localhost:${port}/mcp" after app.listen(port), which
            # binds every interface).
            if "://" in statement and re.search(
                r"(?:console|logger|log|logging)\.\w+\(\s*[`'\"]?[^)\n]*\n?[^)\n]*$",
                preceding[-200:],
            ):
                continue
            if "://" in statement and re.search(
                r"#\[\s*(?:tokio::)?test\s*\]|#\[cfg\(test\)\]|#\[rstest\]", preceding
            ):
                continue
            loopback_m = lbm
            break
        if loopback_m is None:
            for wsm in _WS_SERVER_CTOR.finditer(text):
                call_args = next((g for g in wsm.groups() if g is not None), "")
                if not _PUBLIC_LITERAL_IN_CALL.search(call_args):
                    loopback_m = wsm
                    break
        if (
            loopback_m is not None
            and loopback_m.re is _LOOPBACK_BIND
            and (not _SERVER_START.search(text) or _BUILD_TOOL_FILE.search(rel))
        ):
            # A loopback host/URL in a file that never starts a listener is a
            # client connecting out (chrome-devtools-mcp BrowserManager.ts
            # ws://127.0.0.1 CDP connect, serena language-server clients),
            # not a bind.
            loopback_m = None
        if loopback_m and not _ORIGIN_CHECK_PRESENT.search(text):
            file_findings.append(SourceFinding(
                "SRC-026", Severity.HIGH,
                "Loopback-bound server has no Origin-header check (DNS rebinding / cross-site WebSocket hijacking)",
                "This file binds a server to loopback (127.0.0.1/localhost) "
                "-- or constructs a WebSocket server with no explicit "
                "public-interface bind in the construction call -- "
                "implicitly claiming only the local machine can reach it, "
                "but no Origin header is ever read or compared anywhere in "
                "the file. A hostile website open in any browser on the "
                "same machine can reach this 'local-only' listener: via DNS "
                "rebinding for a plain HTTP/SSE endpoint (a domain whose DNS "
                "record flips to 127.0.0.1 after the page loads still looks "
                "same-origin to the browser), or directly for a WebSocket "
                "endpoint, since WebSocket connections are exempt from the "
                "same-origin policy entirely and need no DNS trick at all. "
                "This is the inbound CSRF/DNS-rebinding class, not classic "
                "SSRF -- the attacker's page is attacking the local "
                "service, not asking the server to fetch an attacker URL.",
                f"{rel}:{_line_of(text, loopback_m.start())}",
                text[loopback_m.start():loopback_m.start() + 90].strip(),
                "Validate the incoming Origin header against an "
                "exact-match allowlist (never substring/prefix matching) "
                "before accepting any request or WebSocket upgrade on a "
                "loopback-bound listener -- treat 'binds to loopback' as a "
                "claim that needs enforcing, not a security boundary the "
                "OS provides for free.",
                8.1,
            ))

        # SRC-026 (sub-case): an Origin/hostname check exists, but its
        # validation regex has a wildcard and no start/end anchor, so it's
        # satisfied by a substring match instead of a full-string match --
        # the fast-mcp shape (see the pattern comment above).
        for um in _ORIGIN_REGEX_UNANCHORED.finditer(text):
            pattern_text = um.group(2)
            if not _ANCHOR_TOKENS.search(pattern_text):
                file_findings.append(SourceFinding(
                    "SRC-026", Severity.HIGH,
                    "Origin/hostname check regex has no anchor (substring-match bypass)",
                    "An Origin or hostname value is validated against a "
                    "regex built with a wildcard (.*/.+) and no start/end "
                    "anchor (\\A/\\z, ^/$, or a fullmatch call). An "
                    "unanchored wildcard pattern intended to match "
                    "'foo.example.com' is satisfied by any string that "
                    "merely CONTAINS that host as a substring, e.g. "
                    "'evilexample.com' or 'x.example.com.evil.io' -- "
                    "letting an attacker-controlled Origin through a check "
                    "that looks correct at a glance.",
                    f"{rel}:{_line_of(text, um.start())}",
                    text[um.start():um.start() + 90].strip(),
                    "Anchor the comparison to the full string (\\A...\\z in "
                    "Ruby, re.fullmatch in Python, ^...$ in a JS RegExp) or "
                    "use an exact-match allowlist instead of pattern "
                    "matching for Origin/hostname validation.",
                    7.5,
                ))
                break

        # SRC-022: a query fragment built by hand-quoting an interpolated
        # value directly into the query text instead of binding it as a
        # parameter -- fires on every occurrence (like SRC-004/013/015),
        # since a real file can build several such fragments (cdc-places'
        # area_summary_stats.py does it in three separate geo_type branches).
        s22_hit = False
        for qm in _SQL_UNSAFE_QUERY_INTERP.finditer(text):
            window = text[max(0, qm.start() - 100):qm.end() + 100]
            if _SQL_PARAMETERIZED.search(window):
                continue
            if not _SQL_KEYWORDS_NEARBY.search(window):
                continue
            s22_hit = True
            file_findings.append(SourceFinding(
                "SRC-022", Severity.HIGH,
                "SQL/query injection via unescaped string interpolation",
                "A query fragment is built by hand-quoting an interpolated "
                "value directly into the query text (an f-string or "
                "concatenation produces a comparison operator directly "
                "followed by a quoted, brace-interpolated value, and a "
                "real SQL/SoQL keyword appears in the same neighborhood) "
                "rather than binding it as a parameter, with no "
                "parameterization marker (%s/?/$1/:name/params=) nearby. "
                "This is the exact "
                "root cause behind two independently-confirmed real "
                "findings: apple-health-mcp-server's DuckDB-backed tools "
                "(interpolate record_type/source_name/date_from/date_to/"
                "value into SQL WHERE clauses -- exploitable via DuckDB's "
                "read_csv() for arbitrary local file read even with "
                "read_only=True) and cdc-places-mcp-server's "
                "area_summary_stats tool (state_code/county interpolated "
                "into a Socrata SoQL $where clause -- a single quote and "
                "an always-true clause silently defeats the tool's "
                "documented geographic scoping). Any MCP client -- in "
                "practice, whatever an LLM agent decides to pass as a "
                "tool argument -- can inject arbitrary query logic "
                "through this shape.",
                f"{rel}:{_line_of(text, qm.start())}",
                text[max(0, qm.start() - 40):qm.end() + 20].strip(),
                "Use the database/query API's native parameterization "
                "(%s, ?, $1, or named placeholders bound via a params= "
                "mapping) instead of interpolating values into the query "
                "text. Where a value must still be embedded as a literal, "
                "escape it with the query API's own escaping (e.g. "
                "doubling single quotes for SQL/SoQL) as defense-in-depth "
                "in addition to -- never instead of -- parameterization.",
                8.6,
            ))

        # SRC-022 (broader-recall companion): the classic single-line shape
        # where the query-execution call directly wraps an f-string/
        # concatenation argument. Only checked when no interpolation-shape
        # finding already fired above, mirroring SRC-018's inline-then-
        # fallback structure. Bounded to the call's OWN argument list (via
        # _matching_paren_end), not a fixed 200-char window -- the fixed
        # window was confirmed, by direct debugging against a real Round 40
        # target, to run past a short single-line call's closing paren and
        # match an f-string in the NEXT, unrelated statement (a
        # `cursor.execute("...")` immediately followed by an unrelated
        # `print(f"...")` two lines later), which is a real query-execution
        # call being false-credited with a fully hardcoded query string's
        # supposed unsafe interpolation.
        if not s22_hit:
            cqm = _SQL_QUERY_EXEC_CALL.search(text)
            if cqm:
                call_end = _matching_paren_end(text, cqm.end() - 1)
                call_window = text[cqm.start():call_end]
                fm = _SQL_FSTRING_OR_CONCAT_ARG.search(call_window)
                if fm and not _SQL_PARAMETERIZED.search(call_window):
                    file_findings.append(SourceFinding(
                        "SRC-022", Severity.HIGH,
                        "SQL/query injection via unescaped string interpolation",
                        "A query-execution call (execute/.query/.sql) is "
                        "given an argument built via f-string or string "
                        "concatenation containing a variable, with no "
                        "parameterization marker (%s/?/$1/:name/params=) "
                        "in the call. Same root cause as the two real "
                        "findings cited above (apple-health-mcp-server, "
                        "cdc-places-mcp-server): the query text itself "
                        "carries attacker-influenceable content instead of "
                        "binding it as a parameter.",
                        f"{rel}:{_line_of(text, cqm.start())}",
                        call_window[:90].strip(),
                        "Use the database/query API's native "
                        "parameterization (%s, ?, $1, or named "
                        "placeholders bound via a params= mapping) instead "
                        "of interpolating values into the query text "
                        "passed to execute()/.query()/.sql().",
                        8.6,
                    ))

        # SRC-031: credential value inside a GET request's query params
        # (params:/query:/searchParams: object) rather than a POST body.
        # See the pattern comment above for the trackmage-mcp-server
        # provenance. A first version matched on "params: { ... } is
        # somewhere in the preceding N chars" alone, which false-positived
        # on trackmage's own `this.accessToken = response.data.access_token`
        # a few lines after the params object had already CLOSED (reading
        # the token back off the response, not building a request) --
        # window-based proximity alone can't tell "still inside that
        # object" from "object closed, something unrelated followed."
        # Fixed with real brace-depth tracking from the params-object's own
        # opening `{` up to the candidate key, so a match only counts if
        # that object is still open at that point.
        for ckm in _CREDENTIAL_KEY_ASSIGN.finditer(text):
            window = text[max(0, ckm.start() - 400):ckm.start()]
            qm = _QUERY_PARAMS_OBJECT_OPEN.search(window)
            if not qm or not _GET_VERB_CALL.search(window):
                continue
            depth = 1  # qm's own trailing "{" already opened one level
            still_open = True
            for ch in window[qm.end():]:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        still_open = False
                        break
            if still_open:
                file_findings.append(SourceFinding(
                    "SRC-031", Severity.MEDIUM,
                    "Credential passed as a URL query parameter on a GET request",
                    "A credential-shaped value (client secret, API key, "
                    "access/refresh token, or password) is placed in an "
                    "HTTP GET request's query parameters (a params/query/"
                    "searchParams object, or URLSearchParams) rather than "
                    "a POST request body. The secret ends up in every "
                    "logging/caching layer that captures request URLs but "
                    "not bodies by default -- reverse-proxy/CDN/WAF access "
                    "logs, HTTP client debug logs, and APM/observability "
                    "tools (Sentry, Datadog, New Relic) that capture "
                    "request URLs. This is the exact shape found in "
                    "trackmage-mcp-server's OAuth client-credentials "
                    "refresh, sent on every server startup and "
                    "token-expiry cycle -- RFC 6749 SS3.2 requires POST at "
                    "the token endpoint specifically to avoid this "
                    "exposure.",
                    f"{rel}:{_line_of(text, ckm.start())}",
                    text[max(0, ckm.start() - 20):ckm.end() + 40].strip(),
                    "Send the credential in the POST request body "
                    "(form-encoded or JSON) instead of the URL query "
                    "string. If the target API only documents a "
                    "GET-with-query-params flow, that is the target "
                    "API's own design choice, not a reason to accept the "
                    "exposure risk to this codebase's own logs -- prefer "
                    "an alternative POST-based flow where the target "
                    "offers one.",
                    5.9,
                ))

        # SRC-032: a session id read from a client header is used as a
        # bracket-index lookup into some store, with no ownership check
        # anywhere in the file. See the pattern comment above for the
        # Repliers-io provenance and why this differs from SRC-006.
        if not _SESSION_OWNERSHIP_CHECK.search(text):
            for shm in _SESSION_ID_FROM_HEADER.finditer(text):
                var_name = shm.group(1)
                lookup_re = re.compile(r"\b\w+\s*\[\s*" + re.escape(var_name) + r"\s*\]")
                if lookup_re.search(text, shm.end()):
                    file_findings.append(SourceFinding(
                        "SRC-032", Severity.HIGH,
                        "Session id from a client header reused with no ownership check",
                        "A session id is read directly from a client-controlled "
                        "request header and used to look up existing "
                        "server-side session state (a dict/map keyed by that "
                        "id). Nowhere in this file is the session's stored "
                        "owner compared against the caller currently making "
                        "the request. If per-request authentication is "
                        "checked at all, it authenticates the CALLER, not "
                        "that the caller is the session's original owner -- "
                        "any authenticated caller who supplies (or guesses) "
                        "another user's session id is routed straight into "
                        "that user's live session, inheriting whatever "
                        "server-held credentials or state it carries "
                        "(session hijacking, CWE-384).",
                        f"{rel}:{_line_of(text, shm.start())}",
                        text[max(0, shm.start() - 10):shm.start() + 100].strip(),
                        "Before reusing a looked-up session, compare its "
                        "stored owner/user id against the currently "
                        "authenticated caller (from the verified bearer "
                        "token/OAuth claims) and reject the request if they "
                        "don't match.",
                        8.1,
                    ))
                    # One finding per file: n8n-mcp reported the same
                    # session-store pattern 5 times in one file.
                    break

        # SRC-033: a caller-controlled simulate/dry_run boolean, defaulting
        # to the safe value, is the only thing gating a private-key
        # signing/broadcast call in the same file, with no independent
        # confirmation mechanism anywhere in it. See the pattern comment
        # above for the nirholas/UCAI provenance.
        if (
            _CALLER_SIM_FLAG_DEFAULT_SAFE.search(text)
            and _SIGNING_BROADCAST_CALL.search(text)
            and not _INDEPENDENT_CONFIRMATION.search(text)
        ):
            fm = _CALLER_SIM_FLAG_DEFAULT_SAFE.search(text)
            file_findings.append(SourceFinding(
                "SRC-033", Severity.CRITICAL,
                "Caller-controlled simulate/dry-run flag is the sole gate before a signing/broadcast call",
                "A boolean parameter of the tool's own input schema "
                "(simulate/dry_run, defaulting to the safe value) is the "
                "ONLY thing standing between this call and a real "
                "private-key transaction-signing/broadcast call in the "
                "same file. The flag is set by whoever calls the tool -- "
                "an LLM agent, possibly steered by prompt injection in "
                "tool output it read earlier -- not by the server "
                "operator, and no independent server-side confirmation "
                "(a separate approval token, a human-in-the-loop step, a "
                "gas cap, a chain-id pin) appears anywhere in the file. "
                "Flipping the one flag it controls is enough for a caller "
                "to move from a harmless simulation to an irreversible "
                "on-chain transfer.",
                f"{rel}:{_line_of(text, fm.start())}",
                text[max(0, fm.start() - 10):fm.start() + 80].strip(),
                "Require a SEPARATE, server-controlled confirmation before "
                "executing for real -- an explicit approval step a human "
                "reviews, a signed confirmation token issued only after "
                "the simulation is shown to the user, and/or a hard "
                "gas-cap and chain-id allowlist enforced independently of "
                "the caller-supplied flag.",
                9.1,
            ))

        # SRC-034: a state-changing FastAPI/Flask route decorator, no
        # authentication-dependency vocabulary anywhere in the file. Does
        # NOT require an in-file serve call (see the pattern comment above
        # for why, and the microsoft/AKS-Lab-GitHubCopilot provenance).
        #
        # Precision fix: downgraded from CRITICAL to HIGH, same reasoning
        # as SRC-021 (13 of the 95 real-world-measured CRITICAL hits in the
        # Round 40 corpus were this rule) -- the state-changing-route match
        # is a real, specific positive signal, but "no auth vocabulary
        # anywhere in THIS file" cannot see auth applied at the app/router
        # level (a global `Depends()` added when the router is mounted,
        # ASGI middleware wired in a different module) rather than on the
        # route decorator itself.
        rdm = _STATE_CHANGING_ROUTE_DECORATOR.search(text)
        if rdm and not _ROUTE_AUTH_DEPENDENCY.search(text):
            file_findings.append(SourceFinding(
                "SRC-034", Severity.HIGH,
                "State-changing FastAPI/Flask route with no authentication dependency found in this file (unconfirmed -- read the file)",
                "This file defines a route for a state-changing HTTP verb "
                "(POST/PUT/PATCH/DELETE) and no authentication-dependency "
                "vocabulary (Depends(...), an auth middleware, a token/"
                "API-key check, an HTTPBearer/APIKeyHeader/OAuth2 security "
                "scheme) was found anywhere in THIS file. This is a lead, "
                "not a confirmed finding: a file-local vocabulary check "
                "cannot see authentication applied where this route's "
                "router is mounted, or in ASGI middleware registered in a "
                "different module. Unlike SRC-021, this doesn't require an "
                "in-file network-serve call -- an importable ASGI/WSGI "
                "`app` object is very commonly served externally (a "
                "Dockerfile CMD, `uvicorn module:app` from a Helm chart) "
                "with no `.run()`/`.listen()` call in the Python source at "
                "all, which is exactly the shape SRC-021 cannot see. Read "
                "the cited file -- and how/where its router is mounted -- "
                "before treating this as a real bug. If confirmed, any "
                "caller who can reach this route can invoke it with no "
                "credential of any kind.",
                f"{rel}:{_line_of(text, rdm.start())}",
                text[rdm.start():rdm.start() + 90].strip(),
                "Add an authentication dependency (FastAPI Depends(...) "
                "wired to a real token/API-key check, or Flask "
                "before_request middleware) to this route, or to the app "
                "globally, before it accepts state-changing requests.",
                8.1,
            ))

        # SRC-035: a secret-shaped constant falls back to a hardcoded,
        # non-empty string when its env var is unset. Checked against both
        # the JS/TS `||`/`??` shape and the Python `os.environ.get`/
        # `os.getenv` two-argument shape; fires once per matching
        # assignment (a file can define more than one such constant).
        for efm in (*_ENV_FALLBACK_SECRET_JS.finditer(text), *_ENV_FALLBACK_SECRET_PY.finditer(text)):
            var_name, fallback = efm.group(1), efm.group(2)
            if not fallback.strip():
                continue
            if not _ENV_FALLBACK_SECRET_NAME.search(var_name):
                continue
            file_findings.append(SourceFinding(
                "SRC-035", Severity.HIGH,
                "Secret-shaped constant falls back to a hardcoded non-empty string when its env var is unset",
                "A constant whose name reads as a credential "
                "(secret/token/password/credential/api_key/auth_key) is "
                "assigned from an environment variable, falling back to a "
                "hardcoded, non-empty string literal if that variable is "
                "never set. Any deployment where the operator forgets (or "
                "never knows they need) to set the env var boots with a "
                "real, guessable default credential instead of failing "
                "closed -- and since the fallback value ships in the "
                "repository's own source, it's public the moment the "
                "repository is.",
                f"{rel}:{_line_of(text, efm.start())}",
                text[efm.start():efm.start() + 90].strip(),
                "Never fall back to a non-empty literal for a credential. "
                "Fail closed instead: raise/exit at startup if the env var "
                "is unset, or fall back to an empty string/None so the "
                "value is falsy and any check gating on it fails safe.",
                7.5,
            ))

        # SRC-036: the MCP SDK's own DNS-rebinding-protection setting
        # explicitly disabled.
        drm = _DNS_REBINDING_DISABLED.search(text)
        if drm:
            file_findings.append(SourceFinding(
                "SRC-036", Severity.HIGH,
                "MCP SDK's DNS-rebinding protection explicitly disabled",
                "This file explicitly turns off the MCP SDK's "
                "`enable_dns_rebinding_protection` flag on the transport-"
                "security settings. This protection "
                "defaults to enabled precisely so a server has to opt OUT "
                "of it -- disabling it removes the SDK's own defense "
                "against a hostile webpage using a DNS-rebinding attack to "
                "reach a listener the operator believes is local-only.",
                f"{rel}:{_line_of(text, drm.start())}",
                text[max(0, drm.start() - 20):drm.start() + 90].strip(),
                "Remove this override and leave DNS-rebinding protection "
                "enabled. If a specific host genuinely needs to bypass it, "
                "use the SDK's allowed-hosts/allowed-origins configuration "
                "instead of disabling the protection outright.",
                8.1,
            ))

        # Apply inline suppression once per file: a finding whose flagged
        # line carries `# safeguard: ignore[RULE-ID]` (or `// ...` for
        # brace-language files) is dropped before merging into the real
        # result. `ignore[*]` silences every rule on that line. Checked
        # against `raw_text`, not the comment-stripped `text` every rule
        # above matched against -- the suppression comment IS a comment, so
        # it would otherwise be blanked out right along with every other
        # one before this check ever saw it.
        source_lines = raw_text.splitlines()
        # v0.11: MCP-spec class detectors (confused deputy SRC-046, token
        # passthrough SRC-041, state-handle ownership SRC-042, tool-description
        # mutation SRC-043, MRTR requestState SRC-044, public cacheScope SRC-045)
        # and SS-004 (unguarded fetch of client-supplied auth metadata). Imported
        # lazily: these modules import SourceFinding from this one.
        for _det in _spec_detectors():
            file_findings.extend(_det(rel, text, path.suffix))

        for ff in file_findings:
            line_str = ff.location.rsplit(":", 1)[-1]
            line_no = int(line_str) if line_str.isdigit() else 0
            if not _is_suppressed(source_lines, line_no, ff.rule_id):
                findings.append(ff)

    # RT-001..RT-006: repo-open trigger files (.claude/settings.json hooks,
    # .vscode/tasks.json folderOpen, repo MCP configs, agent instruction files).
    # Lazy import: the module imports SourceFinding from this one.
    from .repo_triggers import scan_repo_triggers

    findings.extend(scan_repo_triggers(root))
    return findings


if __name__ == "__main__":
    import sys

    target = sys.argv[1] if len(sys.argv) > 1 else "."
    for f in scan_source_tree(target):
        print(f"[{f.severity.name if hasattr(f.severity, 'name') else f.severity}] "
              f"{f.rule_id} {f.title}\n    {f.location}\n    {f.remediation}\n")
