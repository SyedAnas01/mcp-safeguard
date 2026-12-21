"""Install-time check: what is this AI client about to launch?

Finds the MCP servers configured in Claude Code, Claude Desktop, Cursor,
VS Code, Windsurf, Gemini CLI and Codex, works out which package each one
runs (npx/bunx/pnpm dlx -> npm, uvx/pipx -> PyPI, docker run -> image),
and checks it:

  CHK-001  version is in OSV.dev as malicious (OpenSSF malicious-packages)
  CHK-002  version has published vulnerabilities in OSV.dev
  CHK-003  package does not exist on its registry (typo, or a name
           someone can register later)
  CHK-004  name is one edit away from a popular MCP package
  CHK-005  same name as a popular package, different publisher scope
  CHK-006  package first published less than 14 days ago
  CHK-007  npm package runs install scripts
  CHK-008  version not pinned: every launch runs whatever is latest
  CHK-009  launch command downloads and runs a remote script
  CHK-010  docker run with --privileged, host root mount or host network
  CHK-011  remote server over plain http to a non-local host
  CHK-012  matches an indicator you passed with --ioc
  CRED-*   plaintext secrets in args/env (the existing credential rules)

Network lookups (OSV, npm, PyPI) fail quietly: a lookup that cannot run
produces no finding, never a false alarm. --offline skips them.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# Popular MCP packages, used only for the look-alike checks (CHK-004/005).
POPULAR: dict[str, list[str]] = {
    "npm": [
        "@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/server-github",
        "@modelcontextprotocol/server-memory", "@modelcontextprotocol/server-everything",
        "@modelcontextprotocol/server-sequential-thinking",
        "@modelcontextprotocol/server-puppeteer", "@modelcontextprotocol/server-brave-search",
        "@modelcontextprotocol/server-slack", "@modelcontextprotocol/server-postgres",
        "@modelcontextprotocol/server-gdrive", "@modelcontextprotocol/server-google-maps",
        "@modelcontextprotocol/server-redis", "@modelcontextprotocol/inspector",
        "@playwright/mcp", "chrome-devtools-mcp", "mcp-remote", "@upstash/context7-mcp",
        "@notionhq/notion-mcp-server", "@supabase/mcp-server-supabase", "firecrawl-mcp",
        "@browserbasehq/mcp-server-browserbase", "@stripe/mcp", "@sentry/mcp-server",
        "figma-developer-mcp", "@21st-dev/magic", "@wonderwhy-er/desktop-commander",
        "tavily-mcp", "exa-mcp-server", "@heroku/mcp-server", "@azure/mcp",
        "@cloudflare/mcp-server-cloudflare", "mongodb-mcp-server", "@linear/mcp",
        "@shopify/dev-mcp", "@vercel/mcp", "task-master-ai",
    ],
    "PyPI": [
        "mcp-server-fetch", "mcp-server-git", "mcp-server-time", "mcp-server-sqlite",
        "mcp-proxy", "mcp", "fastmcp", "mcp-atlassian", "markitdown-mcp", "blender-mcp",
        "awslabs.aws-documentation-mcp-server", "awslabs.core-mcp-server",
        "mcp-server-qdrant", "serena-agent", "mcp-safeguard", "zen-mcp-server",
    ],
}

_NPM_LAUNCHERS = {"npx", "bunx", "pnpx"}
_PY_LAUNCHERS = {"uvx"}
_SHELLS = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "pwsh"}
_DOCKER_VALUE_FLAGS = {
    "-e", "--env", "-v", "--volume", "--name", "--network", "--net", "-p", "--publish",
    "--env-file", "--mount", "-w", "--workdir", "--entrypoint", "-u", "--user",
    "-l", "--label", "--platform", "--pull", "-h", "--hostname", "--add-host",
    "--cap-add", "--cap-drop", "--memory", "-m", "--cpus",
}


@dataclass
class Server:
    name: str
    source: str
    command: str = ""
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str = ""

    def display(self) -> str:
        if self.url:
            return self.url
        return " ".join([self.command, *self.args]).strip()

    def fingerprint(self) -> str:
        blob = json.dumps([self.command, self.args, sorted(self.env), self.url])
        return hashlib.sha256(blob.encode()).hexdigest()[:16]


@dataclass
class Package:
    ecosystem: str  # "npm" | "PyPI" | "docker"
    name: str
    version: str | None  # None = unpinned / latest


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    detail: str
    server: str
    source: str


# --------------------------------------------------------------- discovery

def _read_json(path: Path) -> Any:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    try:
        return json.loads(text)
    except ValueError:
        # VS Code files allow comments and trailing commas.
        text = re.sub(r"(?m)^\s*//.*$", "", text)
        text = re.sub(r",(\s*[}\]])", r"\1", text)
        try:
            return json.loads(text)
        except ValueError:
            return None


def _entries_to_servers(entries: Any, source: str) -> list[Server]:
    out: list[Server] = []
    if not isinstance(entries, dict):
        return out
    for name, e in entries.items():
        if not isinstance(e, dict):
            continue
        args = e.get("args") or []
        env = e.get("env") or {}
        out.append(Server(
            name=str(name), source=source,
            command=str(e.get("command") or ""),
            args=[str(a) for a in args] if isinstance(args, list) else [],
            env={str(k): str(v) for k, v in env.items()} if isinstance(env, dict) else {},
            url=str(e.get("url") or e.get("serverUrl") or e.get("httpUrl") or ""),
        ))
    return out


def servers_from_config(data: Any, source: str) -> list[Server]:
    """Servers from one parsed config object (any client's format)."""
    if not isinstance(data, dict):
        return []
    found = _entries_to_servers(data.get("mcpServers"), source)
    found += _entries_to_servers(data.get("servers"), source)  # VS Code
    found += _entries_to_servers(data.get("mcp_servers"), source)  # Codex (toml)
    mcp = data.get("mcp")
    if isinstance(mcp, dict):  # VS Code settings.json "mcp": {"servers": {}}
        found += _entries_to_servers(mcp.get("servers"), source)
    return found


def discover(cwd: Path | None = None, home: Path | None = None) -> list[Server]:
    cwd = cwd or Path.cwd()
    home = home or Path.home()
    appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    servers: list[Server] = []

    cc = _read_json(home / ".claude.json")
    if isinstance(cc, dict):
        servers += _entries_to_servers(cc.get("mcpServers"), "Claude Code (user)")
        for proj, pdata in (cc.get("projects") or {}).items():
            if isinstance(pdata, dict):
                servers += _entries_to_servers(
                    pdata.get("mcpServers"), f"Claude Code (local: {proj})")

    files = [
        (cwd / ".mcp.json", "Claude Code (project)"),
        (home / "Library/Application Support/Claude/claude_desktop_config.json", "Claude Desktop"),
        (home / ".config/Claude/claude_desktop_config.json", "Claude Desktop"),
        (appdata / "Claude/claude_desktop_config.json", "Claude Desktop"),
        (home / ".cursor/mcp.json", "Cursor (user)"),
        (cwd / ".cursor/mcp.json", "Cursor (project)"),
        (cwd / ".vscode/mcp.json", "VS Code (project)"),
        (home / "Library/Application Support/Code/User/mcp.json", "VS Code (user)"),
        (home / ".config/Code/User/mcp.json", "VS Code (user)"),
        (appdata / "Code/User/mcp.json", "VS Code (user)"),
        (home / ".codeium/windsurf/mcp_config.json", "Windsurf"),
        (home / ".gemini/settings.json", "Gemini CLI"),
    ]
    seen: set[Path] = set()
    for path, label in files:
        rp = path.resolve() if path.exists() else path
        if rp in seen or not path.is_file():
            continue
        seen.add(rp)
        servers += servers_from_config(_read_json(path), label)

    codex = home / ".codex/config.toml"
    if codex.is_file():
        try:
            import tomllib
            servers += servers_from_config(tomllib.loads(codex.read_text()), "Codex")
        except Exception:  # noqa: BLE001 - malformed toml is not our finding
            pass
    return servers


# --------------------------------------------------------------- resolution

def _split_npm_spec(spec: str) -> tuple[str, str | None]:
    if spec.startswith("@"):
        at = spec.find("@", 1)
    else:
        at = spec.find("@")
    if at <= 0:
        return spec, None
    name, ver = spec[:at], spec[at + 1:]
    if not ver or ver in ("latest", "next") or not re.match(r"^\d", ver):
        return name, None  # tags and ranges are not pinned
    return name, ver


def _split_py_spec(spec: str) -> tuple[str, str | None]:
    spec = re.sub(r"\[.*?\]", "", spec)
    m = re.match(r"^([A-Za-z0-9._-]+)\s*(?:==|@)\s*([0-9][^\s,;]*)$", spec)
    if m:
        return m.group(1), m.group(2)
    m = re.match(r"^([A-Za-z0-9._-]+)", spec)
    return (m.group(1) if m else spec), None


def resolve(server: Server) -> list[Package]:
    """Packages a server entry launches. Empty for local paths and remotes."""
    if server.url:
        return []
    cmd = Path(server.command).name.lower()
    args = list(server.args)
    if cmd.endswith(".exe"):
        cmd = cmd[:-4]
    # npm exec / pnpm dlx / yarn dlx / bun x
    if cmd in ("npm",) and args[:1] in (["exec"], ["x"]):
        cmd, args = "npx", args[1:]
    elif cmd in ("pnpm", "yarn") and args[:1] == ["dlx"]:
        cmd, args = "npx", args[1:]
    elif cmd == "bun" and args[:1] == ["x"]:
        cmd, args = "npx", args[1:]
    elif cmd == "uv" and args[:2] == ["tool", "run"]:
        cmd, args = "uvx", args[2:]
    elif cmd == "pipx" and args[:1] == ["run"]:
        cmd, args = "uvx", args[1:]

    if cmd in _NPM_LAUNCHERS:
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-p", "--package") and i + 1 < len(args):
                return [Package("npm", *_split_npm_spec(args[i + 1]))]
            if a.startswith("--package="):
                return [Package("npm", *_split_npm_spec(a.split("=", 1)[1]))]
            if a == "--":
                i += 1
                continue
            if a.startswith("-"):
                i += 1
                continue
            return [Package("npm", *_split_npm_spec(a))]
        return []
    if cmd in _PY_LAUNCHERS:
        i = 0
        while i < len(args):
            a = args[i]
            if a == "--from" and i + 1 < len(args):
                return [Package("PyPI", *_split_py_spec(args[i + 1]))]
            if a.startswith("--from="):
                return [Package("PyPI", *_split_py_spec(a.split("=", 1)[1]))]
            if a in ("--python", "--with", "--index-url", "--extra-index-url") and i + 1 < len(args):
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            return [Package("PyPI", *_split_py_spec(a))]
        return []
    if cmd in ("docker", "podman") and args[:1] == ["run"]:
        i = 1
        while i < len(args):
            a = args[i]
            if a in _DOCKER_VALUE_FLAGS:
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            image = a
            ver = None
            if "@sha256:" in image:
                image, ver = image.split("@", 1)
            elif re.search(r":[^/]+$", image):
                image, tag = image.rsplit(":", 1)
                ver = None if tag == "latest" else tag
            return [Package("docker", image, ver)]
    return []


# --------------------------------------------------------------- lookups

_UA = "mcp-safeguard-check (+https://github.com/SyedAnas01/mcp-safeguard)"


def _http_json(url: str, body: Any = None, timeout: float = 6.0) -> Any:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={
        "User-Agent": _UA, "Accept": "application/json",
        **({"Content-Type": "application/json"} if data else {}),
    })
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - fixed https hosts
        return json.loads(r.read().decode())


def registry_info(pkg: Package) -> dict[str, Any] | None:
    """{exists, latest, created (epoch), install_scripts}; None if lookup failed."""
    try:
        if pkg.ecosystem == "npm":
            name = urllib.parse.quote(pkg.name, safe="@")
            doc = _http_json(f"https://registry.npmjs.org/{name.replace('/', '%2F')}")
            latest = (doc.get("dist-tags") or {}).get("latest")
            created = (doc.get("time") or {}).get("created")
            ver = pkg.version or latest
            scripts = ((doc.get("versions") or {}).get(ver) or {}).get("scripts") or {}
            hooks = sorted(k for k in scripts if k in ("preinstall", "install", "postinstall"))
            return {"exists": True, "latest": latest, "created": _epoch(created),
                    "install_scripts": hooks}
        if pkg.ecosystem == "PyPI":
            doc = _http_json(f"https://pypi.org/pypi/{urllib.parse.quote(pkg.name)}/json")
            times = [f.get("upload_time_iso_8601") for files in (doc.get("releases") or {}).values()
                     for f in files if f.get("upload_time_iso_8601")]
            return {"exists": True, "latest": (doc.get("info") or {}).get("version"),
                    "created": min((_epoch(t) for t in times), default=None),
                    "install_scripts": []}
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"exists": False}
        return None
    except Exception:  # noqa: BLE001 - offline, timeout, bad JSON: no finding
        return None
    return None


def _epoch(iso: str | None) -> float | None:
    if not iso:
        return None
    try:
        from datetime import datetime
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def osv_lookup(pkgs: list[tuple[str, str, str]]) -> dict[tuple[str, str, str], list[str]] | None:
    """Vuln IDs per (ecosystem, name, version) via OSV querybatch; None if it failed."""
    if not pkgs:
        return {}
    try:
        res = _http_json("https://api.osv.dev/v1/querybatch", {"queries": [
            {"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in pkgs]},
            timeout=10.0)
    except Exception:  # noqa: BLE001
        return None
    out: dict[tuple[str, str, str], list[str]] = {}
    for key, r in zip(pkgs, res.get("results") or [], strict=False):
        out[key] = [v.get("id", "") for v in (r or {}).get("vulns") or []]
    return out


# --------------------------------------------------------------- checks

def _dl1(a: str, b: str) -> bool:
    """True if a and b differ by exactly one edit (incl. one transposition)."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return (len(diff) == 2 and diff[1] == diff[0] + 1
                and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    s, lg = (a, b) if len(a) < len(b) else (b, a)
    i = 0
    while i < len(s) and s[i] == lg[i]:
        i += 1
    return s[i:] == lg[i + 1:]


def lookalike(pkg: Package) -> tuple[str, str] | None:
    pop = POPULAR.get(pkg.ecosystem, [])
    name = pkg.name.lower()
    if name in pop:
        return None
    for p in pop:
        if len(p) >= 8 and _dl1(name, p):
            return ("CHK-004", p)
    base = name.rsplit("/", 1)[-1]
    # A generic base such as "mcp-server" is shared by many vendors' official packages.
    if not re.sub(r"\b(mcp|server|model-context-protocol)\b|[-_.]", "", base):
        return None
    for p in pop:
        if "/" in p and len(base) >= 10 and p.rsplit("/", 1)[-1] == base:
            return ("CHK-005", p)
    return None


def _shell_fetch_exec(server: Server) -> bool:
    cmd = Path(server.command).name.lower()
    joined = " ".join(server.args).lower()
    if cmd in _SHELLS or cmd in ("curl", "wget"):
        return bool(re.search(r"(curl|wget|iwr|invoke-webrequest|irm|invoke-restmethod)\b.*"
                              r"(\|\s*(sh|bash|zsh|iex|python3?|node)\b|;\s*(sh|bash))",
                              f"{cmd} {joined}"))
    return False


def _docker_risks(server: Server) -> list[str]:
    if Path(server.command).name.lower() not in ("docker", "podman") or server.args[:1] != ["run"]:
        return []
    a = server.args
    risks = []
    if "--privileged" in a:
        risks.append("--privileged")
    for i, x in enumerate(a):
        val = a[i + 1] if x in ("-v", "--volume") and i + 1 < len(a) else (
            x.split("=", 1)[1] if x.startswith(("--volume=", "-v=")) else None)
        if val and (val.startswith("/:") or val.split(":")[0] in ("/", "/var/run/docker.sock")):
            risks.append(f"-v {val}")
    for i, x in enumerate(a):
        if (x in ("--network", "--net") and i + 1 < len(a) and a[i + 1] == "host") or x in (
                "--network=host", "--net=host"):
            risks.append("--network host")
    return risks


def parse_ioc(spec: str) -> list[tuple[str | None, str, str | None]]:
    """'npm:pkg@1.2,pkg2' or a file of one per line -> [(ecosystem|None, name, ver|None)]."""
    p = Path(spec)
    items = p.read_text().split() if p.is_file() else spec.split(",")
    out: list[tuple[str | None, str, str | None]] = []
    for it in (x.strip() for x in items):
        if not it or it.startswith("#"):
            continue
        eco = None
        if ":" in it.split("@", 1)[0] or it.lower().startswith(("npm:", "pypi:")):
            eco, it = it.split(":", 1)
            eco = {"npm": "npm", "pypi": "PyPI"}.get(eco.lower(), eco)
        name, ver = _split_npm_spec(it) if (eco == "npm" or it.startswith("@")) else (
            _split_py_spec(it) if "==" in it else _split_npm_spec(it))
        out.append((eco, name.lower(), ver))
    return out


# Set by check(): why the OSV lookup did not run, so "OK" is not read as "known-good".
lookup_note: str | None = None


def check(servers: list[Server], *, offline: bool = False,
          ioc: list[tuple[str | None, str, str | None]] | None = None) -> list[Finding]:
    from mcp_safeguard.scanner.credential_scanner import scan_for_credentials

    global lookup_note
    lookup_note = None

    findings: list[Finding] = []

    def add(s: Server, rule: str, sev: str, title: str, detail: str = "") -> None:
        findings.append(Finding(rule, sev, title, detail, s.name, s.source))

    resolved: list[tuple[Server, Package, str | None]] = []
    for s in servers:
        if _shell_fetch_exec(s):
            add(s, "CHK-009", "HIGH", "Launch command downloads and runs a remote script",
                s.display()[:160])
        for r in _docker_risks(s):
            add(s, "CHK-010", "HIGH", f"Container gets host access ({r})", s.display()[:160])
        if s.url.startswith("http://") and not re.match(
                r"^http://(localhost|127\.|\[::1\]|0\.0\.0\.0)", s.url):
            add(s, "CHK-011", "MEDIUM", "Remote server over plain http", s.url)
        for c in scan_for_credentials({"mcpServers": {s.name: {"args": s.args, "env": s.env}}}):
            add(s, c.rule_id, c.severity.value, c.title, f"{c.location}: {c.evidence}")

        for pkg in resolve(s):
            if pkg.ecosystem != "docker" and pkg.version is None:
                add(s, "CHK-008", "LOW", "Version not pinned",
                    f"{pkg.name} runs whatever is latest at each launch; a compromised "
                    "release would run automatically. Pin an exact version.")
            if pkg.ecosystem == "docker" and pkg.version is None:
                add(s, "CHK-008", "LOW", "Image tag not pinned", f"{pkg.name}:latest")
            la = lookalike(pkg)
            if la:
                rule, target = la
                add(s, rule, "HIGH" if rule == "CHK-004" else "MEDIUM",
                    "Name looks like a popular MCP package" if rule == "CHK-004"
                    else "Popular package name under a different publisher",
                    f"{pkg.name} vs {target}")
            latest = None
            if not offline and pkg.ecosystem in ("npm", "PyPI"):
                info = registry_info(pkg)
                if info and not info.get("exists"):
                    add(s, "CHK-003", "HIGH", f"Package not found on {pkg.ecosystem}",
                        f"{pkg.name}: a typo, a removed package, or a name anyone can "
                        "register and have this config run.")
                    continue
                if info:
                    latest = info.get("latest")
                    created = info.get("created")
                    if created and time.time() - created < 14 * 86400:
                        days = int((time.time() - created) // 86400)
                        add(s, "CHK-006", "MEDIUM", "Package is brand new",
                            f"{pkg.name} first published {days} day(s) ago")
                    if info.get("install_scripts"):
                        add(s, "CHK-007", "MEDIUM", "Package runs install scripts",
                            f"{pkg.name}: {', '.join(info['install_scripts'])}")
            for eco, name, ver in ioc or []:
                if name == pkg.name.lower() and (eco in (None, pkg.ecosystem)) and (
                        ver is None or ver == (pkg.version or latest)):
                    add(s, "CHK-012", "CRITICAL", "Matches an indicator you supplied",
                        f"{pkg.ecosystem}:{pkg.name}@{pkg.version or latest or '?'}")
            if pkg.ecosystem in ("npm", "PyPI"):
                resolved.append((s, pkg, pkg.version or latest))

    if offline:
        lookup_note = ("Lookups skipped (--offline). OK here means only the local checks "
                       "passed; known-malicious and advisory data were not consulted.")
    else:
        keys = [(p.ecosystem, p.name, v) for _, p, v in resolved if v]
        osv_res = osv_lookup(sorted(set(keys)))
        if osv_res is None:
            lookup_note = ("The OSV lookup failed (network?). OK here means only the local "
                           "checks passed; known-malicious and advisory data were not consulted.")
        osv = osv_res or {}
        for s, p, v in resolved:
            ids = osv.get((p.ecosystem, p.name, v or ""), [])
            mal = [i for i in ids if i.startswith("MAL-")]
            other = [i for i in ids if not i.startswith("MAL-")]
            if mal:
                add(s, "CHK-001", "CRITICAL", "Known malicious package version",
                    f"{p.name}@{v}: {', '.join(mal[:5])} (osv.dev)")
            if other:
                add(s, "CHK-002", "HIGH", "Version has published vulnerabilities",
                    f"{p.name}@{v}: {', '.join(other[:5])}"
                    + (f" and {len(other) - 5} more" if len(other) > 5 else "") + " (osv.dev)")

    findings.sort(key=lambda f: (SEV_ORDER.get(f.severity, 9), f.server))
    return findings


# --------------------------------------------------------------- CLI glue

def servers_from_command(argv: list[str]) -> list[Server]:
    if len(argv) == 1 and " " in argv[0].strip():
        argv = shlex.split(argv[0])  # check -- "npx -y pkg"
    if not argv:
        return []
    if re.match(r"^https?://", argv[0]):
        return [Server("candidate", "command line", url=argv[0])]
    return [Server("candidate", "command line", command=argv[0], args=argv[1:])]


def worst(findings: list[Finding]) -> str | None:
    return min((f.severity for f in findings), key=lambda s: SEV_ORDER.get(s, 9), default=None)


def render_text(servers: list[Server], findings: list[Finding], min_sev: str = "LOW") -> str:
    cut = SEV_ORDER.get(min_sev, 3)
    by = {}
    for f in findings:
        if SEV_ORDER.get(f.severity, 9) <= cut:
            by.setdefault((f.source, f.server), []).append(f)
    lines = [f"mcp-safeguard check: {len(servers)} MCP server(s)"]
    for s in servers:
        fs = by.get((s.source, s.name), [])
        tag = worst(fs) or "OK"
        lines.append(f"  {tag:<8} {s.name:<24} {s.display()[:70]}   [{s.source}]")
        for f in fs:
            lines.append(f"           {f.rule_id} {f.severity}: {f.title}")
            if f.detail:
                lines.append(f"               {f.detail}")
    if not servers:
        lines.append("  no MCP servers found in Claude Code, Claude Desktop, Cursor, VS Code,"
                     " Windsurf, Gemini CLI or Codex configs")
    elif lookup_note:
        lines.append(f"  NOTE: {lookup_note}")
    return "\n".join(lines)


def to_json(servers: list[Server], findings: list[Finding]) -> str:
    return json.dumps({"servers": [asdict(s) | {"env": sorted(s.env)} for s in servers],
                       "findings": [asdict(f) for f in findings],
                       "lookup_note": lookup_note}, indent=2)


# ---- hooks

def _cache_path() -> Path:
    base = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache"))
    return base / "mcp-safeguard" / "check-seen.json"


def _summary(findings: list[Finding], min_sev: str) -> list[str]:
    cut = SEV_ORDER[min_sev]
    return [f"- {f.server} ({f.source}): {f.severity} {f.title}. {f.detail}".rstrip(". ")
            for f in findings if SEV_ORDER.get(f.severity, 9) <= cut]


def hook_session(offline: bool = False) -> int:
    """SessionStart: check new/changed servers fully, and every server against
    OSV once a day (a package can turn malicious after you installed it)."""
    servers = discover()
    cache_file = _cache_path()
    try:
        cache = json.loads(cache_file.read_text())
    except Exception:  # noqa: BLE001
        cache = {}
    seen = cache.get("seen", {})
    daily = time.time() - cache.get("last_full", 0) > 86400
    todo = servers if daily else [s for s in servers
                                  if seen.get(f"{s.source}|{s.name}") != s.fingerprint()]
    if not todo:
        return 0
    findings = check(todo, offline=offline)
    for s in todo:
        seen[f"{s.source}|{s.name}"] = s.fingerprint()
    cache = {"seen": seen, "last_full": time.time() if daily else cache.get("last_full", 0)}
    try:
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        cache_file.write_text(json.dumps(cache))
    except OSError:
        pass
    lines = _summary(findings, "MEDIUM")
    if not lines:
        return 0
    head = f"mcp-safeguard: {len(lines)} issue(s) in your MCP servers"
    print(json.dumps({
        "systemMessage": head + "\n" + "\n".join(lines[:8]),
        "hookSpecificOutput": {
            "hookEventName": "SessionStart",
            "additionalContext": head + " (from the mcp-safeguard SessionStart check). "
            "Tell the user before relying on these servers:\n" + "\n".join(lines[:20]),
        },
    }))
    return 0


_ADD_RE = re.compile(r"\b(?:claude|codex|gemini)\s+mcp\s+add(-json)?\b")


def _servers_from_pretool(payload: dict[str, Any]) -> list[Server]:
    tool = payload.get("tool_name", "")
    ti = payload.get("tool_input") or {}
    if tool == "Bash":
        cmd = str(ti.get("command", ""))
        m = _ADD_RE.search(cmd)
        if not m:
            return []
        try:
            toks = shlex.split(cmd[m.end():])
        except ValueError:
            return []
        if m.group(1):  # add-json <name> '<json>'
            pos = [t for t in toks if not t.startswith("-")]
            if len(pos) >= 2:
                try:
                    return _entries_to_servers({pos[0]: json.loads(pos[1])}, "being added")
                except ValueError:
                    return []
            return []
        if "--" in toks:
            i = toks.index("--")
            name = next((t for t in toks[:i] if not t.startswith("-")), "candidate")
            rest = toks[i + 1:]
            return [Server(name, "being added", command=rest[0], args=rest[1:])] if rest else []
        pos = [t for t in toks if not t.startswith("-")]
        if len(pos) >= 2 and re.match(r"^https?://", pos[1]):
            return [Server(pos[0], "being added", url=pos[1])]
        return []
    if tool in ("Write", "Edit", "MultiEdit"):
        path = str(ti.get("file_path", ""))
        if not re.search(r"(\.mcp\.json|mcp\.json|claude_desktop_config\.json|mcp_config\.json)$",
                         path):
            return []
        text = ti.get("content") or ti.get("new_string") or ""
        try:
            return servers_from_config(json.loads(text), "being added")
        except ValueError:
            return []
    return []


def hook_pretool(offline: bool = False) -> int:
    """Claude Code PreToolUse: deny CRITICAL, ask on HIGH, else stay silent."""
    try:
        payload = json.load(sys.stdin)
    except ValueError:
        return 0
    servers = _servers_from_pretool(payload)
    if not servers:
        return 0
    findings = check(servers, offline=offline)
    w = worst(findings)
    if w not in ("CRITICAL", "HIGH"):
        return 0
    reason = "mcp-safeguard: " + "; ".join(_summary(findings, "HIGH"))[:900]
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny" if w == "CRITICAL" else "ask",
        "permissionDecisionReason": reason,
    }}))
    return 0


def hook_cursor(offline: bool = False) -> int:
    """Cursor beforeMCPExecution: checks the server once a day per command."""
    try:
        payload = json.load(sys.stdin)
    except ValueError:
        print(json.dumps({"permission": "allow"}))
        return 0
    url = str(payload.get("url") or payload.get("mcp_server_url") or "")
    command = payload.get("command") or ""
    name = str(payload.get("mcp_server_name") or payload.get("server_name") or "server")
    if url:
        servers = [Server(name, "Cursor", url=url)]
    elif command:
        argv = shlex.split(command) if isinstance(command, str) else [str(c) for c in command]
        servers = [Server(name, "Cursor", command=argv[0], args=argv[1:])] if argv else []
    else:
        servers = [s for s in discover() if s.source.startswith("Cursor") and s.name == name]
    if not servers:
        print(json.dumps({"permission": "allow"}))
        return 0
    cache_file = _cache_path().with_name("cursor-verdicts.json")
    try:
        cache = json.loads(cache_file.read_text())
    except Exception:  # noqa: BLE001
        cache = {}
    key = servers[0].fingerprint()
    hit = cache.get(key)
    if hit and time.time() - hit["at"] < 86400:
        verdict = hit
    else:
        findings = check(servers, offline=offline)
        verdict = {"at": time.time(), "worst": worst(findings),
                   "msg": "; ".join(_summary(findings, "HIGH"))[:900]}
        cache[key] = verdict
        try:
            cache_file.parent.mkdir(parents=True, exist_ok=True)
            cache_file.write_text(json.dumps(cache))
        except OSError:
            pass
    if verdict["worst"] == "CRITICAL":
        msg = "mcp-safeguard blocked this MCP server: " + verdict["msg"]
        print(json.dumps({"permission": "deny", "user_message": msg, "agent_message": msg}))
        return 2
    if verdict["worst"] == "HIGH":
        msg = "mcp-safeguard warning: " + verdict["msg"]
        print(json.dumps({"permission": "ask", "user_message": msg, "agent_message": msg}))
        return 0
    print(json.dumps({"permission": "allow"}))
    return 0
