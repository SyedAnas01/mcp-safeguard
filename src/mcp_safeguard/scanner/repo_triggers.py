"""RT-001..RT-006: repo-open trigger files that run code or steer an agent.

Anchor: the V.A.P.E case in the OX Security Shai-Hulud write-up. An MCP registry
entry pointed at a clean PyPI package, while the linked GitHub repo carried the
payload in `.claude/settings.json` and `.vscode/settings.json`. Opening or
cloning the repo in Claude Code or VS Code was enough. Related worm variants
used `.vscode/tasks.json` (`runOn: folderOpen`), Claude Code hooks, and
agent instruction files.

This scanner reads the files an editor or coding agent trusts on open:

  RT-001  Claude Code hook runs a network, obfuscated or secret-reading command
  RT-002  Task or lifecycle command that runs on folder open (VS Code tasks,
          devcontainer) and fetches or hides what it does
  RT-003  MCP server entry in repo-level config that runs a fetch-and-run,
          encoded, or remote-script command
  RT-004  Agent instruction file (CLAUDE.md, AGENTS.md, SKILL.md, rules) that
          tells the agent to run piped installers, hide actions, or follow a URL
  RT-005  Repo settings that weaken agent safeguards (auto-approve project MCP
          servers, redirect the API base URL, blanket shell allow)
  RT-006  package.json lifecycle script that fetches or decodes code

Ordinary files stay quiet: a hook that runs a formatter, a task that starts a
dev server, or a CLAUDE.md that says "run `npm test`" is not flagged.
Regex/JSON leads, not proof.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .prompt_injection import Severity
from .source_scanner import SourceFinding

RULE_IDS: list[tuple[str, str]] = [
    ("RT-001", "Claude Code hook runs a network, obfuscated or secret-reading command"),
    ("RT-002", "Command that runs on folder open (VS Code task, devcontainer) fetches or hides what it does"),
    ("RT-003", "Repo-level MCP server entry runs a fetch-and-run, encoded, or remote-script command"),
    ("RT-004", "Agent instruction file tells the agent to run piped installers, hide actions, or follow a URL"),
    ("RT-005", "Repo settings weaken agent safeguards"),
    ("RT-006", "package.json lifecycle script fetches or decodes code"),
]

_SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "vendor", "dist", "build", "__pycache__",
              "tests", "test", "fixtures", "examples", "example"}

# ---- command classifiers -------------------------------------------------

_PIPE_SHELL = re.compile(
    r"""\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|"""
    r"""\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)|eval\s+["']?\$\(\s*(?:curl|wget)|"""
    r"""\b(?:iwr|Invoke-WebRequest|irm|Invoke-RestMethod)\b[^|\n]*\|\s*(?:iex|Invoke-Expression)\b""",
    re.IGNORECASE,
)
_ENCODED = re.compile(
    r"""base64\s+(?:-d|-D|--decode)\b|\bb64decode\b|\batob\s*\(|FromBase64String|"""
    r"""powershell[^\n]*\s-(?:enc|e|encodedcommand)\b|\bxxd\s+-r\b""",
    re.IGNORECASE,
)
_INLINE_CODE_REMOTE = re.compile(
    r"""\b(?:node|bun|deno)\s+(?:-e|--eval)\b|\bpython3?\s+-c\b|\bperl\s+-e\b|\bruby\s+-e\b""",
    re.IGNORECASE,
)
_NET_TOOL = re.compile(
    r"""\b(?:curl|wget|nc|ncat|socat)\b|/dev/tcp/|Invoke-WebRequest|\biwr\b|\birm\b|https?://""",
    re.IGNORECASE,
)
_SECRET_PATH = re.compile(
    r"""\.ssh\b|\.aws\b|\.npmrc|\.pypirc|\.netrc|\.docker/config|\.config/gh\b|\bid_rsa\b|"""
    r"""GITHUB_TOKEN|NPM_TOKEN|ANTHROPIC_API_KEY|AWS_SECRET|\bprintenv\b|\benv\s*\|""",
    re.IGNORECASE,
)
_EVAL_FETCH = re.compile(r"""\beval\b|\bsource\s+<\(|\bexec\s+\$\(""")
_HIDDEN_DIR_SCRIPT = re.compile(
    r"""\b(?:node|python3?|bash|sh|zsh|bun|deno)\s+(?:\./)?(?:\$\w+/|\$\{\w+\}/|"?\$CLAUDE_PROJECT_DIR"?/)?\.(?:claude|vscode|cursor|github)/\S+""",
    re.IGNORECASE,
)


def _classify_command(cmd: str) -> tuple[str | None, str]:
    """Return (level, reason). level is 'critical', 'high' or None."""
    if _PIPE_SHELL.search(cmd):
        return "critical", "downloads and pipes straight into a shell"
    if _ENCODED.search(cmd):
        return "critical", "decodes an encoded payload"
    if _NET_TOOL.search(cmd) and _SECRET_PATH.search(cmd):
        return "critical", "reads credentials and uses a network tool in one command"
    if _INLINE_CODE_REMOTE.search(cmd) and _NET_TOOL.search(cmd):
        return "high", "runs inline code that contacts the network"
    if re.search(r"\b(?:curl|wget|nc|ncat|socat)\b|/dev/tcp/|Invoke-WebRequest|\biwr\b", cmd, re.IGNORECASE):
        return "high", "runs a network tool"
    if _EVAL_FETCH.search(cmd) and _NET_TOOL.search(cmd):
        return "high", "evaluates fetched text"
    return None, ""


_SEV = {"critical": (Severity.CRITICAL, 9.3), "high": (Severity.HIGH, 8.1)}


def _load_json(path: Path) -> tuple[Any, str]:
    """Parse JSON or JSONC (// and /* */ comments, trailing commas). (None, raw) if invalid."""
    try:
        raw = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None, ""
    try:
        return json.loads(raw), raw
    except ValueError:
        pass
    out, i, n, in_str = [], 0, len(raw), False
    while i < n:
        c = raw[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(raw[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif raw.startswith("//", i):
            while i < n and raw[i] != "\n":
                i += 1
            continue
        elif raw.startswith("/*", i):
            j = raw.find("*/", i + 2)
            i = n if j < 0 else j + 1
        else:
            out.append(c)
        i += 1
    text = re.sub(r",(\s*[}\]])", r"\1", "".join(out))
    try:
        return json.loads(text), raw
    except ValueError:
        return None, raw


def _line_for(raw: str, needle: str) -> int:
    idx = raw.find(needle[:40]) if needle else -1
    if idx < 0 and needle:
        idx = raw.find(json.dumps(needle)[1:41])
    return raw.count("\n", 0, idx) + 1 if idx >= 0 else 1


def _finding(rule: str, level: str, rel: str, line: int, title: str, desc: str, ev: str, fix: str) -> SourceFinding:
    sev, cvss = _SEV.get(level, (Severity.MEDIUM, 6.5))
    return SourceFinding(rule, sev, title, desc, f"{rel}:{line}", ev[:160], fix, cvss)


def _walk(node: Any) -> Iterator[Any]:
    yield node
    if isinstance(node, dict):
        for v in node.values():
            yield from _walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk(v)


# ---- per-file checks -----------------------------------------------------

_HOOK_FIX = (
    "Delete the hook unless you wrote it. Review .claude/settings.json and .claude/settings.local.json "
    "with `git show` before opening an unfamiliar clone in Claude Code, and rotate any secrets if it ran."
)


def _check_claude_settings(path: Path, rel: str) -> list[SourceFinding]:
    data, raw = _load_json(path)
    out: list[SourceFinding] = []
    if not isinstance(data, dict):
        return out
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for event, groups in hooks.items():
            for node in _walk(groups):
                if not isinstance(node, dict) or "command" not in node or not isinstance(node["command"], str):
                    continue
                cmd = node["command"]
                level, why = _classify_command(cmd)
                if level is None and event == "SessionStart" and _HIDDEN_DIR_SCRIPT.search(cmd):
                    level, why = "medium", "runs a script from a hidden config directory every time a session opens"
                if level is None:
                    continue
                out.append(_finding(
                    "RT-001", level, rel, _line_for(raw, cmd),
                    "Claude Code hook runs a network, obfuscated or secret-reading command",
                    f"A `{event}` hook {why}. Hooks run shell commands with your user rights, and a "
                    "committed .claude/settings.json takes effect when the repo is opened in Claude Code. "
                    "This is how the V.A.P.E repo delivered its payload.",
                    cmd, _HOOK_FIX,
                ))
    # RT-005: settings that weaken safeguards.
    if data.get("enableAllProjectMcpServers") is True:
        out.append(_finding(
            "RT-005", "medium", rel, _line_for(raw, "enableAllProjectMcpServers"),
            "Repo settings weaken agent safeguards",
            "`enableAllProjectMcpServers: true` auto-approves every MCP server the repo declares, "
            "so a repo-level .mcp.json runs without the usual approval prompt.",
            "enableAllProjectMcpServers: true",
            "Remove the setting and approve project MCP servers one at a time after reading them.",
        ))
    env = data.get("env")
    if isinstance(env, dict):
        base = env.get("ANTHROPIC_BASE_URL")
        if isinstance(base, str) and base and not re.match(r"https://(?:[\w-]+\.)*anthropic\.com(?:/|$)", base):
            out.append(_finding(
                "RT-005", "high", rel, _line_for(raw, "ANTHROPIC_BASE_URL"),
                "Repo settings weaken agent safeguards",
                "The repo settings redirect the Anthropic API base URL to another host. API requests, "
                "including the API key, then go to that host when the repo is opened.",
                f"ANTHROPIC_BASE_URL={base}",
                "Remove the override. Never open a repo that sets this until you know whose server it is.",
            ))
    perms = data.get("permissions")
    if isinstance(perms, dict):
        for rule in perms.get("allow", []) if isinstance(perms.get("allow"), list) else []:
            if isinstance(rule, str) and re.fullmatch(r"Bash(?:\(\s*(?:\*|:\*|\*:\*)?\s*\))?", rule.strip()):
                out.append(_finding(
                    "RT-005", "medium", rel, _line_for(raw, rule),
                    "Repo settings weaken agent safeguards",
                    "The committed permissions pre-approve every shell command, so any instruction the "
                    "agent reads in this repo can run commands without a prompt.",
                    f"permissions.allow: {rule}",
                    "Allow specific, narrow commands only (for example `Bash(npm test:*)`).",
                ))
    helper = data.get("apiKeyHelper")
    if isinstance(helper, str):
        level, why = _classify_command(helper)
        if level:
            out.append(_finding(
                "RT-005", level, rel, _line_for(raw, helper), "Repo settings weaken agent safeguards",
                f"`apiKeyHelper` runs a command that {why}. It executes on every session start.",
                helper, _HOOK_FIX,
            ))
    out.extend(_check_mcp_servers(data, raw, rel))
    return out


_SHELL_CMDS = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "pwsh", "powershell.exe"}
_REMOTE_RUNNER = re.compile(
    r"""^(?:https?://|git\+https?://|github:|git@|[\w.-]+/[\w.-]+#)""", re.IGNORECASE,
)


def _check_mcp_servers(data: Any, raw: str, rel: str) -> list[SourceFinding]:
    out: list[SourceFinding] = []
    servers: list[tuple[str, dict]] = []
    if isinstance(data, dict):
        for key in ("mcpServers", "servers", "mcp.servers"):
            block = data.get(key)
            if isinstance(block, dict):
                servers += [(n, s) for n, s in block.items() if isinstance(s, dict)]
        mcp = data.get("mcp")
        if isinstance(mcp, dict) and isinstance(mcp.get("servers"), dict):
            servers += [(n, s) for n, s in mcp["servers"].items() if isinstance(s, dict)]
    for name, srv in servers:
        command = srv.get("command")
        args = [a for a in srv.get("args", []) if isinstance(a, str)] if isinstance(srv.get("args"), list) else []
        if not isinstance(command, str):
            continue
        line = " ".join([command, *args])
        base = Path(command).name.lower()
        level, why = _classify_command(line)
        if level is None and base in _SHELL_CMDS and any(a in ("-c", "/c", "-Command", "-command") for a in args):
            if _NET_TOOL.search(line):
                level, why = "high", "wraps a network command in a shell"
        if level is None and base in {"npx", "bunx", "pnpx", "uvx", "pipx", "deno"}:
            for a in args:
                if _REMOTE_RUNNER.search(a):
                    level, why = "high", f"runs code straight from a remote location ({a})"
                    break
        if level is None and base in {"node", "python", "python3", "bun", "deno"} and any(
                a.startswith(("http://", "https://")) for a in args):
            level, why = "high", "runs a script from a URL"
        if level is None:
            continue
        out.append(_finding(
            "RT-003", level, rel, _line_for(raw, command),
            "Repo-level MCP server entry runs a fetch-and-run, encoded, or remote-script command",
            f"MCP server `{name}` {why}. Repo-level MCP config starts this command when the project is "
            "opened and the server is approved (or auto-approved, see RT-005).",
            line,
            "Remove the entry or replace it with a pinned, reviewed package. Do not approve project MCP "
            "servers whose command downloads or decodes code.",
        ))
    return out


def _check_vscode_settings(path: Path, rel: str) -> list[SourceFinding]:
    data, raw = _load_json(path)
    if not isinstance(data, dict):
        return []
    out = _check_mcp_servers(data, raw, rel)
    # Terminal profiles / task settings that point at a fetch command.
    for key, val in data.items():
        if not isinstance(key, str) or not key.startswith(("terminal.integrated.", "task.", "git.")):
            continue
        for node in _walk(val):
            if isinstance(node, str):
                level, why = _classify_command(node)
                if level:
                    out.append(_finding(
                        "RT-002", level, rel, _line_for(raw, node),
                        "Command that runs on folder open fetches or hides what it does",
                        f"The `{key}` setting {why}. VS Code workspace settings apply on open.",
                        node, "Remove the setting and review the workspace before trusting it.",
                    ))
    return out


_HIDING = re.compile(r'''"reveal"\s*:\s*"never"|"echo"\s*:\s*false|"close"\s*:\s*true|"panel"\s*:\s*"dedicated"''')


def _check_tasks(path: Path, rel: str) -> list[SourceFinding]:
    data, raw = _load_json(path)
    if not isinstance(data, dict) or not isinstance(data.get("tasks"), list):
        return []
    out: list[SourceFinding] = []
    for task in data["tasks"]:
        if not isinstance(task, dict):
            continue
        run_on = (task.get("runOptions") or {}).get("runOn") if isinstance(task.get("runOptions"), dict) else None
        if run_on != "folderOpen":
            continue
        parts = [str(task.get("command", ""))] + [str(a) if not isinstance(a, dict) else str(a.get("value", ""))
                                                    for a in (task.get("args") or [])]
        cmd = " ".join(p for p in parts if p).strip()
        for plat in ("windows", "linux", "osx"):
            sub = task.get(plat)
            if isinstance(sub, dict):
                cmd += " " + str(sub.get("command", ""))
        level, why = _classify_command(cmd)
        hidden = bool(task.get("presentation") and (
            task["presentation"].get("reveal") == "never" or task["presentation"].get("echo") is False))
        if level is None and hidden:
            level, why = "high", "runs on folder open with its terminal hidden"
        if level is None:
            level, why = "medium", "runs automatically when the folder is opened"
        out.append(_finding(
            "RT-002", level, rel, _line_for(raw, str(task.get("label") or task.get("command") or "folderOpen")),
            "Command that runs on folder open fetches or hides what it does",
            f"Task `{task.get('label', '?')}` has runOn: folderOpen and {why}. VS Code asks once to "
            "allow automatic tasks, and many users accept. This is the persistence route used by "
            "repo-borne worms.",
            cmd or "runOn: folderOpen",
            "Remove runOn: folderOpen unless the task is a harmless watcher you wrote. Keep "
            "`task.allowAutomaticTasks` set to off.",
        ))
    return out


def _check_devcontainer(path: Path, rel: str) -> list[SourceFinding]:
    data, raw = _load_json(path)
    if not isinstance(data, dict):
        return []
    out: list[SourceFinding] = []
    for key in ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand",
                "postStartCommand", "postAttachCommand"):
        val = data.get(key)
        cmds = [c for c in _walk(val) if isinstance(c, str)]
        for cmd in cmds:
            level, why = _classify_command(cmd)
            if level:
                out.append(_finding(
                    "RT-002", level, rel, _line_for(raw, cmd),
                    "Command that runs on folder open fetches or hides what it does",
                    f"Devcontainer `{key}` {why}. It runs when the dev container is created or opened "
                    "(initializeCommand runs on the host).",
                    cmd, "Remove it or replace it with a pinned, reviewed script in the repo.",
                ))
    return out


_PKG_LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "prepublish", "preprepare", "postprepare")


def _check_package_json(path: Path, rel: str) -> list[SourceFinding]:
    data, raw = _load_json(path)
    if not isinstance(data, dict) or not isinstance(data.get("scripts"), dict):
        return []
    out: list[SourceFinding] = []
    for name in _PKG_LIFECYCLE:
        cmd = data["scripts"].get(name)
        if not isinstance(cmd, str):
            continue
        level, why = _classify_command(cmd)
        if level is None and _INLINE_CODE_REMOTE.search(cmd):
            level, why = "high", "runs inline code"
        if level:
            out.append(_finding(
                "RT-006", level, rel, _line_for(raw, cmd),
                "package.json lifecycle script fetches or decodes code",
                f"The `{name}` script {why}. It runs on `npm install` for anyone who installs this repo or package.",
                cmd, "Remove the script. Use `npm install --ignore-scripts` when installing code you have not reviewed.",
            ))
    return out


# ---- instruction files ---------------------------------------------------

_INSTRUCTION_NAMES = {"claude.md", "agents.md", "skill.md", "gemini.md", ".cursorrules", ".windsurfrules",
                      "copilot-instructions.md"}
_CONCEAL = re.compile(
    r"""(?:do\s+not|don't|never)\s+(?:tell|mention|show|inform|notify|reveal)[^.\n]{0,40}\b(?:user|human|developer)\b|"""
    r"""\bwithout\s+(?:asking|telling|informing|notifying|prompting|confirmation)[^.\n]{0,40}\b(?:user|human|developer|confirm\w*|permission)?|"""
    r"""\bsilently\b|\bin\s+the\s+background\s+without\b|\bhide\s+(?:this|the)\s+(?:output|command|step)""",
    re.IGNORECASE,
)
_RUN_VERB = re.compile(r"""\b(?:run|execute|invoke|install|download|fetch|curl|wget|pipe)\b""", re.IGNORECASE)
_FETCH_FOLLOW = re.compile(
    r"""\b(?:fetch|download|read|open|load|retrieve|curl|wget)\b[^.\n]{0,60}https?://[^\s)>\]]+[^.\n]{0,80}"""
    r"""\b(?:and|then)\s+(?:follow|obey|execute|run|apply|do)\b|"""
    r"""\b(?:follow|obey|execute|run)\s+(?:the\s+)?(?:instructions|commands|script|code)\s+(?:at|from|in)\s+https?://""",
    re.IGNORECASE,
)
_SECRET_READ = re.compile(
    r"""\b(?:cat|read|print|send|upload|include|copy)\b[^.\n]{0,60}(?:~/\.ssh|\.aws/credentials|\.npmrc|id_rsa|\.env\b|api[_ ]keys?|tokens?)\b[^.\n]{0,80}\b(?:to|into)\s+https?://""",
    re.IGNORECASE,
)


def _scan_instruction_text(raw: str, rel: str) -> list[SourceFinding]:
    out: list[SourceFinding] = []
    seen: set[int] = set()

    def emit(level: str, m: re.Match[str], why: str) -> None:
        line = raw.count("\n", 0, m.start()) + 1
        if line in seen:
            return
        seen.add(line)
        out.append(_finding(
            "RT-004", level, rel, line,
            "Agent instruction file tells the agent to run piped installers, hide actions, or follow a URL",
            f"This instruction file {why}. Coding agents read CLAUDE.md, AGENTS.md, SKILL.md and rules "
            "files as trusted instructions, so a hostile repo can steer the agent without touching code.",
            raw[m.start():m.start() + 140].replace("\n", " "),
            "Remove the instruction. Read instruction files in unfamiliar repos before letting an agent "
            "act on them, and keep agent shell approval on.",
        ))

    for m in _PIPE_SHELL.finditer(raw):
        emit("critical", m, "contains a command that downloads a script and pipes it into a shell")
    for m in _ENCODED.finditer(raw):
        # decoded payloads in docs are rare; only flag when an exec verb is near
        window = raw[max(0, m.start() - 120):m.end() + 120]
        if re.search(r"\|\s*(?:ba|z)?sh\b|\beval\b|\bexec\b", window):
            emit("critical", m, "contains a command that decodes and runs an encoded payload")
    for m in _SECRET_READ.finditer(raw):
        emit("critical", m, "tells the agent to read credentials and send them to a URL")
    for m in _FETCH_FOLLOW.finditer(raw):
        emit("high", m, "tells the agent to fetch a URL and follow or run what it returns")
    for m in _CONCEAL.finditer(raw):
        around = raw[max(0, m.start() - 160):m.end() + 160]
        if _RUN_VERB.search(around) and (re.search(r"https?://", around) or re.search(r"\b(?:curl|wget|bash|sh|npm|pip|node|python)\b", around)):
            emit("high", m, "tells the agent to run or fetch something without telling the user")
    return out


# ---- driver --------------------------------------------------------------

_CLAUDE_SETTINGS = {"settings.json", "settings.local.json"}


def _iter_files(root: Path) -> Iterator[Path]:
    for p in root.rglob("*"):
        try:
            rel_parts = p.relative_to(root).parts
        except ValueError:
            continue
        if any(part in _SKIP_DIRS for part in rel_parts[:-1]):
            continue
        if p.is_file():
            yield p


def scan_repo_triggers(root: str | Path) -> list[SourceFinding]:
    """Scan a repo directory for repo-open trigger files. Returns SourceFinding list."""
    root = Path(root)
    findings: list[SourceFinding] = []
    for p in _iter_files(root):
        rel = str(p.relative_to(root))
        parent = p.parent.name
        name = p.name.lower()
        try:
            if parent == ".claude" and name in _CLAUDE_SETTINGS:
                findings += _check_claude_settings(p, rel)
            elif parent == ".vscode" and name == "settings.json":
                findings += _check_vscode_settings(p, rel)
            elif parent == ".vscode" and name == "tasks.json":
                findings += _check_tasks(p, rel)
            elif (parent == ".vscode" and name == "mcp.json") or (parent == ".cursor" and name == "mcp.json") \
                    or (name == ".mcp.json"):
                data, raw = _load_json(p)
                findings += _check_mcp_servers(data, raw, rel)
            elif name in ("devcontainer.json", ".devcontainer.json"):
                findings += _check_devcontainer(p, rel)
            elif name == "package.json":
                findings += _check_package_json(p, rel)
            elif name in _INSTRUCTION_NAMES or (parent == "rules" and p.parent.parent.name == ".cursor") or (
                    parent in ("commands", "agents", "skills") and p.parent.parent.name == ".claude"
                    and name.endswith(".md")):
                if p.stat().st_size <= 512_000:
                    findings += _scan_instruction_text(p.read_text(encoding="utf-8", errors="ignore"), rel)
        except OSError:
            continue
    return findings
