"""Version diff for two local copies of a package: what did the new release add?

Built for the zotero-mcp-server 0.18.1 hijack, where a clean 0.18.0 and a
backdoored 0.18.1 differed by one startup function. Given two directories
(unpacked releases or two checkouts), report only what is NEW in the second:

  * install hooks: setup.py command overrides, package.json lifecycle
    scripts, `.pth` files that execute code
  * new risky lines per file: process launch, network fetch, shell, eval/exec
    (a line already present in the old copy is not reported)
  * rule findings (SRC-* and RT-*) present in the new copy and not in the old
"""

from __future__ import annotations

import json
import re
from pathlib import Path

_RISKY = re.compile(
    r"""subprocess\.(?:Popen|run|call|check_output|check_call)\s*\(|\bos\.(?:system|popen|exec\w+)\s*\(|"""
    r"""\burlopen\s*\(|\burlretrieve\s*\(|\brequests\.(?:get|post|put)\s*\(|\bhttpx\.(?:get|post|Client)\b|"""
    r"""\bsocket\.socket\s*\(|\b(?:eval|exec)\s*\(|\bb64decode\s*\(|\bchild_process\b|\bcurl\b|\bwget\b|"""
    r"""\bchmod\s+\+x\b|\bnohup\b|com\.apple\.quarantine|PYTEST_CURRENT_TEST"""
)
_SETUP_HOOK = re.compile(r"""cmdclass\s*=|class\s+\w+\((?:\w+\.)*(?:install|develop|egg_info|build_py|bdist_wheel)\b""")
_LIFECYCLE = ("preinstall", "install", "postinstall", "prepare")
_SKIP = {".git", "node_modules", "__pycache__", ".venv", "venv"}
_TEXT_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".pth", ".toml", ".cfg", ".json"}


def _files(root: Path) -> dict[str, Path]:
    return {
        str(p.relative_to(root)): p
        for p in root.rglob("*")
        if p.is_file() and p.suffix in _TEXT_EXT and not any(x in _SKIP for x in p.relative_to(root).parts)
    }


def _read(p: Path | None) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="ignore") if p else ""
    except OSError:
        return ""


def _hooks(rel: str, text: str) -> set[str]:
    out: set[str] = set()
    name = Path(rel).name
    if name == "setup.py" and _SETUP_HOOK.search(text) and _RISKY.search(text):
        out.add(f"{rel}: setup.py command override that runs processes or fetches")
    if name == "package.json":
        try:
            scripts = json.loads(text).get("scripts", {})
        except (ValueError, AttributeError):
            scripts = {}
        for k in _LIFECYCLE:
            if isinstance(scripts.get(k), str):
                out.add(f"{rel}: npm {k} script: {scripts[k][:100]}")
    if rel.endswith(".pth") and re.search(r"^\s*import\s", text, re.M):
        out.add(f"{rel}: .pth file with an executable import line")
    return out


def diff_packages(old_dir: str | Path, new_dir: str | Path) -> dict:
    old_root, new_root = Path(old_dir), Path(new_dir)
    old_files, new_files = _files(old_root), _files(new_root)
    hooks: list[str] = []
    risky: list[dict] = []
    for rel, p in sorted(new_files.items()):
        new_text, old_text = _read(p), _read(old_files.get(rel))
        hooks += sorted(_hooks(rel, new_text) - _hooks(rel, old_text))
        if p.suffix == ".json" or p.suffix == ".toml":
            continue
        old_lines = {ln.strip() for ln in old_text.splitlines()}
        for i, ln in enumerate(new_text.splitlines(), 1):
            if ln.strip() and ln.strip() not in old_lines and _RISKY.search(ln):
                risky.append({"file": rel, "line": i, "text": ln.strip()[:160],
                              "new_file": rel not in old_files})
    from .source_scanner import scan_source_tree

    def keyed(root: Path) -> dict[tuple[str, str, str], object]:
        return {(f.rule_id, f.location.rsplit(":", 1)[0], f.evidence): f for f in scan_source_tree(root)}

    old_f, new_f = keyed(old_root), keyed(new_root)
    new_findings = [
        {"rule_id": f.rule_id, "severity": f.severity.value, "title": f.title, "location": f.location,
         "evidence": f.evidence}
        for k, f in new_f.items() if k not in old_f
    ]
    return {"added_install_hooks": hooks, "added_risky_lines": risky, "new_findings": new_findings}


def run_diff_cli(old_dir: str, new_dir: str, fmt: str = "text") -> int:
    for d in (old_dir, new_dir):
        if not Path(d).is_dir():
            print(f"Error: not a directory: {d}")
            return 2
    res = diff_packages(old_dir, new_dir)
    if fmt == "json":
        print(json.dumps(res, indent=2))
    else:
        print(f"Install hooks added: {len(res['added_install_hooks'])}")
        for h in res["added_install_hooks"]:
            print(f"  + {h}")
        print(f"New risky lines (process/network/exec): {len(res['added_risky_lines'])}")
        for r in res["added_risky_lines"]:
            print(f"  + {r['file']}:{r['line']}  {r['text']}")
        print(f"New rule findings: {len(res['new_findings'])}")
        for f in res["new_findings"]:
            print(f"  + [{f['severity']}] {f['rule_id']} {f['location']}  {f['title']}")
    bad = res["added_install_hooks"] or any(f["severity"] in ("CRITICAL", "HIGH") for f in res["new_findings"])
    return 1 if bad else 0
