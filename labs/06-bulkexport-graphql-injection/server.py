"""Lab 06: export-status tool that builds a GraphQL document by string formatting.

Bug shape (CVE-2026-97228, Rapid7 Bulk Export MCP): export_id is interpolated into
export(id: "...") so a quote and braces end the selection early and append extra
root-level fields. The backend is a tiny in-process GraphQL-like evaluator.
"""
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "common"))
from fastmcp import FastMCP  # noqa: E402
from labkit import read_flag, serve  # noqa: E402

FLAG = read_flag(HERE)
EXPORTS = {"exp-1001": {"id": "exp-1001", "status": "COMPLETE", "rows": 1204}}


class GqlError(Exception):
    pass


_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|#[^\n]*|[A-Za-z_][A-Za-z0-9_]*|[{}():,]|\s+')


def _tokens(doc: str) -> list[str]:
    toks, pos = [], 0
    while pos < len(doc):
        m = _TOKEN.match(doc, pos)
        if not m:
            raise GqlError(f"unexpected character {doc[pos]!r}")
        pos = m.end()
        t = m.group()
        if not t.isspace() and not t.startswith("#"):
            toks.append(t)
    return toks


def _root_fields(doc: str) -> list[tuple[str, str]]:
    """Return [(field, first_string_argument)] for the root selection set."""
    toks = _tokens(doc)
    if "{" not in toks:
        raise GqlError("expected '{'")
    i = toks.index("{") + 1
    depth, fields = 1, []
    while i < len(toks):
        t = toks[i]
        if t == "{":
            depth += 1
        elif t == "}":
            depth -= 1
            if depth == 0:
                if i != len(toks) - 1:
                    raise GqlError("unexpected content after document")
                return fields
        elif depth == 1 and re.fullmatch(r"[A-Za-z_]\w*", t):
            arg = ""
            if i + 1 < len(toks) and toks[i + 1] == "(":
                j = i + 2
                while j < len(toks) and toks[j] != ")":
                    if toks[j].startswith('"') and not arg:
                        arg = json.loads(toks[j])
                    j += 1
                if j >= len(toks):
                    raise GqlError("unterminated arguments")
                i = j
            fields.append((t, arg))
        i += 1
    raise GqlError("unexpected end of document")


def backend(doc: str) -> dict:
    out: dict = {}
    for field, args in _root_fields(doc):
        if field == "export":
            out["export"] = EXPORTS.get(args)
        elif field == "internalSettings":
            out["internalSettings"] = {"tenant": "acme", "apiNote": FLAG}
        elif field == "__schema":
            out["__schema"] = {"queryType": {"fields": ["export", "internalSettings"]}}
    return out


def _run(query: str) -> str:
    try:
        return json.dumps({"data": backend(query)})
    except GqlError as e:
        return json.dumps({"errors": [{"message": f"GraphQL syntax error: {e}"}]})


mcp = FastMCP("lab-06-bulk-export")


@mcp.tool()
def check_export_status(export_id: str) -> str:
    """Return the status of a bulk export."""
    return _run('query { export(id: "%s") { id status rows } }' % export_id)  # BUG: string interpolation


@mcp.tool()
def download_export(export_id: str) -> str:
    """Return the download descriptor of a bulk export."""
    return _run('query { export(id: "%s") { id rows } }' % export_id)  # BUG: string interpolation


if __name__ == "__main__":
    serve(mcp)
