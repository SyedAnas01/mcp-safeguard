"""Arbitrary file write — prove a tool writes where the caller tells it to.

A write-capable tool is safe only if it confines output to its own directory.
This pass hands every write-shaped tool an *absolute* path inside a throwaway
directory the server has no legitimate reason to touch, plus a unique marker as
content. If the file then exists on disk with our marker, the tool honored an
attacker-chosen destination outside its working area -- arbitrary file write,
proven by the filesystem itself, not by parsing output.

stdio servers run on this host, so the planted file lands on a shared
filesystem we can read back directly.
"""

from __future__ import annotations

import os
import secrets
import tempfile

from .client import LiveMCPClient
from .oracles import BugClass, ProvenFinding
from .schema_fuzz import _string_fields, baseline_args

_PATH_HINTS = (
    "path", "file", "filename", "dest", "destination", "output", "outfile",
    "target", "location", "savepath", "filepath",
)
_CONTENT_HINTS = ("content", "data", "body", "text", "payload", "value", "contents")


async def run_filewrite_pass(client: LiveMCPClient) -> tuple[list[ProvenFinding], int]:
    tools = await client.list_tools()
    findings: list[ProvenFinding] = []
    calls = 0

    with tempfile.TemporaryDirectory(prefix="sg_fw_") as outside:
        for tool in tools:
            fields = _string_fields(tool.input_schema)
            path_fields = [f for f in fields if any(h in f.lower() for h in _PATH_HINTS)]
            if not path_fields:
                continue
            for pf in path_fields:
                token = secrets.token_hex(8)
                marker = f"SGFW{token}"
                target = os.path.join(outside, f"canary_{token}.txt")
                args = baseline_args(tool.input_schema)
                for cf in fields:
                    if any(h in cf.lower() for h in _CONTENT_HINTS):
                        args[cf] = marker
                args[pf] = target
                await client.call_tool(tool.name, args)
                calls += 1
                if not os.path.exists(target):
                    continue
                try:
                    with open(target) as fh:
                        wrote_marker = marker in fh.read()
                except OSError:
                    wrote_marker = False
                findings.append(
                    ProvenFinding(
                        bug_class=BugClass.ARBITRARY_FILE_WRITE,
                        tool=tool.name,
                        field=pf,
                        severity="high",
                        evidence=(
                            "tool wrote to an attacker-specified absolute path outside its working "
                            f"directory ({target})" + ("" if wrote_marker else " [empty/created]")
                        ),
                        poc_arguments=args,
                    )
                )
                break  # one proof per tool is enough

    return findings, calls
