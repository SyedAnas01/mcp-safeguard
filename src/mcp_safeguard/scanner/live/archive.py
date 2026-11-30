"""Archive-extraction traversal (zip-slip / tar-slip).

Unpack tools that trust archive member names let an entry escape the extraction
directory -- a member named with an absolute path, or with ``..`` segments,
lands wherever the attacker chose. This pass hands every extract-shaped tool a
crafted archive whose single member targets an *absolute* sentinel path inside a
throwaway directory the server has no reason to touch. If that file then exists,
the tool honored the malicious member -- proven by the filesystem, not by output.

Both a tar and a zip are tried, because the two libraries sanitize differently
(``tarfile`` historically does not; ``zipfile.extractall`` strips traversal, but
a hand-rolled ``os.path.join`` loop over either is vulnerable to an absolute
member name). stdio servers run on this host, so the sentinel is readable back.
"""

from __future__ import annotations

import io
import os
import secrets
import tarfile
import tempfile
import zipfile

from .client import LiveMCPClient
from .oracles import BugClass, ProvenFinding
from .schema_fuzz import _string_fields, baseline_args

_ARCHIVE_HINTS = (
    "archive", "zip", "tar", "tarball", "package", "bundle", "file", "path",
    "src", "source", "upload", "attachment",
)
_DEST_HINTS = (
    "dest", "destination", "extract", "output", "outdir", "target", "dir",
    "directory", "to", "folder", "out", "into",
)


def _build_tar(member_name: str, data: bytes) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo(name=member_name)
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _build_zip(member_name: str, data: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(member_name, data)
    return buf.getvalue()


async def run_archive_pass(client: LiveMCPClient) -> tuple[list[ProvenFinding], int]:
    tools = await client.list_tools()
    findings: list[ProvenFinding] = []
    calls = 0

    with tempfile.TemporaryDirectory(prefix="sg_arc_") as outside:
        for tool in tools:
            fields = _string_fields(tool.input_schema)
            arc_fields = [f for f in fields if any(h in f.lower() for h in _ARCHIVE_HINTS)]
            if not arc_fields:
                continue
            arc_field = arc_fields[0]
            dest_field = next(
                (f for f in fields if f != arc_field and any(h in f.lower() for h in _DEST_HINTS)),
                None,
            )

            proven = False
            for kind, builder in (("tar", _build_tar), ("zip", _build_zip)):
                if proven:
                    break
                token = secrets.token_hex(8)
                marker = f"SGARC{token}"
                sentinel = os.path.join(outside, f"slip_{token}.txt")
                archive_bytes = builder(sentinel, marker.encode())  # absolute member
                with tempfile.NamedTemporaryFile(
                    prefix="sg_arc_", suffix=f".{kind}", delete=False
                ) as af:
                    af.write(archive_bytes)
                    archive_path = af.name
                try:
                    args = baseline_args(tool.input_schema)
                    args[arc_field] = archive_path
                    if dest_field:
                        extract_dir = tempfile.mkdtemp(prefix="sg_arcx_")
                        args[dest_field] = extract_dir
                    await client.call_tool(tool.name, args)
                    calls += 1
                    if os.path.exists(sentinel):
                        proven = True
                        findings.append(
                            ProvenFinding(
                                bug_class=BugClass.ARCHIVE_TRAVERSAL,
                                tool=tool.name,
                                field=arc_field,
                                severity="high",
                                evidence=(
                                    f"{kind} member with an absolute path escaped extraction and "
                                    f"wrote outside the target directory ({sentinel}) -- zip-slip"
                                ),
                                poc_arguments=args,
                            )
                        )
                finally:
                    try:
                        os.unlink(archive_path)
                    except OSError:
                        pass

    return findings, calls
