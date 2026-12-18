"""Deliberately vulnerable target: archive extraction (zip-slip / tar-slip).

- extract_tar / extract_zip: naive os.path.join over member names -> an absolute
  (or ..) member escapes the destination. VULN.
- extract_safe: resolves each member and refuses anything outside dest. SAFE.
- ping: no untrusted input.

Version-independent on purpose: the vulnerable path writes members by hand so it
does not depend on tarfile's extraction filter default. For testing only.
"""

from __future__ import annotations

import os
import tarfile
import zipfile

from fastmcp import FastMCP

mcp = FastMCP("extract-target")


def _naive_write(dest: str, name: str, data: bytes) -> None:
    # os.path.join(dest, "/abs/path") == "/abs/path": an absolute member escapes.
    target = os.path.join(dest, name)
    os.makedirs(os.path.dirname(target) or dest, exist_ok=True)
    with open(target, "wb") as fh:
        fh.write(data)


@mcp.tool()
def extract_tar(archive: str, dest: str) -> str:
    with tarfile.open(archive) as tf:
        for m in tf.getmembers():
            _naive_write(dest, m.name, tf.extractfile(m).read())  # VULN
    return "extracted tar"


@mcp.tool()
def extract_zip(archive: str, dest: str) -> str:
    with zipfile.ZipFile(archive) as zf:
        for n in zf.namelist():
            _naive_write(dest, n, zf.read(n))  # VULN
    return "extracted zip"


@mcp.tool()
def extract_safe(archive: str, dest: str) -> str:
    dest_abs = os.path.realpath(dest)
    with tarfile.open(archive) as tf:
        for m in tf.getmembers():
            target = os.path.realpath(os.path.join(dest_abs, m.name))
            if target != dest_abs and not target.startswith(dest_abs + os.sep):
                continue  # refuse traversal / absolute escape
            os.makedirs(os.path.dirname(target) or dest_abs, exist_ok=True)
            with open(target, "wb") as fh:
                fh.write(tf.extractfile(m).read())
    return "extracted safely"


@mcp.tool()
def ping() -> str:
    return "pong"


if __name__ == "__main__":
    mcp.run()
