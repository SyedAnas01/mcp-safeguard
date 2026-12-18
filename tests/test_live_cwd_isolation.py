"""Regression: the live layer must not leave probe files in the caller's cwd.

Before the fix the booted server inherited the caller's working directory, so a
tool that writes a caller-chosen relative path (the file-write fixture) created
files named after payloads (`; echo SGCMD.. #`, `' OR '1'='1`, `sg_probe`) in
whatever directory `mcp-safeguard live` or the test suite ran from.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

pytest.importorskip("fastmcp")
pytest.importorskip("mcp")

from mcp_safeguard.scanner.live import run_live_scan  # noqa: E402
from mcp_safeguard.scanner.live.client import LiveMCPClient  # noqa: E402

RELWRITE = Path(__file__).parent / "fixtures" / "live" / "relwrite_server.py"


def test_live_run_leaves_caller_cwd_clean(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    res = run_live_scan(command=sys.executable, args=[str(RELWRITE)])
    assert res.tools_scanned >= 1
    assert list(tmp_path.iterdir()) == []


def test_relative_server_path_still_boots_and_cwd_stays_clean(tmp_path, monkeypatch):
    # Relative script path is resolved against the caller's cwd before the server's cwd changes.
    work = tmp_path / "work"
    work.mkdir()
    (work / "server.py").write_text(RELWRITE.read_text())
    monkeypatch.chdir(work)
    res = run_live_scan(command=sys.executable, args=["server.py"])
    assert res.tools_scanned >= 1
    assert sorted(p.name for p in work.iterdir()) == ["server.py"]


async def test_server_really_runs_in_the_temp_workdir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    async with LiveMCPClient(sys.executable, [str(RELWRITE)]) as client:
        await client.call_tool("write_note", {"name": "sg_probe", "content": "x"})
        assert (Path(client._workdir) / "sg_probe").exists()
    assert not (tmp_path / "sg_probe").exists()


async def test_workdir_is_temp_and_removed_after_exit(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    client = LiveMCPClient(sys.executable, [str(RELWRITE)])
    async with client:
        workdir = client._workdir
        assert workdir and os.path.isdir(workdir)
        assert Path(workdir).resolve() != tmp_path.resolve()
    assert not os.path.exists(workdir)
