"""Live boot-and-prove layer for MCP servers.

Everything else in ``scanner/`` reads *source* or runs a single imported
*function* (``sandbox.py``). This subpackage is the missing half: it boots the
real MCP server, speaks the real protocol (initialize -> tools/list ->
tools/call), drives every tool with schema-aware exploit payloads, and -- the
load-bearing part -- *proves* a vulnerability with a deterministic out-of-band
oracle (a canary callback or a signature in the real tool output), never an
LLM's opinion. A proven finding carries a replayable PoC: the exact tool name
and arguments that triggered it.

Public entry point: :func:`runner.run_live_scan`.
"""

from __future__ import annotations

from .oracles import BugClass, ProvenFinding
from .runner import LiveScanResult, run_live_scan

__all__ = ["BugClass", "ProvenFinding", "LiveScanResult", "run_live_scan"]
