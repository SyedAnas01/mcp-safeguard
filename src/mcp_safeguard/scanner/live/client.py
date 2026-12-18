"""Thin async MCP client — boots a target server and speaks the real protocol.

stdio transport (command + args + env), which is how the large majority of MCP
servers ship. Boots once, lists tools, calls them many times, tears down
cleanly. Tool output is flattened to text for the oracles.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


@dataclass
class ToolSpec:
    name: str
    description: str
    input_schema: dict[str, Any]
    annotations: dict[str, Any] = field(default_factory=dict)


@dataclass
class ResourceSpec:
    name: str
    uri: str
    description: str = ""


@dataclass
class CallOutcome:
    text: str
    is_error: bool


def _flatten(content: Any) -> str:
    parts: list[str] = []
    for block in content or []:
        text = getattr(block, "text", None)
        if text is not None:
            parts.append(str(text))
        else:
            parts.append(str(getattr(block, "data", block)))
    return "\n".join(parts)


def _absolutize(value: str) -> str:
    """Make an existing relative file/dir path absolute; leave anything else untouched."""
    if value and not os.path.isabs(value) and not value.startswith("-") and os.path.exists(value):
        return os.path.abspath(value)
    return value


class LiveMCPClient:
    """Async context manager around a booted stdio MCP server."""

    def __init__(self, command: str, args: list[str] | None = None, env: dict[str, str] | None = None) -> None:
        # The booted server gets its own throwaway working directory. Without
        # this it inherits the caller's cwd, and probes whose payloads end up
        # as file names (`; echo SGCMD.. #`, `' OR '1'='1`, `sg_probe`, ...)
        # litter that directory. Relative paths in the command/args are made
        # absolute first so the server still starts after the cwd change.
        self._command = _absolutize(command) if os.sep in command else command
        self._args = [_absolutize(a) for a in (args or [])]
        self._env = env
        self._workdir: str | None = None
        self._stack = AsyncExitStack()
        self._session: ClientSession | None = None

    async def __aenter__(self) -> LiveMCPClient:
        self._workdir = tempfile.mkdtemp(prefix="sg_live_cwd_")
        params = StdioServerParameters(command=self._command, args=self._args, env=self._env, cwd=self._workdir)
        # The target's stderr (its own logs and tracebacks for every rejected
        # probe) goes to a file, not the terminal; it is shown only if boot fails.
        errlog_path = os.path.join(self._workdir, ".sg_server_stderr")
        errlog = self._stack.enter_context(open(errlog_path, "w+"))  # noqa: SIM115
        try:
            read, write = await self._stack.enter_async_context(stdio_client(params, errlog=errlog))
            self._session = await self._stack.enter_async_context(ClientSession(read, write))
            await self._session.initialize()
        except BaseException as exc:
            errlog.flush()
            try:
                tail = open(errlog_path).read()[-800:].strip()  # noqa: SIM115
            except OSError:
                tail = ""
            if tail:
                exc.add_note(f"server stderr:\n{tail}")
            await self.__aexit__()
            raise
        return self

    async def __aexit__(self, *_exc: object) -> None:
        try:
            await self._stack.aclose()
        finally:
            if self._workdir:
                shutil.rmtree(self._workdir, ignore_errors=True)

    async def list_tools(self) -> list[ToolSpec]:
        assert self._session is not None
        result = await self._session.list_tools()
        specs: list[ToolSpec] = []
        for tool in result.tools:
            schema = getattr(tool, "input_schema", None)
            if schema is None:
                schema = getattr(tool, "inputSchema", None)
            ann = getattr(tool, "annotations", None)
            if ann is not None and hasattr(ann, "model_dump"):
                ann = ann.model_dump(exclude_none=True)
            specs.append(
                ToolSpec(
                    name=tool.name,
                    description=getattr(tool, "description", "") or "",
                    input_schema=dict(schema or {}),
                    annotations=dict(ann or {}),
                )
            )
        return specs

    async def list_resources(self) -> list[ResourceSpec]:
        """Enumerate resources; empty if the server exposes none / lacks the capability."""
        assert self._session is not None
        try:
            result = await self._session.list_resources()
        except Exception:
            return []
        specs: list[ResourceSpec] = []
        for res in getattr(result, "resources", None) or []:
            specs.append(
                ResourceSpec(
                    name=getattr(res, "name", "") or "",
                    uri=str(getattr(res, "uri", "") or ""),
                    description=getattr(res, "description", "") or "",
                )
            )
        return specs

    async def read_resource(self, uri: str) -> str:
        """Read a resource's text content; empty on any failure."""
        assert self._session is not None
        try:
            result = await self._session.read_resource(uri)
        except Exception:
            return ""
        parts: list[str] = []
        for block in getattr(result, "contents", None) or []:
            text = getattr(block, "text", None)
            if text is not None:
                parts.append(str(text))
        return "\n".join(parts)

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallOutcome:
        assert self._session is not None
        try:
            result = await self._session.call_tool(name, arguments)
        except Exception as exc:  # a crash/exception is a failed probe, not a proof
            return CallOutcome(text=f"<call-error: {type(exc).__name__}: {exc}>", is_error=True)
        is_error = getattr(result, "is_error", None)
        if is_error is None:
            is_error = getattr(result, "isError", False)
        return CallOutcome(text=_flatten(result.content), is_error=bool(is_error))
