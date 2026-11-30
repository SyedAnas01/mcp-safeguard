"""Thin async MCP client — boots a target server and speaks the real protocol.

stdio transport (command + args + env), which is how the large majority of MCP
servers ship. Boots once, lists tools, calls them many times, tears down
cleanly. Tool output is flattened to text for the oracles.
"""

from __future__ import annotations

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


class LiveMCPClient:
    """Async context manager around a booted stdio MCP server."""

    def __init__(self, command: str, args: list[str] | None = None, env: dict[str, str] | None = None) -> None:
        self._params = StdioServerParameters(command=command, args=args or [], env=env)
        self._stack = AsyncExitStack()
        self._session: ClientSession | None = None

    async def __aenter__(self) -> "LiveMCPClient":
        read, write = await self._stack.enter_async_context(stdio_client(self._params))
        self._session = await self._stack.enter_async_context(ClientSession(read, write))
        await self._session.initialize()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self._stack.aclose()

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
