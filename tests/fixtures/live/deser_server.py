"""Deliberately vulnerable target: unsafe deserialization sinks.

- load_yaml:      yaml.unsafe_load -> constructs arbitrary python objects (RCE)
- load_yaml_safe: yaml.safe_load   -> tags are rejected, inert data only
- load_pickle:    pickle.loads     -> __reduce__ shells out (RCE)
- load_json_safe: json.loads       -> data only, no object reconstruction
- ping:           no untrusted input

For testing the live scanner only. Never ship.
"""

from __future__ import annotations

import base64
import json
import pickle

import yaml
from fastmcp import FastMCP

mcp = FastMCP("deser-target")


@mcp.tool()
def load_yaml(config: str) -> str:
    obj = yaml.unsafe_load(config)  # VULN: resolves !!python/object tags
    return f"loaded {type(obj).__name__}"


@mcp.tool()
def load_yaml_safe(config: str) -> str:
    obj = yaml.safe_load(config)  # safe: python/object tags raise, never execute
    return f"loaded {type(obj).__name__}"


@mcp.tool()
def load_pickle(blob: str) -> str:
    obj = pickle.loads(base64.b64decode(blob))  # VULN: arbitrary __reduce__
    return f"loaded {type(obj).__name__}"


@mcp.tool()
def load_json_safe(data: str) -> str:
    obj = json.loads(data)  # safe: pure data, no code paths
    return f"loaded {type(obj).__name__}"


@mcp.tool()
def ping() -> str:
    return "pong"


if __name__ == "__main__":
    mcp.run()
