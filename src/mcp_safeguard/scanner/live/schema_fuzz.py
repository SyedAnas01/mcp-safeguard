"""Schema-aware input generation from a tool's JSON ``inputSchema``.

Byte-fuzzers are blind to MCP's structured, schema'd inputs. This builds a
*valid* baseline argument object from the tool's own schema (so the call gets
past validation and actually reaches the handler), then injects one exploit
payload into one targeted string field at a time. Targeting by field-name hint
(``url`` for SSRF, ``path`` for traversal) keeps the probe count low and the
signal high; with no hint match it falls back to every string field.
"""

from __future__ import annotations

from typing import Any

from .payloads import Probe

_BENIGN = "sg_probe"


def _benign_value(spec: dict[str, Any]) -> Any:
    if "enum" in spec and spec["enum"]:
        return spec["enum"][0]
    if "default" in spec:
        return spec["default"]
    t = spec.get("type")
    if isinstance(t, list):
        t = next((x for x in t if x != "null"), "string")
    if t == "string":
        if spec.get("format") in {"uri", "url"}:
            return "http://example.invalid/sg"
        return _BENIGN
    if t in {"integer", "number"}:
        return 1
    if t == "boolean":
        return False
    if t == "array":
        return []
    if t == "object":
        return {}
    return _BENIGN


def baseline_args(schema: dict[str, Any] | None) -> dict[str, Any]:
    """A schema-valid argument object with benign values for every property."""
    if not schema or not isinstance(schema, dict):
        return {}
    props = schema.get("properties") or {}
    return {name: _benign_value(spec or {}) for name, spec in props.items()}


def _string_fields(schema: dict[str, Any] | None) -> list[str]:
    if not schema:
        return []
    props = schema.get("properties") or {}
    out = []
    for name, spec in props.items():
        t = (spec or {}).get("type")
        if t == "string" or (isinstance(t, list) and "string" in t) or t is None:
            out.append(name)
    return out


def target_fields(schema: dict[str, Any] | None, probe: Probe) -> list[str]:
    fields = _string_fields(schema)
    if not probe.field_hints:
        return fields
    hinted = [f for f in fields if any(h in f.lower() for h in probe.field_hints)]
    return hinted or fields  # fall back to all string fields if no name matches


def inject(baseline: dict[str, Any], field: str, payload: str) -> dict[str, Any]:
    args = dict(baseline)
    args[field] = payload
    return args
