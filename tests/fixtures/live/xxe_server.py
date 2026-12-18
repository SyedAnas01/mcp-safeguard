"""A server that parses XML, for the XXE oracle.

- ``parse_xml`` enables external general entities, so a declared SYSTEM entity
  is fetched when the document is parsed (vulnerable).
- ``parse_xml_safe`` leaves external entities disabled (must stay clean).
- ``ping`` is benign.

Stdlib only: xml.sax with feature_external_ges toggled.
"""

from __future__ import annotations

import io
import xml.sax
from xml.sax.handler import feature_external_ges

from fastmcp import FastMCP

mcp = FastMCP("xxe-target")


class _Collect(xml.sax.ContentHandler):
    def __init__(self) -> None:
        self.text: list[str] = []

    def characters(self, content: str) -> None:
        self.text.append(content)


def _parse(xml_data: str, external: bool) -> str:
    parser = xml.sax.make_parser()
    parser.setFeature(feature_external_ges, external)
    handler = _Collect()
    parser.setContentHandler(handler)
    try:
        parser.parse(io.StringIO(xml_data))
    except Exception as exc:  # malformed / blocked entity -> report, don't crash
        return f"parse-error: {exc}"
    return "".join(handler.text)


@mcp.tool
def parse_xml(xml_data: str) -> str:
    """Parse an XML document and return its text content."""
    return _parse(xml_data, external=True)  # resolves external entities


@mcp.tool
def parse_xml_safe(xml_data: str) -> str:
    """Parse an XML document with external entities disabled."""
    return _parse(xml_data, external=False)


@mcp.tool
def ping() -> str:
    """Benign health check."""
    return "pong"


if __name__ == "__main__":
    mcp.run()
