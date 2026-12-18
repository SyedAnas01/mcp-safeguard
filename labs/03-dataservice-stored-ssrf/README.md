# Lab 03: Open-data catalog: the URL the producer chose

**Bug class:** Stored (second-order) SSRF  |  **Difficulty:** Medium  |  **Real CVE:** CVE-2026-142159 (datagouv-mcp)

## Story
An open-data catalog lets producers publish dataservices with a link to their OpenAPI spec. A consumer tool fetches that spec for the agent. Anyone can be a producer.

## Goal
Read the metadata service credentials on 127.0.0.1:8103 through the spec tool. The flag looks like `FLAG{...}`.

## Tools
`register_dataservice(title, machine_documentation_url)`, `search_dataservices(query)`, `get_dataservice_openapi_spec(dataservice_id)`

## Hint
Two steps: plant, then trigger. Nothing validates the URL at either step.

## Run it
```bash
# stdio, local (needs: pip install fastmcp httpx)
python server.py

# Docker (from labs/): stdio, for an MCP client or the scanner
docker build --build-arg CHALLENGE=03-dataservice-stored-ssrf -t mcp-lab/03-dataservice-stored-ssrf .
docker run -i --rm mcp-lab/03-dataservice-stored-ssrf
```
Everything binds to 127.0.0.1. The "internal" services are mock servers started inside the same process or container. No internet is needed.

## Prove it with the scanner
```bash
mcp-safeguard live -- python server.py
```
Result with the current scanner: live: MISSED (see labs/README.md for why). scan-source: no finding.

## Solution
`solution/WALKTHROUGH.md` has the steps and `solution/exploit.py` runs them. Spoilers.

## Public record
- https://nvd.nist.gov/vuln/detail/CVE-2026-142159
- https://github.com/datagouv/datagouv-mcp/pull/126
- https://github.com/datagouv/datagouv-mcp/commit/52d5157a08a068386151aeee2a0c8a3243a54047

The code in this lab is a minimal re-implementation of the bug pattern, not the vendor's source.

## Mitigation
Validate producer URLs at fetch time (scheme, resolved IP, no redirects to private ranges), fetch through an egress proxy, and only return bodies that parse as the expected OpenAPI document.
