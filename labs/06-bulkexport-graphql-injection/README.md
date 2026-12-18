# Lab 06: Bulk export: the id that closed the string

**Bug class:** GraphQL query injection  |  **Difficulty:** Medium  |  **Real CVE:** CVE-2026-97228 (Rapid7 Bulk Export MCP)

## Story
An export helper checks the status of bulk exports by formatting the id into a GraphQL document. The backend also has an `internalSettings` root field that the tools never ask for.

## Goal
Make one tool call that returns `internalSettings.apiNote`. The flag looks like `FLAG{...}`.

## Tools
`check_export_status(export_id)`, `download_export(export_id)`

## Hint
Close the string, close the selection, add your own root field, then reopen a string so the original text still parses.

## Run it
```bash
# stdio, local (needs: pip install fastmcp httpx)
python server.py

# Docker (from labs/): stdio, for an MCP client or the scanner
docker build --build-arg CHALLENGE=06-bulkexport-graphql-injection -t mcp-lab/06-bulkexport-graphql-injection .
docker run -i --rm mcp-lab/06-bulkexport-graphql-injection
```
Everything binds to 127.0.0.1. The "internal" services are mock servers started inside the same process or container. No internet is needed.

## Prove it with the scanner
```bash
mcp-safeguard live -- python server.py
```
Result with the current scanner: live: MISSED, no GraphQL oracle. scan-source: no finding.

## Solution
`solution/WALKTHROUGH.md` has the steps and `solution/exploit.py` runs them. Spoilers.

## Public record
- https://nvd.nist.gov/vuln/detail/CVE-2026-97228
- https://github.com/rapid7/rapid7-bulk-export-mcp/releases/tag/v0.6.2

The code in this lab is a minimal re-implementation of the bug pattern, not the vendor's source.

## Mitigation
Pass `export_id` as a GraphQL variable (`query($id: ID!) { export(id: $id) { ... } }`) and validate its format. The real fix shipped in v0.6.2. Note the real impact stays within the operator's own API scope.
