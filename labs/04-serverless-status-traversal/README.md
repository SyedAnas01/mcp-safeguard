# Lab 04: Deploy status: project name as a path

**Bug class:** Path traversal (read and write of JSON files)  |  **Difficulty:** Easy  |  **Real CVE:** CVE-2026-116635 (AWS Serverless MCP Server)

## Story
A deployment helper stores one JSON status file per project under `deployments/`. The project name comes from the agent.

## Goal
Read `secrets/flag.json`, which sits next to `deployments/`. Then show that `save_deployment_status` can write outside the directory. The flag looks like `FLAG{...}`.

## Tools
`get_deployment_status(project_name)`, `save_deployment_status(project_name, status)`

## Hint
The server adds `.json` for you. You only need a file that already ends in `.json`.

## Run it
```bash
# stdio, local (needs: pip install fastmcp httpx)
python server.py

# Docker (from labs/): stdio, for an MCP client or the scanner
docker build --build-arg CHALLENGE=04-serverless-status-traversal -t mcp-lab/04-serverless-status-traversal .
docker run -i --rm mcp-lab/04-serverless-status-traversal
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
- https://nvd.nist.gov/vuln/detail/CVE-2026-116635
- https://github.com/awslabs/mcp/security/advisories/GHSA-r6mm-377j-qg8m
- https://aws.amazon.com/security/security-bulletins/2026-164-aws/

The code in this lab is a minimal re-implementation of the bug pattern, not the vendor's source.

## Mitigation
Reject names that are not a plain identifier (`^[A-Za-z0-9_-]+$`), and after joining, resolve the path and check it is inside the status directory. AWS fixed this in v0.2.1.
