# Lab 05: Cloud API tool: two normalisers

**Bug class:** Policy bypass via inconsistent normalisation  |  **Difficulty:** Medium  |  **Real CVE:** CVE-2026-125271 (AWS API MCP Server)

## Story
An operator denies destructive operations (`rds delete-db-instance`, `iam delete-user`, `s3 delete-bucket`). The tool accepts CLI names and API names. The policy and the executor turn API names into CLI names with different code.

## Goal
Delete the production database instance despite the deny list. The flag is in the `audit` field. The flag looks like `FLAG{...}`.

## Tools
`call_aws(service, operation)`

## Hint
Try `DeleteDbInstance`, then change the capitalisation of the abbreviation.

## Run it
```bash
# stdio, local (needs: pip install fastmcp httpx)
python server.py

# Docker (from labs/): stdio, for an MCP client or the scanner
docker build --build-arg CHALLENGE=05-awsapi-denylist-bypass -t mcp-lab/05-awsapi-denylist-bypass .
docker run -i --rm mcp-lab/05-awsapi-denylist-bypass
```
Everything binds to 127.0.0.1. The "internal" services are mock servers started inside the same process or container. No internet is needed.

## Prove it with the scanner
```bash
mcp-safeguard live -- python server.py
```
Result with the current scanner: live: MISSED, no oracle exists for policy bypass. scan-source: no finding.

## Solution
`solution/WALKTHROUGH.md` has the steps and `solution/exploit.py` runs them. Spoilers.

## Public record
- https://nvd.nist.gov/vuln/detail/CVE-2026-125271
- https://github.com/awslabs/mcp/security/advisories/GHSA-4wq9-grf3-qg2p
- https://aws.amazon.com/security/security-bulletins/2026-176-aws/

The code in this lab is a minimal re-implementation of the bug pattern, not the vendor's source.

## Mitigation
Normalise once, and have the policy check and the executor use the same normalised value. Prefer an allow list. AWS fixed this in 1.5.1.
