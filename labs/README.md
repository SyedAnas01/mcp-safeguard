# MCP security labs

Seven small, deliberately vulnerable MCP servers. Each one re-implements the code shape of a real, fixed, publicly disclosed CVE found by the mcp-safeguard author. Every lab is solvable by hand (read the flag) and some are provable with `mcp-safeguard live`.

These servers are vulnerable on purpose. Run them only on your own machine or in the provided containers. They bind to 127.0.0.1, the "cloud metadata" targets are mock services inside the same process, and nothing needs the internet.

| # | Lab | Bug class | CVE | Difficulty | `live` result |
|---|-----|-----------|-----|------------|---------------|
| 01 | [toolbox-redirect-ssrf](01-toolbox-redirect-ssrf) | SSRF via redirect following | CVE-2026-14540 (Google MCP Toolbox) | Easy | proven (`ssrf`, `ssrf_redirect`) |
| 02 | [docsearch-related-ssrf](02-docsearch-related-ssrf) | SSRF, validation missing on one tool | CVE-2026-139902 (JPMorgan docs-search MCP) | Easy | proven (`ssrf` on `related`) |
| 03 | [dataservice-stored-ssrf](03-dataservice-stored-ssrf) | Stored (second-order) SSRF | CVE-2026-142159 (datagouv-mcp) | Medium | missed |
| 04 | [serverless-status-traversal](04-serverless-status-traversal) | Path traversal, JSON read and write | CVE-2026-116635 (AWS Serverless MCP) | Easy | missed |
| 05 | [awsapi-denylist-bypass](05-awsapi-denylist-bypass) | Policy bypass, inconsistent normalisation | CVE-2026-125271 (AWS API MCP) | Medium | missed (no oracle) |
| 06 | [bulkexport-graphql-injection](06-bulkexport-graphql-injection) | GraphQL query injection | CVE-2026-97228 (Rapid7 Bulk Export MCP) | Medium | missed (no oracle) |
| 07 | [session-settings-reflection](07-session-settings-reflection) | Unsafe reflection, RCE | CVE-2026-142487 (joinly) | Medium | missed (no oracle) |

`live` results are from `./verify.sh` on 2026-12-17 against the working tree (mcp-safeguard 0.11.0). They are a record of what the scanner does today, not a goal the labs were tuned to. The misses are useful: each one is a concrete oracle or probe the scanner could grow.

## Why each miss happens

- **03** The stateful pass plants `marker (ref: url)` into each string field, which is not a valid URL for `machine_documentation_url`, and its read phase never reuses the id returned by the register tool. Both would have to change to prove stored SSRF through an id-keyed catalog.
- **04** `project_name` matches none of the path-field hints, and the traversal oracle looks for `/etc/passwd` content while the tool only reads files ending in `.json`.
- **05** Policy bypass has no oracle. Static scanning finds nothing either.
- **06** No GraphQL probe. A quote in `export_id` gives a syntax error that the SQL oracle does not match.
- **07** No reflection probe. `settings` receives YAML and pickle payloads, which fail `json.loads` before reaching `_resolve`.

## Quick start

```bash
pip install fastmcp httpx mcp-safeguard
cd 01-toolbox-redirect-ssrf
python server.py                 # stdio MCP server, point any MCP client or the scanner at it
mcp-safeguard live -- python server.py
python solution/exploit.py       # spoilers
```

Each server reads its flag from its own `FLAG` file. The flags are fixed strings, so this is a teaching lab, not a competition platform.

## Docker

```bash
# all labs over HTTP, host ports 127.0.0.1:8201-8207  (lab N at http://127.0.0.1:820N/mcp)
docker compose up --build

# one lab over stdio, for an MCP client
docker build --build-arg CHALLENGE=02-docsearch-related-ssrf -t mcp-lab/02-docsearch-related-ssrf .
docker run -i --rm mcp-lab/02-docsearch-related-ssrf
```

Inside the container the HTTP server binds 0.0.0.0 because Docker publishing needs it. The published ports are limited to 127.0.0.1 on the host. The containers drop all capabilities and run as a non-root user. They are not egress-filtered, so run them on a machine where reaching the internet from a container is acceptable, or add your own network rules.

## Verify

```bash
./verify.sh            # run servers directly with Python
./verify.sh --docker   # build images, run exploit and scanner against them
./verify.sh --strict   # fail if a lab marked "expect proven" is missed
```

For each lab it runs the exploit (checks the flag comes back) and `mcp-safeguard live` (lists the bug classes it proved). Env: `PYTHON`, `SAFEGUARD`. In `--docker` mode the scanner runs inside the container, because the scanner's callback listener binds 127.0.0.1 and a container cannot reach the host's loopback. It mounts this checkout's `src/` over the PyPI copy so the working tree is what gets tested.

## Layout

```
labs/
  common/labkit.py, solve.py     shared helpers (flags, mock services, transport, exploit client)
  NN-name/server.py FLAG README.md Dockerfile-arg  solution/{exploit.py,WALKTHROUGH.md}
  Dockerfile  docker-compose.yml  verify.sh
```
