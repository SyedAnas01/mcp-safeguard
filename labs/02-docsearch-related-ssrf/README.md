# Lab 02: Docs search: the tool that forgot

**Bug class:** SSRF (missing validation on one tool)  |  **Difficulty:** Easy  |  **Real CVE:** CVE-2026-139902 (JPMorgan payments Documentation-Search MCP)

## Story
A documentation server exposes `search_docs`, `get_page` and `related`. `get_page` only fetches pages on the docs host. `related` also takes a URL.

## Goal
Read the metadata service credentials on 127.0.0.1:8102. The flag is in `SecretAccessKey`. The flag looks like `FLAG{...}`.

## Tools
`search_docs(query)`, `get_page(url)`, `related(url)`

## Hint
Compare how the three tools treat their `url` argument. Prompt injection in a page the agent reads is enough to choose that argument.

## Run it
```bash
# stdio, local (needs: pip install fastmcp httpx)
python server.py

# Docker (from labs/): stdio, for an MCP client or the scanner
docker build --build-arg CHALLENGE=02-docsearch-related-ssrf -t mcp-lab/02-docsearch-related-ssrf .
docker run -i --rm mcp-lab/02-docsearch-related-ssrf
```
Everything binds to 127.0.0.1. The "internal" services are mock servers started inside the same process or container. No internet is needed.

## Prove it with the scanner
```bash
mcp-safeguard live -- python server.py
```
Result with the current scanner: live: `ssrf` proven on `related.url` only; `get_page` is correctly not flagged. scan-source: SRC-023.

## Solution
`solution/WALKTHROUGH.md` has the steps and `solution/exploit.py` runs them. Spoilers.

## Public record
- https://nvd.nist.gov/vuln/detail/CVE-2026-139902
- https://github.com/jpmorgan-payments/ai/pull/19
- https://github.com/jpmorgan-payments/ai/commit/cc72482c957151b74ce9d012ba6b3072b88e3afb

The code in this lab is a minimal re-implementation of the bug pattern, not the vendor's source.

## Mitigation
Put the domain check in one helper that every URL-taking tool must call, and add a test that iterates over all tools with a URL parameter. Add egress filtering so the server cannot reach internal ranges at all.
