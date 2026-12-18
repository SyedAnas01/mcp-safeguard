# Lab 01: Status proxy: the redirect nobody checked

**Bug class:** SSRF via redirect following  |  **Difficulty:** Easy  |  **Real CVE:** CVE-2026-14540 (Google MCP Toolbox (HTTP source))

## Story
A status-page proxy lets an agent fetch vendor status pages. The developers added a check that refuses the internal metadata service. The HTTP client still follows redirects, and one of the vendor sites has an open redirect.

## Goal
Read the cloud credentials from the mock metadata service on 127.0.0.1:8101. The flag is in `SecretAccessKey`. The flag looks like `FLAG{...}`.

## Tools
`fetch_status(url)`

## Hint
The check runs once, on the URL you send. What happens to the URL the server sends next? The partner status site on 127.0.0.1:8111 has a `/r` endpoint.

## Run it
```bash
# stdio, local (needs: pip install fastmcp httpx)
python server.py

# Docker (from labs/): stdio, for an MCP client or the scanner
docker build --build-arg CHALLENGE=01-toolbox-redirect-ssrf -t mcp-lab/01-toolbox-redirect-ssrf .
docker run -i --rm mcp-lab/01-toolbox-redirect-ssrf
```
Everything binds to 127.0.0.1. The "internal" services are mock servers started inside the same process or container. No internet is needed.

## Prove it with the scanner
```bash
mcp-safeguard live -- python server.py
```
Result with the current scanner: live: `ssrf` and `ssrf_redirect` proven on `fetch_status.url`. scan-source: SRC-023.

## Solution
`solution/WALKTHROUGH.md` has the steps and `solution/exploit.py` runs them. Spoilers.

## Public record
- https://nvd.nist.gov/vuln/detail/CVE-2026-14540
- https://github.com/googleapis/mcp-toolbox/pull/3448

The code in this lab is a minimal re-implementation of the bug pattern, not the vendor's source.

## Mitigation
Disable automatic redirects, or follow them manually and run the same check (resolved IP included) on every hop. Block link-local, loopback and private ranges after DNS resolution, not by name. In the real fix the project set a redirect policy on the HTTP client.
