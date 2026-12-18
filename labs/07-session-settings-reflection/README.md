# Lab 07: Meeting agent: settings that import code

**Bug class:** Unsafe reflection (RCE)  |  **Difficulty:** Medium  |  **Real CVE:** CVE-2026-142487 (joinly)

## Story
A meeting agent builds its speech-to-text and text-to-speech providers from a settings blob. Known names map to classes. Anything else is treated as a Python import path. In joinly the blob arrived in an HTTP header; here it is a tool argument so stdio clients and the scanner can reach it.

## Goal
Run a command in the container and read `FLAG` from the server's working directory. The flag looks like `FLAG{...}`.

## Tools
`start_session(meeting_url, settings)`

## Hint
Which standard-library callables take keyword arguments and give you a result back?

## Run it
```bash
# stdio, local (needs: pip install fastmcp httpx)
python server.py

# Docker (from labs/): stdio, for an MCP client or the scanner
docker build --build-arg CHALLENGE=07-session-settings-reflection -t mcp-lab/07-session-settings-reflection .
docker run -i --rm mcp-lab/07-session-settings-reflection
```
Everything binds to 127.0.0.1. The "internal" services are mock servers started inside the same process or container. No internet is needed.

## Prove it with the scanner
```bash
mcp-safeguard live -- python server.py
```
Result with the current scanner: live: MISSED, no reflection oracle. scan-source: no finding.

## Solution
`solution/WALKTHROUGH.md` has the steps and `solution/exploit.py` runs them. Spoilers.

## Public record
- https://nvd.nist.gov/vuln/detail/CVE-2026-142487
- https://github.com/joinly-ai/joinly/pull/183
- https://github.com/joinly-ai/joinly/commit/0e420f5c9b680c189c3d5ccf8828a9fe9b5e29bc

The code in this lab is a minimal re-implementation of the bug pattern, not the vendor's source.

## Mitigation
Resolve provider names only through a fixed registry and reject everything else. Never import or call a name taken from a request. joinly fixed this in v0.5.4.
