# Six MCP servers that fetched whatever address they were handed

<!-- For cognivators.com. Byline below. Target 1,000-1,600 words. Every fact comes from a CVE record (cveawg.mitre.org, read 2026-12-17), a vendor PR, or a command run on 0.12.0. -->

*Syed Anas Mohiuddin, Cognivators*

On data.gouv.fr, any registered data producer can set a field called `machine_documentation_url`. The French government's MCP server fetched that URL from its own host whenever a model asked for the dataservice's OpenAPI spec. Point the field at `http://169.254.169.254/latest/meta-data/` and the server's network position becomes the attacker's. The CVE record says the attacker can scan internal ports and retrieve JSON or YAML responses from loopback, private and cloud metadata addresses ([CVE-2026-142159](https://www.cve.org/CVERecord?id=CVE-2026-142159), fixed in 1.0.0).

This is server-side request forgery ([CWE-918](https://cwe.mitre.org/data/definitions/918.html)), the confused deputy problem applied to outbound requests. The bug class is old, and others have already written about it in MCP: the MCP specification's [security best practices](https://modelcontextprotocol.io/specification/draft/basic/security_best_practices) cover SSRF during OAuth metadata discovery, the Cloud Security Alliance [analysed the Grafana MCP server](https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-server-identity-ssrf-20260908-csa-styl/) as a confused deputy, and Bishop Fox [wrote about SSRF and token passthrough](https://bishopfox.com/blog/otto-support-ssrf-token-passthrough-with-mcp) in MCP servers. This post adds six fixed cases from my own reports in six unrelated codebases, one detail that keeps recurring (the address often never comes from the model), and a way to prove the bug in your own server.

## The pattern

The server runs inside a network the attacker cannot reach. The model talks to the attacker, directly or through a page, an email or a catalog entry it reads. If any tool fetches an address that person can influence, the attacker borrows the server's badge.

Three details repeat across the cases:

1. **The address need not come from the model.** At data.gouv.fr it sat in a catalog field a stranger registered. The model never chose it.
2. **One check on the string is not a defence.** A redirect can land on an internal host. DNS can answer differently at check time and at connect time.
3. **The response goes back to the model.** The attacker reads what the server fetched.

This is the confused deputy problem with a model in the middle. The server holds the authority, the caller picks the target, and nothing compares the two.

## Six cases

Each CVE record credits me as finder. CVE-2026-138030 also credits PhinehasNarh. Dates are the `datePublished` in the CVE record, and fixed versions come from the record's affected-version data or the fix commit it links.

| Vendor and product | CVE | Fixed in | Published |
|---|---|---|---|
| Google, MCP Toolbox for Databases | [CVE-2026-14540](https://www.cve.org/CVERecord?id=CVE-2026-14540) | 1.5.0 | 2026-07-31 |
| JPMorgan Chase, Documentation-Search MCP server | [CVE-2026-139902](https://www.cve.org/CVERecord?id=CVE-2026-139902) | commit cc72482 | 2026-11-30 |
| data.gouv.fr, datagouv-mcp | [CVE-2026-142159](https://www.cve.org/CVERecord?id=CVE-2026-142159) | 1.0.0 | 2026-12-02 |
| mcp-video-analyzer | [CVE-2026-138033](https://www.cve.org/CVERecord?id=CVE-2026-138033) | 0.10.1 | 2026-11-27 |
| SylphxAI pdf-reader-mcp | [CVE-2026-138030](https://www.cve.org/CVERecord?id=CVE-2026-138030) | 3.2.0 (3.1.x line), 3.0.15 (3.0.x line) | 2026-11-27 |
| Wazuh-MCP-Server | [CVE-2026-138029](https://www.cve.org/CVERecord?id=CVE-2026-138029) | commit 2bbfe12 | 2026-11-27 |

CVSS ratings run from 2.3 Low to 8.0 High. The two Low entries are Low because exploitation needs user interaction and high complexity, not because the bug is rare.

**Google MCP Toolbox.** The generic HTTP source had no redirect policy and no destination IP check. A crafted path parameter triggered an open redirect and the server followed it to internal endpoints. The fix added an SSRF guard that blocks DNS rebinding and lets operators set allowed and blocked ranges ([googleapis/mcp-toolbox#3448](https://github.com/googleapis/mcp-toolbox/pull/3448), merged 2026-06-18, shipped in the 1.5.0 release of the same day).

**JPMorgan Chase Documentation-Search.** `read_documentation()` enforced a domain allowlist. `related()` fetched the same kind of URL with none. Two tools, one fetch path, one check missing. The fix routes both through one validator that also re-checks every redirect hop ([jpmorgan-payments/ai#19](https://github.com/jpmorgan-payments/ai/pull/19)).

**datagouv-mcp.** The opening case. The fix validates the connection address and re-checks each redirect ([datagouv-mcp#126](https://github.com/datagouv/datagouv-mcp/pull/126)).

**mcp-video-analyzer.** Any `http(s)` URL ending in a video extension was fetched, directly or through redirects, so a prompt-injected `get_frames` call could reach loopback and metadata addresses ([GHSA-hpmc-4g74-v53v](https://github.com/guimatheus92/mcp-video-analyzer/security/advisories/GHSA-hpmc-4g74-v53v)).

**pdf-reader-mcp.** The loader validated the resolved address, then called `fetch()`, which resolved the name again. An attacker who controls DNS answers public at check time and internal at connect time. This is CWE-367, a check-then-use race ([GHSA-5r2f-7788-qp8v](https://github.com/SylphxAI/anymd/security/advisories/GHSA-5r2f-7788-qp8v)).

**Wazuh-MCP-Server.** The `blueteam_check_webshell` tool validated URLs but accepted any DNS hostname without resolving it. A name that points at loopback passed ([GHSA-pw2j-pj4h-f5vg](https://github.com/INFOKOM-KI/Wazuh-MCP-Server/security/advisories/GHSA-pw2j-pj4h-f5vg)).

Two relatives sit outside the table. Agenta, an LLM platform and not an MCP server, let a workspace member set a revision URL and capture the secret-resolve token attached to the call ([CVE-2026-123786](https://www.cve.org/CVERecord?id=CVE-2026-123786), fixed in 0.122.5, published 2026-11-06; co-credited to William Goodfellow and Bandana of HackWitHer and APIsec Research Labs). PinePaper MCP is the same class ([CVE-2026-137188](https://www.cve.org/CVERecord?id=CVE-2026-137188), fixed in 1.6.22). GitHub's record has no credits field, so my credit as reporter is in the advisory, [GHSA-r32g-3hfv-h4jj](https://github.com/pinepaper/mcp-server/security/advisories/GHSA-r32g-3hfv-h4jj).

## Why it keeps happening

Tools get written on a laptop, where fetching any URL is the feature. They get deployed inside a VPC, where the same line reaches the metadata service. Four of the six cases had some validation. Google, pdf-reader and Wazuh checked once and fetched later. JPMorgan checked one tool and forgot the other. The validation existed. The check and the fetch did not line up.

## The bug and the fix

```python
@mcp.tool()
async def fetch_status(url: str) -> str:
    async with httpx.AsyncClient(follow_redirects=True) as c:
        return (await c.get(url)).text[:2000]
```

On a laptop this is fine. In a VPC, `url` can be `http://169.254.169.254/latest/meta-data/`.

```python
def check(url: str) -> None:
    u = urlparse(url)
    if u.scheme not in ("http", "https") or u.username:
        raise ValueError("blocked scheme or credentials")
    for *_, sa in socket.getaddrinfo(u.hostname, u.port or 443):
        if not ipaddress.ip_address(sa[0]).is_global:
            raise ValueError("blocked address")

@mcp.tool()
async def fetch_status(url: str) -> str:
    async with httpx.AsyncClient(follow_redirects=False) as c:
        for _ in range(5):
            check(url)
            r = await c.get(url)
            if not r.is_redirect:
                return r.text[:2000]
            url = str(r.next_request.url)
    raise ValueError("too many redirects")
```

Three rules: allow only what you mean to fetch, refuse non-global addresses, and check every redirect hop. This sketch still resolves the name twice, which is the pdf-reader bug. Closing it needs a transport that connects to the address you checked. Use a maintained SSRF library for that part.

## Test your own server

`live` boots your server over stdio, calls every tool with probe payloads, and reports only the bugs it proves with a deterministic oracle. For SSRF the oracle is a canary listener on your machine: the finding exists only if your server called it. No LLM is involved. Each finding carries a replayable call.

```bash
pipx install mcp-safeguard
mcp-safeguard live -- python server.py
```

Or without installing: `uvx mcp-safeguard live -- python server.py`. On lab 01 it prints:

```
Live scan: 1 tools, 23 probes, 2 PROVEN
  [HIGH]  LIVE-SSRF    ssrf proven on fetch_status.url
          Evidence:    canary hit: GET /c/3c9bc7b1bab817f8 from server-under-test
          PoC:         fetch_status({"url": "http://127.0.0.1:58936/c/3c9bc7b1bab817f8"})
```

Besides SSRF, `live` proves command injection, path traversal, SQL injection, file write, template injection, XXE, deserialization and archive traversal. The static mode, `scan-source`, reads your source tree and flags the check-then-fetch shapes above.

## The lab, and a scoreboard

`labs/` holds seven vulnerable MCP servers rebuilt from fixed public CVEs. Each has a flag and a written solution. They bind to 127.0.0.1 and need no internet.

`live` proves 2 of the 7: lab 01 (the Google redirect) and lab 02 (the JPMorgan `related()` bug). It misses 03 (stored SSRF, the data.gouv.fr shape), 04 (path traversal through a project name), 05 (a denylist bypass), 06 (GraphQL injection) and 07 (unsafe reflection). I am treating that as a scoreboard the tool is built against. If you can write a probe or an oracle that proves one of the five, send a pull request.

## Limits

- `live` found 2 of 7 on the lab set. A clean run means nothing was proven. It does not mean the server is safe.
- It tests the bug classes it has oracles for, and only what a stdio launch exposes.
- `scan-source` is noisy on some repositories. It has produced false HIGH findings on public-data lookups. Treat its output as leads and `live` output as proof.
- I did not run a registry-wide study for this post. Six cases are the ones I found and reported, not a measured rate.

## Thanks

To the maintainers at Google, JPMorgan Chase, data.gouv.fr, SylphxAI, INFOKOM-KI, mcp-video-analyzer, Agenta and PinePaper who shipped the fixes. To VulnCheck and GitHub for assigning the IDs. To PhinehasNarh, William Goodfellow and Bandana for co-finding.

Code and labs: [github.com/SyedAnas01/mcp-safeguard](https://github.com/SyedAnas01/mcp-safeguard) (MIT). Syed Anas Mohiuddin is an independent security researcher and the maintainer of mcp-safeguard.
