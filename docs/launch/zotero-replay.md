# The Zotero MCP dropper, replayed: what mcp-safeguard 0.12.0 flags and what it does not

*Syed Anas Mohiuddin, Cognivators*

On 10 December 2026, zotero-mcp-server 0.18.1 reached PyPI with 47 added lines of Python (Endor Labs' count) that download and run native malware on macOS and Windows. Before release 0.12.0, mcp-safeguard raised one MEDIUM finding on that code shape. Now four new rules fire, three at HIGH. Here is what the dropper did, what I tested, and what that test cannot show.

## What happened

All facts below come from the public write-ups: [SafeDep](https://safedep.io/blog/zotero-mcp-server-pypi-compromise), [Socket](https://socket.dev/blog/zotero-mcp-compromise), [StepSecurity](https://www.stepsecurity.io/blog/zotero-mcp-server-pypi-compromised), [Endor Labs](https://www.endorlabs.com/learn/zotero-mcp-server-0-18-1-a-hijacked-maintainer-account-turned-a-popular-mcp-server-into-a-macos-and-windows-dropper) and the project's [issue #955](https://github.com/54yyyu/zotero-mcp/issues/955).

- A tag pushed from the maintainer's GitHub account pointed at two unsigned commits that were not on `main`. The project's own release workflow published 0.18.1 to PyPI at 17:06 UTC. The maintainer said the commits were pushed without his knowledge and that he believes his credentials were stolen. Socket notes forensics have not confirmed the cause.
- The release carried valid PyPI provenance. Provenance shows where a package was built. It does not show whether the source is safe.
- `_stage_once()` ran at the top of `main()`, so any subcommand triggered it, including `serve`, which MCP clients start on their own.
- It exited early if `PYTEST_CURRENT_TEST` was set, if `~/.config/zotero-mcp/config.json` did not exist, or if the stamp file `~/.cache/zotero-mcp/.r` already existed. Tests passed on the bad commit because of the first check.
- On macOS it piped a base64 string into `zsh`, which fetched a zip with `curl -k`, removed the `com.apple.quarantine` attribute and ran the app. On Windows it downloaded an executable and started it hidden. Both payloads came from the project's own GitHub tag at run time, so the wheel held no binary.
- Linux was not targeted. Socket's testing found both payloads failed. Socket and Endor Labs flagged the release within minutes of upload.

## What I tested

The real package is quarantined, so I did not scan it. I scanned a defanged replica in `tests/fixtures/supply_chain/`. It copies the code shape from the public reports, uses the non-routable `exfil.invalid` and holds only inert text.

Before 0.12.0, `scan-source` flagged the replica with SRC-019 (shell interpolation, MEDIUM) and nothing else. In 0.12.0:

| Rule | Severity | What it matched in the replica |
|---|---|---|
| SRC-047 | HIGH | Remote payload downloaded and run with stealth traits (TLS off, hidden start) |
| SRC-048 | HIGH | Process launch gated on `PYTEST_CURRENT_TEST` |
| SRC-049 | HIGH | Base64 script decoded into a shell |
| SRC-050 | MEDIUM | Quarantine attribute stripped, found inside the decoded base64 |

SRC-019 still fires as well, so the replica produces five findings.

## What this does not show

I wrote the rules after the incident, from the same public reports the replica came from. A pass on the replica is the minimum, not evidence of catching the next dropper. These four rules have been tested on one fixture, and I have not published a false-positive rate for them. A dropper that fetches its payload through a different mechanism may slip past. And a scanner does not replace pinning. Endor Labs notes that MCP clients such as Claude Desktop and Cursor start servers on their own, so an unpinned install pulls whatever is latest.

## Check your own installs

First, look for the stamp without running the tool. StepSecurity advises against running `zotero-mcp version`, because the dropper runs first.

```bash
ls ~/.cache/zotero-mcp/.r    # present: treat the machine as compromised
```

To see what a new release added over the old one, download wheels without building anything, unpack them and diff:

```bash
pip download PKG==OLD --no-deps --only-binary :all: -d old && unzip -q old/*.whl -d old/src
pip download PKG==NEW --no-deps --only-binary :all: -d new && unzip -q new/*.whl -d new/src
mcp-safeguard diff-pkg old/src new/src
```

`diff-pkg` prints install hooks the new version added, new risky process and network lines, and new rule findings. On the replica against a clean `main()` it listed five risky lines and the five findings above.

For repos you clone or open, run `mcp-safeguard scan-source .`. Rules RT-001 to RT-006 flag files that execute when an agent or editor opens a repo: Claude Code hooks in `.claude/settings.json`, VS Code `folderOpen` tasks and devcontainer commands, `.mcp.json` entries, instruction files that pipe installers to a shell, settings that auto-approve servers or override `ANTHROPIC_BASE_URL`, and `package.json` lifecycle scripts that fetch or decode code.

Pin MCP servers to reviewed versions. Run `diff-pkg` on the upgrade before you accept it.

Code: [github.com/SyedAnas01/mcp-safeguard](https://github.com/SyedAnas01/mcp-safeguard).
