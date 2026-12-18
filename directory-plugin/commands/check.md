---
description: Check every configured MCP server for malicious or risky packages
---

Run `mcp-safeguard check $ARGUMENTS` with the Bash tool.

If the `mcp-safeguard` command is not found, tell the user it is the open-source checker from https://github.com/SyedAnas01/mcp-safeguard (PyPI package `mcp-safeguard`) and ask whether they want to install it. Do not install anything without their yes.

Then summarize the result: list each CRITICAL or HIGH finding with the server name, the config file it came from, what the finding means, and the concrete fix (remove the server, pin an exact version, correct the package name, or move the secret to an environment variable). If everything is OK, say so in one line.
