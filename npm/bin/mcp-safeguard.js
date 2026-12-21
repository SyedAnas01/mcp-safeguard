#!/usr/bin/env node
// Runs the Python package `mcp-safeguard` from npm. Tries uvx, then pipx, then an installed copy.
const { spawnSync } = require("node:child_process");

const PINNED = "0.14.2";
const args = process.argv.slice(2);

const runners = [
  ["uvx", [`mcp-safeguard==${PINNED}`, ...args]],
  ["pipx", ["run", "--spec", `mcp-safeguard==${PINNED}`, "mcp-safeguard", ...args]],
  ["mcp-safeguard", args],
];

for (const [cmd, cmdArgs] of runners) {
  const r = spawnSync(cmd, cmdArgs, { stdio: "inherit" });
  if (r.error && r.error.code === "ENOENT") continue;
  process.exit(r.status === null ? 1 : r.status);
}

console.error(
  "mcp-safeguard is a Python tool and needs one of: uv, pipx, or pip.\n" +
    "Install uv (one line): curl -LsSf https://astral.sh/uv/install.sh | sh\n" +
    "Then run this command again."
);
process.exit(127);
