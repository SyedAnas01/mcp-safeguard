#!/usr/bin/env bash
# Verify the labs: (1) each is solvable with its exploit, (2) what `mcp-safeguard live` proves.
#
#   ./verify.sh            run the servers directly with Python (no Docker needed)
#   ./verify.sh --docker   build the images and run both the exploit and the scanner against them
#   ./verify.sh --strict   exit non-zero if a lab marked "expect proven" is missed
#
# Env: PYTHON (default python3, needs fastmcp httpx and mcp-safeguard), SAFEGUARD (default: mcp-safeguard).
# Known gaps (no live oracle for that class yet) are reported as MISSED but do not fail the run.
set -u
cd "$(dirname "$0")"
PYTHON=${PYTHON:-python3}
SAFEGUARD=${SAFEGUARD:-mcp-safeguard}
MODE=local; STRICT=0
for a in "$@"; do case "$a" in --docker) MODE=docker;; --strict) STRICT=1;; esac; done

# lab | expected live bug class (comma = any of) | expect: proven|gap
LABS=(
  "01-toolbox-redirect-ssrf|ssrf_redirect|proven"
  "02-docsearch-related-ssrf|ssrf|proven"
  "03-dataservice-stored-ssrf|stored_ssrf,ssrf|gap"
  "04-serverless-status-traversal|path_traversal,arbitrary_file_write|gap"
  "05-awsapi-denylist-bypass|-|gap"
  "06-bulkexport-graphql-injection|-|gap"
  "07-session-settings-reflection|-|gap"
)
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
REPO_SRC="$(cd .. && pwd)/src"
fail=0
printf '%-34s %-8s %-8s %s\n' LAB SOLVE LIVE "PROVEN CLASSES"

for row in "${LABS[@]}"; do
  IFS='|' read -r lab expected expect <<<"$row"
  img="mcp-lab/$lab"
  if [ "$MODE" = docker ]; then
    docker build -q --build-arg CHALLENGE="$lab" --build-arg WITH_SCANNER=1 -t "$img" . >/dev/null || { echo "$lab build failed"; fail=1; continue; }
    server_cmd=(docker run -i --rm "$img")
    live_cmd=(docker run -i --rm -v "$REPO_SRC:/scanner-src:ro" -e PYTHONPATH=/scanner-src "$img"
              python -c "from mcp_safeguard.cli import main; main()" live --format json -- python server.py)
  else
    server_cmd=("$PYTHON" "$lab/server.py")
    live_cmd=("$SAFEGUARD" live --format json -- "$PYTHON" "$lab/server.py")
  fi

  # 1. solvable: exploit prints the flag
  solve=FAIL
  out=$("$PYTHON" "$lab/solution/exploit.py" -- "${server_cmd[@]}" 2>/dev/null | tail -n 40)
  grep -qF "$(cat "$lab/FLAG")" <<<"$out" && solve=ok

  # 2. live layer
  "${live_cmd[@]}" >"$TMP/$lab.out" 2>/dev/null
  classes=$("$PYTHON" - "$TMP/$lab.out" <<'PY'
import json, sys
t = open(sys.argv[1]).read()
try:
    j = json.loads(t[t.index("{"):])
    print(",".join(sorted({f["bug_class"] for f in j["proven_findings"]})))
except Exception:
    print("PARSE-ERROR")
PY
)
  status=MISSED
  if [ "$expected" != "-" ]; then
    for c in ${expected//,/ }; do case ",$classes," in *",$c,"*) status=PROVEN;; esac; done
  fi
  [ "$solve" = ok ] || fail=1
  [ "$status" = MISSED ] && [ "$expect" = proven ] && [ $STRICT = 1 ] && fail=1
  [ "$classes" = PARSE-ERROR ] && fail=1
  printf '%-34s %-8s %-8s %s\n' "$lab" "$solve" "$status" "${classes:-none}"
done
exit $fail
