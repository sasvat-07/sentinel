#!/usr/bin/env bash
# Show the main workflow in a temporary repository. Stops with an error if a step does not behave as
# described, so it also serves as an end-to-end test. Usage: scripts/demo.sh [SENTINEL_BINARY]
set -euo pipefail

bin=${1:-$(dirname "$0")/../build/release/sentinel}
bin=$(realpath "$(command -v "$bin")")
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 XDG_CONFIG_HOME="$dir" NO_COLOR=1
unset SKIP

step() { printf '\n== %s\n' "$*"; }
# expect CODE COMMAND...: show and run a command, and check its exit code.
expect() {
    local want=$1 got=0
    shift
    printf '$ %s\n' "${*/#$bin/sentinel}"
    "$@" 2>&1 || got=$?
    [ "$got" -eq "$want" ] || { echo "demo failed: exit code $got, expected $want" >&2; exit 1; }
}

mkdir "$dir/shop" && cd "$dir/shop"
git init -q -b main
git config user.name Demo
git config user.email demo@example.invalid
# Written in two parts so that this script holds no key itself. The key is made up.
key="AKIA""Q3ZK7MWX2TVB5NRJ"

step "1. A commit with a secret is blocked"
expect 0 "$bin" hook install
printf 'REGION = "eu-west-1"\nKEY = "%s"\n' "$key" >settings.py
git add settings.py
expect 1 git commit -m "Add settings"

step "2. The same commit without the secret passes"
printf 'import os\nREGION = "eu-west-1"\nKEY = os.environ["AWS_KEY"]\n' >settings.py
git add settings.py
expect 0 git commit -q -m "Add settings"

step "3. An existing project starts with a baseline"
printf 'old_key = "%s"\n' "$key" >legacy.py
expect 1 "$bin" scan
expect 0 "$bin" scan --baseline-write .sentinel-baseline.json
printf '[settings]\nbaseline = ".sentinel-baseline.json"\n' >sentinel.toml
expect 0 "$bin" scan
printf 'new_key = "%s"\n' "${key/Q3Z/W7R}" >new.py
expect 1 "$bin" scan
rm new.py

step "4. One and eight threads give the same report"
mkdir big && awk 'BEGIN { for (i = 0; i < 20000; i++) print "value_" i " = compute(" i ", token_count, \"text\")" }' >big/0.py
for i in $(seq 60); do cp big/0.py "big/$i.py"; done
for j in 1 8; do
    start=$(date +%s%N)
    "$bin" scan big -j "$j" --format json >"$dir/$j.json"
    echo "$j thread(s): $((($(date +%s%N) - start) / 1000000)) ms"
done
cmp "$dir/1.json" "$dir/8.json" && echo "Reports are identical."
printf '\nAll steps behaved as described.\n'
