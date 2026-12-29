#!/usr/bin/env bash
# Test install.sh against a local server that answers like GitHub.
# Usage: scripts/test_install.sh dist/sentinel-VERSION-linux-x86_64.tar.gz
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
tarball=$(realpath "$1")
name=$(basename "$tarball" .tar.gz)
version=${name#sentinel-}
version=${version%-linux-x86_64}
dir=$(mktemp -d)
path=/usr/bin:/bin  # without a copy of Sentinel that is already installed
trap 'kill "${server:-}" 2>/dev/null || true; rm -rf "$dir"' EXIT

mkdir -p "$dir/www/download/v$version" "$dir/www/download/v9.9.9" "$dir/www/tag" "$dir/home"
cp "$tarball" "$tarball.sha256" "$dir/www/download/v$version/"
touch "$dir/www/tag/v$version"
# 9.9.9 is a tampered release: its checksum belongs to another file.
bad=$dir/www/download/v9.9.9/sentinel-9.9.9-linux-x86_64.tar.gz
{ cat "$tarball"; echo x; } >"$bad"
cp "$tarball.sha256" "$bad.sha256"

python3 -I - "$dir/www" "$version" >"$dir/port" <<'PY' &
import functools, http.server, sys
class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/latest":
            self.send_response(302)
            self.send_header("Location", "/tag/v" + sys.argv[2])
            self.end_headers()
        else:
            super().do_GET()
    def log_message(self, *args): pass
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Handler, directory=sys.argv[1]))
print(server.server_port, flush=True)
server.serve_forever()
PY
server=$!
until [ -s "$dir/port" ]; do sleep 0.1; done
url=http://127.0.0.1:$(cat "$dir/port")

# run WANTED_EXIT_CODE WANTED_TEXT [NAME=value...] [-- ARGUMENT...]
run() {
    local want=$1 text=$2 code=0 vars=()
    shift 2
    while [ $# -gt 0 ] && [ "$1" != -- ]; do vars+=("$1"); shift; done
    [ $# -eq 0 ] || shift
    # Piped into sh, as users run it.
    env -i PATH="$path" HOME="$dir/home" BASE_URL="$url" "${vars[@]}" sh -s -- "$@" \
        <"$root/install.sh" >"$dir/out" 2>&1 || code=$?
    if [ "$code" -ne "$want" ] || ! grep -qF -- "$text" "$dir/out"; then
        echo "FAILED: ${vars[*]} $*: exit code $code, expected $want and \"$text\". Output:"
        cat "$dir/out"
        exit 1
    fi
}
installed() { (cd "$1" && find . -type f | sed 's|^\./||' | sort); }

home=$dir/home/.local
run 0 "Installed Sentinel $version in $home"
[ "$("$home/bin/sentinel" --version)" = "$version" ]
# The script's file list must match the tarball, or an uninstall would leave files behind.
diff <(tar -tzf "$tarball" | grep -v '/$' | sed 's|^[^/]*/||' | sort) <(installed "$home")
grep -q "is not in your PATH" "$dir/out"
echo "OK: installs the latest version, with every file"

run 0 "Installed" "PATH=$home/bin:$path"
if grep -q "PATH" "$dir/out"; then echo "FAILED: needless PATH advice"; exit 1; fi
echo "OK: upgrades in place"

run 1 "wrong checksum" VERSION=9.9.9 "PREFIX=$dir/bad"
run 1 "cannot download" VERSION=8.8.8 "PREFIX=$dir/bad"
run 1 "no release found" "BASE_URL=$url/nothing" "PREFIX=$dir/bad"
run 1 "no release found" "VERSION=../../x" "PREFIX=$dir/bad"
run 1 "cannot write to" PREFIX=/proc/nowhere
run 2 "Usage:" -- --bogus
run 0 "Usage:" -- --help
[ ! -e "$dir/bad" ]
echo "OK: refuses a tampered or missing download and installs nothing"

mkdir "$dir/fake"
# shellcheck disable=SC2016
printf '#!/bin/sh\n[ "$1" = -s ] && echo Linux || echo aarch64\n' >"$dir/fake/uname"
chmod +x "$dir/fake/uname"
run 1 "no release for aarch64" "PATH=$dir/fake:$path"
echo "OK: explains an unsupported processor"

run 0 "Installed" "VERSION=v$version" "PREFIX=$dir/a folder"
echo keep >"$dir/a folder/share/man/man1/other.1"
run 0 "Removed" "PREFIX=$dir/a folder" -- --uninstall
[ "$(installed "$dir/a folder")" = share/man/man1/other.1 ]
run 1 "not installed" "PREFIX=$dir/a folder" -- --uninstall
echo "OK: uninstalls its own files only"

# A download that breaks off anywhere must not run half a script.
size=$(wc -c <"$root/install.sh")
for part in 20 50 80 95; do
    head -c $((size * part / 100)) "$root/install.sh" |
        env -i PATH="$path" HOME="$dir/home2" BASE_URL="$url" sh >/dev/null 2>&1 || true
done
[ ! -e "$dir/home2" ]
echo "OK: a partial script does nothing"
