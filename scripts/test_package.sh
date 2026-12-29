#!/usr/bin/env bash
# Install a release tarball with install.sh in clean containers of several distributions and check that it works.
# Usage: scripts/test_package.sh dist/sentinel-VERSION-linux-x86_64.tar.gz [IMAGE...]
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
tarball=$(realpath "$1")
shift
images=("$@")
[ ${#images[@]} -gt 0 ] || images=(debian:bookworm-slim ubuntu:22.04 fedora:latest almalinux:9)
version=$(basename "$tarball" -linux-x86_64.tar.gz)
version=${version#sentinel-}
engine=${CONTAINER_ENGINE:-$(command -v podman || command -v docker)}

(cd "$(dirname "$tarball")" && sha256sum --check --quiet "$(basename "$tarball").sha256")

test_image() {
    local dir
    dir=$(mktemp -d)
    mkdir -p "$dir/download/v$version"
    cp "$tarball" "$tarball.sha256" "$dir/download/v$version/"
    cp "$root/scripts/demo.sh" "$root/install.sh" "$dir/"
    chmod -R a+rX "$dir"
    "$engine" run --rm -e VERSION="$version" -v "$dir:/in:ro,Z" "$1" sh -euc '
        if command -v apt-get >/dev/null; then
            printf "Acquire::Retries 3;\nAcquire::http::Timeout 20;\n" >/etc/apt/apt.conf.d/90sentinel
            apt-get update -q && apt-get install -qy --no-install-recommends curl git
        else
            dnf install -qy git-core tar gzip
        fi >/dev/null 2>&1
        PREFIX=/usr/local BASE_URL=file:///in sh /in/install.sh
        cd /
        sentinel --version
        sentinel rules lint
        for f in man/man1/sentinel.1 doc/sentinel/LICENSE doc/sentinel/THIRD_PARTY_NOTICES.md \
            bash-completion/completions/sentinel zsh/site-functions/_sentinel \
            fish/vendor_completions.d/sentinel.fish; do
            test -s "/usr/local/share/$f"
        done
        bash /in/demo.sh sentinel
    ' >"$dir/log" 2>&1 || { sed "s|^|$1: |" "$dir/log"; echo "$1: FAILED"; return 1; }
    echo "$1: OK"
    rm -r "$dir"
}

pids=()
for image in "${images[@]}"; do
    test_image "$image" &
    pids+=($!)
done
status=0
for pid in "${pids[@]}"; do wait "$pid" || status=1; done
exit $status
