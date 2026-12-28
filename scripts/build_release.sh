#!/usr/bin/env bash
# Build the release tarball and its checksum in a clean Debian 12 container, so that it also runs on
# other distributions. Usage: scripts/build_release.sh [OUTPUT_DIR]   (default: dist)
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$root/dist}
engine=${CONTAINER_ENGINE:-$(command -v podman || command -v docker)}
mkdir -p "$out"

# Only committed files get in. The GCC runtime is linked statically; glibc stays dynamic.
git -C "$root" archive --format=tar HEAD | "$engine" run --rm -i debian:bookworm sh -euc '
    exec 3>&1 1>&2
    apt-get update -q
    apt-get install -qy --no-install-recommends ca-certificates cmake g++ git ninja-build >/dev/null
    mkdir /src && tar -x -C /src
    cmake -S /src -B /build -G Ninja -DCMAKE_BUILD_TYPE=Release -DSENTINEL_BUILD_TESTS=OFF \
        -DCMAKE_EXE_LINKER_FLAGS="-static-libstdc++ -static-libgcc" \
        -DOpenMP_gomp_LIBRARY="$(g++ -print-file-name=libgomp.a)"
    cmake --build /build
    cd /build && cpack
    tar -c sentinel-*.tar.gz sentinel-*.tar.gz.sha256 >&3
' | tar -x -C "$out"
ls -l "$out"
