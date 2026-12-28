#!/usr/bin/env bash
# Build the release tarball and its checksum in a clean container.
# Usage: scripts/build_release.sh [OUTPUT_DIR]   (default: dist)
#
# Ubuntu 22.04 is used for its old glibc: a program runs only on systems whose glibc is at least as
# new as the one it was built with. The GCC runtime is linked statically.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$root/dist}
engine=${CONTAINER_ENGINE:-$(command -v podman || command -v docker)}
mkdir -p "$out"

# git archive: only committed files get in.
git -C "$root" archive --format=tar HEAD | "$engine" run --rm -i ubuntu:22.04 sh -euc '
    exec 3>&1 1>&2
    mkdir /src && tar -x -C /src  # before anything else can read stdin
    export DEBIAN_FRONTEND=noninteractive CC=gcc-12 CXX=g++-12
    printf "Acquire::Retries 3;\nAcquire::http::Timeout 20;\n" >/etc/apt/apt.conf.d/90sentinel
    apt-get update -q
    apt-get install -qy --no-install-recommends \
        binutils ca-certificates g++-12 git ninja-build python3-pip >/dev/null
    pip install -q cmake==3.31.6  # the packaged version is too old
    cmake -S /src -B /build -G Ninja -DCMAKE_BUILD_TYPE=Release -DSENTINEL_BUILD_TESTS=OFF \
        -DCMAKE_EXE_LINKER_FLAGS="-static-libstdc++ -static-libgcc" \
        -DOpenMP_gomp_LIBRARY="$($CXX -print-file-name=libgomp.a)"
    cmake --build /build
    cd /build && cpack
    echo "Shared libraries and newest glibc version needed:"
    objdump -p sentinel | grep NEEDED
    objdump -T sentinel | grep -o "GLIBC_[0-9.]*" | sort -Vu | tail -1
    tar -c sentinel-*.tar.gz sentinel-*.tar.gz.sha256 >&3
' | tar -x -C "$out"
ls -l "$out"
