#!/bin/sh
# Install Sentinel, a scanner for hardcoded secrets, on 64-bit Intel/AMD Linux.
#
#   curl -fsSL https://raw.githubusercontent.com/sasvat-07/sentinel/main/install.sh | sh
#
# Run it again to upgrade. Options go after "sh -s --":
#
#   --uninstall   remove Sentinel
#   --help        show this text
#
# Environment:
#
#   PREFIX        where to install (default: ~/.local)
#   VERSION       which version to install, such as 1.0.0 (default: the latest)
#   BASE_URL      where to download from, for a mirror
#
# It writes only below PREFIX. It does not use sudo, edit shell settings or add Git hooks.

set -eu

# Everything is in functions that the last line starts, so a download that breaks off runs nothing.

usage() {
    cat <<'USAGE'
Usage: install.sh [--uninstall | --help]

Installs Sentinel, or upgrades it.

  PREFIX=DIR      where to install (default: ~/.local)
  VERSION=1.0.0   which version to install (default: the latest)
  BASE_URL=URL    where to download from, for a mirror
USAGE
}

fail() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

# All files of a release, below PREFIX. scripts/test_install.sh compares this with the tarball.
files='bin/sentinel
share/man/man1/sentinel.1
share/doc/sentinel/LICENSE
share/doc/sentinel/THIRD_PARTY_NOTICES.md
share/doc/sentinel/CHANGELOG.md
share/doc/sentinel/user-guide.md
share/doc/sentinel/configuration.md
share/bash-completion/completions/sentinel
share/zsh/site-functions/_sentinel
share/fish/vendor_completions.d/sentinel.fish'

fetch() {
    case $base in
    https://*) curl --proto '=https' -fsSL --retry 3 --connect-timeout 20 "$@" ;;
    *) curl -fsSL "$@" ;;
    esac
}

uninstall() {
    [ -e "$prefix/bin/sentinel" ] || fail "Sentinel is not installed in $prefix"
    for file in $files; do
        rm -f "$prefix/$file" || fail "cannot remove $prefix/$file"
    done
    rmdir "$prefix/share/doc/sentinel" 2>/dev/null || true
    echo "Removed Sentinel from $prefix."
    echo "Repositories where you ran 'sentinel hook install' still have the hook, and it now blocks"
    echo "every commit. In each one, delete the lines between '# >>> sentinel >>>' and"
    echo "'# <<< sentinel <<<' in .git/hooks/pre-commit."
}

install_sentinel() {
    [ "$(uname -s)" = Linux ] || fail "Sentinel runs on Linux only, not on $(uname -s)"
    case $(uname -m) in
    x86_64 | amd64) ;;
    *) fail "there is no release for $(uname -m), only for x86_64. You can build it from source." ;;
    esac
    for tool in curl tar gzip sha256sum; do
        command -v "$tool" >/dev/null || fail "'$tool' is needed but not installed"
    done

    version=${VERSION:-}
    if [ -z "$version" ]; then
        # GitHub redirects "latest" to ".../tag/v1.2.3".
        url=$(fetch -o /dev/null -w '%{url_effective}' "$base/latest") ||
            fail "no release found at $base"
        version=${url##*/}
    fi
    version=${version#v}
    case $version in
    '' | *[!0-9A-Za-z.-]* | [!0-9]*) fail "no release found at $base" ;;
    esac

    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 130' INT TERM
    name=sentinel-$version-linux-x86_64
    echo "Downloading Sentinel $version..."
    for file in "$name.tar.gz" "$name.tar.gz.sha256"; do
        fetch -o "$tmp/$file" "$base/download/v$version/$file" ||
            fail "cannot download $base/download/v$version/$file"
    done
    # Compare the hash itself, so a checksum file for another name cannot pass.
    want=$(cut -d ' ' -f 1 "$tmp/$name.tar.gz.sha256")
    got=$(sha256sum "$tmp/$name.tar.gz" | cut -d ' ' -f 1)
    [ "$want" = "$got" ] || fail "the download is damaged (wrong checksum); nothing was installed"
    tar -xzf "$tmp/$name.tar.gz" -C "$tmp" || fail "cannot unpack the download"

    # The surest test for a new enough glibc, and for musl systems such as Alpine.
    "$tmp/$name/bin/sentinel" --version >/dev/null 2>&1 ||
        fail "Sentinel does not run on this system. It needs glibc 2.35 or newer, or RHEL 9."

    for file in $files; do
        target=$prefix/$file
        if ! { mkdir -p "${target%/*}" && cp "$tmp/$name/$file" "$target.new"; } 2>/dev/null; then
            fail "cannot write to $prefix. Set PREFIX to a folder you can write to."
        fi
        # Replacing the file works even while an old version is running.
        mv -f "$target.new" "$target"
    done
    echo "Installed Sentinel $version in $prefix."

    found=$(command -v sentinel || true)
    if [ -z "$found" ]; then
        echo
        echo "$prefix/bin is not in your PATH. Add this line to ~/.profile, ~/.bashrc or ~/.zshrc:"
        echo "  export PATH=\"$prefix/bin:\$PATH\""
    elif [ "$found" != "$prefix/bin/sentinel" ]; then
        echo
        echo "note: your PATH finds another copy first: $found"
    fi
    echo
    echo "Next, in a project:"
    echo "  sentinel scan            look for secrets"
    echo "  sentinel hook install    block commits that add secrets"
    command -v git >/dev/null || echo "note: Git is not installed; Sentinel needs it for commit checks"
}

main() {
    base=${BASE_URL:-https://github.com/sasvat-07/sentinel/releases}
    base=${base%/}
    prefix=${PREFIX:-${HOME:?}/.local}
    case $prefix in
    /*) ;;
    *) prefix=$PWD/$prefix ;;
    esac
    [ $# -le 1 ] || { usage >&2; exit 2; }
    case ${1:-} in
    '') install_sentinel ;;
    --uninstall) uninstall ;;
    -h | --help) usage ;;
    *) usage >&2; exit 2 ;;
    esac
}

main "$@"
