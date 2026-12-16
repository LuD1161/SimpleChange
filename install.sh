#!/bin/sh
# Install simple-change from a GitHub release.
#
#   curl -fsSL https://raw.githubusercontent.com/LuD1161/SimpleChange/main/install.sh | sh
#
# Downloads the release archive for this OS and CPU, checks it against the release's checksums.txt, and puts
# the simple-change binary in /usr/local/bin when that folder is writable, else in ~/.local/bin. Never runs sudo.
#
# Environment:
#   SIMPLE_CHANGE_VERSION      version to install, for example 0.1.0 (default: the latest release)
#   SIMPLE_CHANGE_INSTALL_DIR  folder to put the binary in (default: see above)
#   SIMPLE_CHANGE_BASE_URL     where releases live (default: https://github.com/LuD1161/SimpleChange/releases)
set -eu

REPO_URL="${SIMPLE_CHANGE_BASE_URL:-https://github.com/LuD1161/SimpleChange/releases}"

say() { printf 'simple-change install: %s\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL -o "$2" "$1"; }
  final_url() { curl -fsSLI -o /dev/null -w '%{url_effective}' "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q -O "$2" "$1"; }
  final_url() { wget -q -S --spider "$1" 2>&1 | sed -n 's/^ *[Ll]ocation: *//p' | tail -n 1 | tr -d '\r'; }
else
  die "needs curl or wget"
fi

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) die "unsupported OS $(uname -s); on Windows download the .zip from $REPO_URL" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) die "unsupported CPU $(uname -m); releases are built for amd64 and arm64" ;;
esac

version="${SIMPLE_CHANGE_VERSION:-}"
if [ -z "$version" ]; then
  latest="$(final_url "$REPO_URL/latest" || true)"
  version="${latest##*/tag/v}"
  case "$version" in
    "" | */* | *latest*) die "could not find the latest release at $REPO_URL (none published yet?); set SIMPLE_CHANGE_VERSION or use: go install github.com/LuD1161/SimpleChange/cmd/simple-change@latest" ;;
  esac
fi
version="${version#v}"

archive="simple-change_${version}_${os}_${arch}.tar.gz"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

say "downloading simple-change $version for $os/$arch"
fetch "$REPO_URL/download/v$version/$archive" "$tmp/$archive" || die "download failed: $REPO_URL/download/v$version/$archive"
fetch "$REPO_URL/download/v$version/checksums.txt" "$tmp/checksums.txt" || die "download failed: checksums.txt"

want="$(awk -v f="$archive" '$2 == f || $2 == "*" f { print $1 }' "$tmp/checksums.txt")"
[ -n "$want" ] || die "$archive is not listed in checksums.txt"
if command -v sha256sum >/dev/null 2>&1; then
  got="$(sha256sum "$tmp/$archive" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  got="$(shasum -a 256 "$tmp/$archive" | awk '{ print $1 }')"
else
  die "needs sha256sum or shasum to check the download"
fi
[ "$got" = "$want" ] || die "checksum mismatch for $archive (got $got, want $want)"

tar -xzf "$tmp/$archive" -C "$tmp" simple-change || die "could not unpack $archive"

dir="${SIMPLE_CHANGE_INSTALL_DIR:-}"
if [ -z "$dir" ]; then
  if [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then dir=/usr/local/bin; else dir="$HOME/.local/bin"; fi
fi
mkdir -p "$dir" || die "cannot create $dir"
install -m 0755 "$tmp/simple-change" "$dir/simple-change" 2>/dev/null || {
  cp "$tmp/simple-change" "$dir/simple-change" && chmod 0755 "$dir/simple-change"
} || die "cannot write to $dir (set SIMPLE_CHANGE_INSTALL_DIR to a folder you own)"

say "installed $dir/simple-change ($("$dir/simple-change" version 2>/dev/null | head -n 1 || echo "$version"))"
case ":$PATH:" in
  *":$dir:"*) ;;
  *) say "add $dir to your PATH, for example: export PATH=\"$dir:\$PATH\"" ;;
esac
say "next: simple-change timeline ingest --in cloudtrail.jsonl, then simple-change serve"
