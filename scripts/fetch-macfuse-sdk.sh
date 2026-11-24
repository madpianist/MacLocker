#!/bin/bash
# Extracts macFUSE's headers and libfuse from the official release, without
# installing it, for building on machines (CI) that do not have macFUSE.
# Prints the SDK prefix (pass it to CMake as MACFUSE_SDK).
set -euo pipefail

VERSION="5.5.0"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$ROOT/build/macfuse-sdk-$VERSION"
PREFIX="$DEST/pkg/Core.pkg/Payload/usr/local"

if [[ -f "$PREFIX/include/fuse/fuse.h" ]]; then
  echo "$PREFIX"
  exit 0
fi

mkdir -p "$DEST"
cd "$DEST"
curl -fsSL -o macfuse.dmg "https://github.com/macfuse/macfuse/releases/download/macfuse-$VERSION/macfuse-$VERSION.dmg"
MNT="$DEST/mnt"
hdiutil attach -nobrowse -readonly -mountpoint "$MNT" macfuse.dmg >/dev/null
trap 'hdiutil detach "$MNT" >/dev/null 2>&1 || true' EXIT
cp "$MNT/Extras/macFUSE $VERSION.pkg" macfuse.pkg
rm -rf pkg
pkgutil --expand-full macfuse.pkg pkg >/dev/null
echo "$PREFIX"
