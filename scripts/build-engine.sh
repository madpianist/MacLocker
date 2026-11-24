#!/bin/bash
# Builds Engine/ (maclocker-fs) into build/engine.
# Usage: scripts/build-engine.sh [Debug|Release]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CONFIG="${1:-Release}"
BUILD="$ROOT/build/engine"

# Xcode script phases run with a minimal PATH.
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
command -v cmake >/dev/null || { echo "error: cmake is required (brew install cmake)" >&2; exit 1; }

SDK="${MACFUSE_SDK:-}"
if [[ -z "$SDK" ]]; then
  if [[ -f /usr/local/include/fuse/fuse.h ]]; then
    SDK=/usr/local
  else
    SDK="$("$ROOT/scripts/fetch-macfuse-sdk.sh")"
  fi
fi

case "$CONFIG" in
  Debug) BUILD_TYPE=Debug ;;
  *) BUILD_TYPE=RelWithDebInfo ;;
esac

VERSION="$(sed -n 's/^MARKETING_VERSION = //p' "$ROOT/App/Config/Base.xcconfig")"

# Xcode exports SDKROOT/ARCHS etc.; keep CMake's own toolchain detection clean.
env -u SDKROOT -u ARCHS -u CC -u CXX cmake -S "$ROOT/Engine" -B "$BUILD" \
  -DCMAKE_BUILD_TYPE="$BUILD_TYPE" \
  -DCMAKE_OSX_ARCHITECTURES="arm64;x86_64" \
  -DMACFUSE_SDK="$SDK" \
  -DMACLOCKER_VERSION="$VERSION" >/dev/null
env -u SDKROOT -u ARCHS cmake --build "$BUILD" --target maclocker-fs -j "$(sysctl -n hw.ncpu)"
