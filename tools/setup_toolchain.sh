#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOLCHAIN_DIR="$ROOT_DIR/.toolchain"
TARBALL_NAME="jieli-linux-toolchains-20260730.1.tar.xz"
URL="https://jl-update.oss-cn-shenzhen.aliyuncs.com/${TARBALL_NAME}"
UNPACKED="$TOOLCHAIN_DIR/jieli-linux-toolchains-20260730.1"

if [[ -x "$UNPACKED/pi32v2/bin/clang" && -x "$UNPACKED/pi32v2/bin/ld" && -x "$UNPACKED/pi32v2/bin/objdump" ]]; then
  echo "Official JieLi PI32v2 toolchain already installed at: $UNPACKED"
  exit 0
fi

mkdir -p "$TOOLCHAIN_DIR"
TMP_TAR="$TOOLCHAIN_DIR/$TARBALL_NAME"

echo "Downloading official JieLi Linux PI32v2 toolchain (~26 MB)..."
curl -fL --progress-bar "$URL" -o "$TMP_TAR"

echo "Extracting to $TOOLCHAIN_DIR..."
tar -xf "$TMP_TAR" -C "$TOOLCHAIN_DIR"
rm -f "$TMP_TAR"

if [[ ! -x "$UNPACKED/pi32v2/bin/clang" ]]; then
  echo "ERROR: Expected compiler not found at $UNPACKED/pi32v2/bin/clang" >&2
  exit 1
fi

echo "Done! Official JieLi PI32v2 toolchain ready at: $UNPACKED"
