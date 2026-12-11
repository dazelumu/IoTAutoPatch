#!/usr/bin/env bash
# Build a patched qemu-user (linux-user only) that emulates unaligned MIPS
# loads/stores the way the Linux kernel does.  Nothing is installed system
# wide: source, build tree, a private venv for meson/ninja and the resulting
# binaries all live under one directory.
#
#   scripts/qemu-user-unaligned/build.sh [INSTALL_DIR]
#
# INSTALL_DIR defaults to $HOME/tools/qemu-user-unaligned and receives
# qemu-mipsel and qemu-mips.  Point the software config at it with
#   repair:
#     firmware_qemu_user_dir: /path/to/INSTALL_DIR
set -euo pipefail

QEMU_VERSION="${QEMU_VERSION:-8.2.2}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${1:-$HOME/tools/qemu-user-unaligned}"
SRC="$PREFIX/src"
BUILD="$PREFIX/build"
VENV="$PREFIX/build-venv"
SHIM="$PREFIX/pyshim/python3.12"

echo "qemu-user-unaligned: version $QEMU_VERSION, prefix $PREFIX"
mkdir -p "$PREFIX"

if [ ! -f "$SRC/configure" ]; then
  echo "fetching qemu $QEMU_VERSION"
  mkdir -p "$SRC"
  if [ ! -s "$PREFIX/qemu-$QEMU_VERSION.tar.xz" ] \
      || ! xz -t "$PREFIX/qemu-$QEMU_VERSION.tar.xz" 2>/dev/null; then
    curl -fSL --retry 3 -o "$PREFIX/qemu-$QEMU_VERSION.tar.xz" \
      "https://download.qemu.org/qemu-$QEMU_VERSION.tar.xz"
  fi
  xz -t "$PREFIX/qemu-$QEMU_VERSION.tar.xz"
  tar -xJf "$PREFIX/qemu-$QEMU_VERSION.tar.xz" -C "$SRC" --strip-components=1
  for patch_file in "$HERE"/*.patch; do
    echo "applying $(basename "$patch_file")"
    ( cd "$SRC" && patch -p1 --forward < "$patch_file" )
  done
fi

# Python 3.12 removed distutils; qemu 8.2's meson.build still imports it.
# Expose setuptools' maintained copy under the legacy name via PYTHONPATH.
if [ ! -f "$SHIM/distutils/command/install.py" ]; then
  mkdir -p "$SHIM/distutils/command"
  cat > "$SHIM/distutils/__init__.py" <<'PY'
try:
    from setuptools._distutils import *  # noqa: F401,F403
    from setuptools._distutils import dist, cmd, errors, version  # noqa: F401
except ImportError:
    import sys as _s; _s.path.append("/usr/lib/python3/dist-packages")
    from setuptools._distutils import *  # noqa: F401,F403
PY
  printf 'from setuptools._distutils.command import *  # noqa: F401,F403\nfrom setuptools._distutils.command import install  # noqa: F401\n' > "$SHIM/distutils/command/__init__.py"
  printf 'from setuptools._distutils.command.install import *  # noqa: F401,F403\n' > "$SHIM/distutils/command/install.py"
fi

if [ ! -x "$VENV/bin/meson" ]; then
  python3 -m venv "$VENV"
  "$VENV/bin/pip" install -q "meson>=0.63,<1.1" ninja
fi

for target in mipsel-linux-user mips-linux-user; do
  arch="${target%-linux-user}"
  bin="qemu-$arch"
  if [ -x "$PREFIX/$bin" ] && [ "$PREFIX/$bin" -nt "$SRC/target/mips/tcg/translate.c" ]; then
    echo "$bin already built"; continue
  fi
  echo "building $bin"
  rm -rf "$BUILD"
  mkdir -p "$BUILD"
  ( cd "$BUILD" \
    && export PATH="$VENV/bin:$PATH" \
    && export PYTHONPATH="$SHIM:/usr/lib/python3/dist-packages" \
    && "$SRC/configure" --target-list="$target" --disable-system --disable-tools \
         --disable-docs --disable-guest-agent --static > configure.log 2>&1 \
    && ninja -C "$BUILD" "$bin" \
    && cp "$BUILD/$bin" "$PREFIX/$bin" )
done

echo "built:"
for name in qemu-mipsel qemu-mips; do
  ls -l "$PREFIX/$name"; "$PREFIX/$name" --version | head -1
done
echo "qemu-user-unaligned: done -> $PREFIX"
