#!/bin/bash
# Build a macOS release asset from a tag, for when GitHub has no macOS runner.
#
# Usage: scripts/build-macos-release.sh TAG [TARGET]
#
# TARGET defaults to aarch64-apple-darwin. The archive and its digest end up in
# target/release-assets/. Nothing is uploaded.

set -euo pipefail

tag=${1:?usage: $0 TAG [TARGET]}
target=${2:-aarch64-apple-darwin}
asset="bsi-$target.tar.gz"

cd "$(dirname "$0")/.."
mkdir -p target/release-assets
out=$(cd target/release-assets && pwd)
work=$(mktemp -d)
trap '/bin/rm -rf "$work"' EXIT

# A clean export: local changes must not end up in a release.
git archive "$tag" | tar x -C "$work"
cd "$work"

# Without the remapping, panic messages contain the builder's home directory.
export RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$work=/src"
export CFLAGS="-ffile-prefix-map=$HOME=/build -ffile-prefix-map=$work=/src"
export CARGO_TARGET_DIR="$work/target"
# The oldest macOS that Rust supports on each processor, same as in CI.
case $target in
  x86_64-*) export MACOSX_DEPLOYMENT_TARGET=10.12 ;;
  *) export MACOSX_DEPLOYMENT_TARGET=11.0 ;;
esac

cargo build --release --locked --target "$target"
binary="target/$target/release/bsi"
# Not `strings | grep -q`: with pipefail an early match can count as a failure.
if grep -qaF "$HOME" "$binary"; then
  echo "error: the binary contains $HOME" >&2
  exit 1
fi
[ "$("$binary" --version)" = "bsi ${tag#v}" ]

COPYFILE_DISABLE=1 tar czf "$out/$asset" --uid 0 --gid 0 \
  --uname root --gname wheel -C "$(dirname "$binary")" bsi
cd "$out"
shasum -a 256 "$asset" | tee "$asset.sha256"
