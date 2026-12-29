#!/bin/bash
# Test and build bsi for both macOS targets on one Apple Silicon Mac.
#
# GitHub's macOS runners are sometimes unavailable, and a job that never gets
# one is cancelled without running anything. This covers the same ground
# locally; the Intel half runs under Rosetta.

set -euo pipefail

targets=(aarch64-apple-darwin x86_64-apple-darwin)

fail() {
  echo "error: $*" >&2
  exit 1
}

check_target() {
  local target=$1
  # Separate directories: parallel builds would otherwise wait on cargo's lock.
  export CARGO_TARGET_DIR="target/check-macos/$target"
  cargo test --locked --target "$target" &&
    cargo build --release --locked --target "$target" &&
    "$CARGO_TARGET_DIR/$target/release/bsi" --version
}

[ "$(uname -sm)" = "Darwin arm64" ] || fail "needs an Apple Silicon Mac"
arch -x86_64 /usr/bin/true 2>/dev/null ||
  fail "Rosetta is missing; run: softwareupdate --install-rosetta"

cd "$(dirname "$0")/.."

installed=$(rustup target list --installed)
for target in "${targets[@]}"; do
  grep -qx "$target" <<<"$installed" ||
    fail "Rust target is missing; run: rustup target add $target"
done

# Split the cores so the two builds do not compete for them.
CARGO_BUILD_JOBS=$(($(sysctl -n hw.ncpu) / ${#targets[@]}))
export CARGO_BUILD_JOBS

logs=target/check-macos
mkdir -p "$logs"
pids=()
for target in "${targets[@]}"; do
  check_target "$target" >"$logs/$target.log" 2>&1 &
  pids+=($!)
done

status=0
for i in "${!targets[@]}"; do
  log="$logs/${targets[$i]}.log"
  if wait "${pids[$i]}"; then
    echo "PASS  ${targets[$i]}  ($(grep '^test result' "$log"))"
  else
    status=1
    echo "FAIL  ${targets[$i]}  (full log: $log)"
    tail -n 30 "$log"
  fi
done
exit "$status"
