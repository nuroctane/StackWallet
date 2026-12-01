#!/usr/bin/env bash
set -euo pipefail

dist=apps/web/dist
test -f "$dist/index.html"
test -f "$dist/wasm/stackwallet_wasm_bg.wasm"

# Use a second checkout and Cargo home to check for embedded paths and avoid
# reusing compiled products.
rebuild=$(mktemp -d)
trap 'git worktree remove --force "$rebuild"' EXIT
git worktree add --detach "$rebuild" HEAD
(
  cd "$rebuild"
  export CARGO_HOME="$PWD/.nur/cargo"
  export CARGO_TARGET_DIR="$PWD/target"
  pnpm install --frozen-lockfile
  pnpm --filter @stackwallet/web build
)

diff -qr "$dist" "$rebuild/$dist"
(
  cd "$dist"
  find . -type f ! -path '*/.*' ! -path './_headers' ! -path './_redirects' ! -path './SHA256SUMS' -print0 |
    LC_ALL=C sort -z |
    xargs -0 sha256sum > SHA256SUMS
  sha256sum --strict --check SHA256SUMS
)
