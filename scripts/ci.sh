#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

if command -v nix >/dev/null 2>&1; then
  nix develop -c cargo check --workspace --all-targets
  nix develop -c cargo clippy --workspace --all-targets -- -D warnings
  nix develop -c cargo test --workspace
  nix flake check
else
  echo "nix is required for CI" >&2
  exit 1
fi
