#!/usr/bin/env bash
# Publish all secall crates in dependency order.
# crates.io publishes are irreversible; this script is safe to re-run.
set -euo pipefail

VERSION="${1:?usage: ./scripts/publish.sh <version>}"
ORDER=(secall-core secall-backends secall-mcp secall-cli secall)
: "${CARGO_REGISTRY_TOKEN:?set CARGO_REGISTRY_TOKEN via environment, never argv}"

index_path() {
  printf 'https://index.crates.io/se/ca/%s\n' "$1"
}

# Exact version lookup against the sparse index (NOT `cargo search`, which is a
# separate surface and may disagree with dependency resolution).
visible() {
  local name="$1" version="$2" tmp
  tmp="$(mktemp)"
  if curl -fsS "$(index_path "$name")" -o "$tmp" \
      && grep -q "\"vers\":\"$version\"" "$tmp"; then
    rm -f "$tmp"
    return 0
  fi
  rm -f "$tmp"
  return 1
}

echo "== quality gates"
cargo +1.100.1 check  --workspace --locked
cargo +1.100.1 test   --workspace --locked
cargo +1.100.1 clippy --workspace --locked -- -D warnings

echo "== dry runs"
for crate in "${ORDER[@]}"; do
  cargo +1.100.1 publish -p "$crate" --dry-run --locked
done

for crate in "${ORDER[@]}"; do
  if visible "$crate" "$VERSION"; then
    echo "== skip $crate $VERSION (already published)"
    continue
  fi

  echo "== publish $crate $VERSION"
  cargo +1.100.1 publish -p "$crate" --locked

  ok=0
  for _ in $(seq 1 60); do
    if visible "$crate" "$VERSION"; then ok=1; break; fi
    sleep 5
  done
  if [ "$ok" -ne 1 ]; then
    echo "!! $crate $VERSION not visible in the sparse index after 300s" >&2
    exit 1
  fi
done

echo "== published: ${ORDER[*]} @ $VERSION"
