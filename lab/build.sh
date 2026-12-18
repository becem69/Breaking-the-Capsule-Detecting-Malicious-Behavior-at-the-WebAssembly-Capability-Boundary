#!/usr/bin/env bash
set -euo pipefail

mkdir -p out traces

: > out/hashes.txt

for src in src/*.wat; do
  id="$(basename "$src" .wat)"
  wat2wasm "$src" -o "out/${id}.wasm"
  if command -v wasm-tools >/dev/null 2>&1; then
    wasm-tools validate "out/${id}.wasm"
  fi
  sha256sum "out/${id}.wasm" >> out/hashes.txt
done

python3 update_manifest.py

echo "Built modules:"
cat out/hashes.txt
