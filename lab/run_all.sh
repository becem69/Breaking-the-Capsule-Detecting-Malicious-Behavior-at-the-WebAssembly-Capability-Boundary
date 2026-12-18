#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

./build.sh

for wasm in out/*.wasm; do
  id="$(basename "$wasm" .wasm)"
  echo "Running ${id}"
  python3 host_harness.py \
    --module "$wasm" \
    --sample-id "$id" \
    --trace "traces/${id}.json" \
    --expected expected_traces.json \
    --fuel 200000 \
    --timeout 10
done

python3 extract_features.py
python3 detect.py
python3 recover_ioc.py

echo "All synthetic modules ran and were validated."
