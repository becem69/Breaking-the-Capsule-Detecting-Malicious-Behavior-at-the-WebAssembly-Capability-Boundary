#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

sample_id="BEN-WABT-001"
module="dhrystone.wasm"

python3 static_summary.py \
  --module "$module" \
  --sample-id "$sample_id" \
  --output static_features.json

python3 wasi_spike_host.py \
  --module "$module" \
  --sample-id "$sample_id" \
  --trace trace.json \
  --fuel 10000000000 \
  --timeout 10 \
  --clock-step-ns 1000000000

python3 - <<'PY'
import json
from pathlib import Path

static = json.loads(Path("static_features.json").read_text(encoding="utf-8"))
trace = json.loads(Path("trace.json").read_text(encoding="utf-8"))
counts = {}
for event in trace["events"]:
    counts[event["import"]] = counts.get(event["import"], 0) + 1

print(f"validation: {static['validation']['passed']}")
print(f"imports: {len(static['imports'])}")
print(f"exports: {static['exports']}")
print(f"memory pages: {static['memory_initial_pages']}")
print(f"dynamic status: {trace['status']}")
print(f"boundary events: {len(trace['events'])}")
for name in sorted(counts):
    print(f"  {name}: {counts[name]}")
PY
