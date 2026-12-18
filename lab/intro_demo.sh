#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

SAMPLE="SYN-FILE-001"

printf '\nStep 1: Build one inert module\n'
wat2wasm "src/${SAMPLE}.wat" -o "out/${SAMPLE}.wasm"
wasm-tools validate "out/${SAMPLE}.wasm" 2>/dev/null || true

printf '\nStep 2: Show declared imports\n'
wasm-objdump -x "out/${SAMPLE}.wasm" | sed -n '/Import/,/Function/p'

printf '\nStep 3: Run in the instrumented host\n'
python3 host_harness.py \
  --module "out/${SAMPLE}.wasm" \
  --sample-id "$SAMPLE" \
  --trace "traces/${SAMPLE}.json" \
  --expected expected_traces.json \
  --fuel 200000 \
  --timeout 10

printf '\nStep 4: Show observed boundary calls\n'
python3 - <<'PY'
import json
from pathlib import Path

trace = json.loads(Path("traces/SYN-FILE-001.json").read_text(encoding="utf-8"))
for event in trace["events"]:
    print(f"{event['seq']}. {event['import']} payload={event['payload']}")
PY

printf '\nStep 5: Show the detection decision\n'
python3 extract_features.py >/dev/null
python3 detect.py | sed -n '/SYN-FILE-001/,+1p'

printf '\nDone. This was an inert mock, not real malware.\n'
