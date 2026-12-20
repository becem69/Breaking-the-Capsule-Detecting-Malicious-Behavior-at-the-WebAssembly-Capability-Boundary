#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$script_dir/../.." && pwd)"
cd "$script_dir"

python3 - <<'PY' > sample_list.tsv
import csv
from pathlib import Path

root = Path.cwd().parent.parent
with (root / "datasets/features.csv").open(newline="", encoding="utf-8") as handle:
    for row in csv.DictReader(handle):
        if row["group"] == "suspicious_real" or (
            row["group"] == "real_benign" and row["sample_id"] != "BEN-WABT-001"
        ):
            print(row["sample_id"], row["module_path"], sep="\t")
PY

: > summary.tsv
while IFS=$'\t' read -r sample_id module_path; do
  echo "Running ${sample_id}"
  python3 host_harness.py \
    --module "$root/$module_path" \
    --sample-id "$sample_id" \
    --trace "traces/${sample_id}.json" \
    --fuel 2000000 \
    --timeout 3
  python3 - "$sample_id" >> summary.tsv <<'PY'
import json
import sys
from pathlib import Path

sample_id = sys.argv[1]
trace = json.loads(Path(f"traces/{sample_id}.json").read_text(encoding="utf-8"))
categories = {}
for event in trace["events"]:
    key = event["category"]
    categories[key] = categories.get(key, 0) + 1
print(
    sample_id,
    trace["status"],
    len(trace["calls"]),
    len(trace["events"]),
    trace["fuel_remaining"],
    ",".join(f"{k}:{v}" for k, v in sorted(categories.items())),
    sep="\t",
)
PY
done < sample_list.tsv

python3 - <<'PY'
import json
from pathlib import Path

rows = []
for line in Path("summary.tsv").read_text(encoding="utf-8").splitlines():
    sid, status, calls, events, fuel, cats = line.split("\t")
    rows.append({
        "sample_id": sid,
        "status": status,
        "calls": int(calls),
        "events": int(events),
        "fuel_remaining": int(fuel),
        "categories": {
            key: int(value)
            for key, value in (
                item.split(":") for item in cats.split(",") if item
            )
        } if cats else {},
    })
Path("summary.json").write_text(
    json.dumps(rows, indent=2) + "\n", encoding="utf-8"
)
for row in rows:
    print(
        f"{row['sample_id']}: status={row['status']} "
        f"calls={row['calls']} events={row['events']} "
        f"categories={row['categories']}"
    )
PY

echo "Mocked Emscripten trace spike complete."
