#!/usr/bin/env python3
"""Fill missing sha256 values in manifest.csv from out/hashes.txt."""
from pathlib import Path
import csv

root = Path(__file__).resolve().parent
hashes = {}
for line in (root / "out" / "hashes.txt").read_text().splitlines():
    parts = line.split()
    if len(parts) >= 2:
        sample_id = Path(parts[1]).stem
        hashes[sample_id] = parts[0]

manifest_path = root / "manifest.csv"
with manifest_path.open(newline="", encoding="utf-8") as handle:
    rows = list(csv.DictReader(handle))
    fieldnames = list(rows[0].keys())

for row in rows:
    sample_id = row["sample_id"]
    if sample_id in hashes:
        row["sha256"] = hashes[sample_id]
    elif row["sha256"] in {"", "BUILD_ME"}:
        row["sha256"] = "NOT_BUILT"

with manifest_path.open("w", newline="", encoding="utf-8") as handle:
    writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)

print(f"Updated sha256 values for {len(hashes)} samples.")
