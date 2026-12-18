#!/usr/bin/env python3
"""Build a capability-boundary feature table from manifest, binaries, and traces."""
from __future__ import annotations

import csv
import hashlib
import json
import re
import subprocess
from pathlib import Path

root = Path(__file__).resolve().parent

SECTION_COUNTS = {
    "import": re.compile(r"^Import\[(\d+)\]:"),
    "function": re.compile(r"^Function\[(\d+)\]:"),
    "memory": re.compile(r"^Memory\[(\d+)\]:"),
    "export": re.compile(r"^Export\[(\d+)\]:"),
    "data": re.compile(r"^Data\[(\d+)\]:"),
}
IMPORT_LINE = re.compile(r"<- (\S+)\s*$")
EXPORT_LINE = re.compile(r'-> "([^"]+)"')


def objdump(path: Path) -> str:
    result = subprocess.run(
        ["wasm-objdump", "-x", str(path)],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_static(text: str) -> dict:
    counts = {name: 0 for name in SECTION_COUNTS}
    imports: list[str] = []
    exports: list[str] = []

    for line in text.splitlines():
        stripped = line.strip()
        for name, pattern in SECTION_COUNTS.items():
            match = pattern.match(stripped)
            if match:
                counts[name] = int(match.group(1))
                break

        import_match = IMPORT_LINE.search(stripped)
        if import_match:
            imports.append(import_match.group(1))

        export_match = EXPORT_LINE.search(stripped)
        if export_match:
            exports.append(export_match.group(1))

    return {
        "import_count": counts["import"],
        "export_count": counts["export"],
        "memory_count": counts["memory"],
        "function_count": counts["function"],
        "data_segment_count": counts["data"],
        "imports": "|".join(imports),
        "exports": "|".join(exports),
    }


def main() -> int:
    with (root / "manifest.csv").open(newline="", encoding="utf-8") as handle:
        samples = list(csv.DictReader(handle))

    rows = []
    for sample in samples:
        sample_id = sample["sample_id"]
        wasm_path = root / "out" / f"{sample_id}.wasm"
        trace_path = root / "traces" / f"{sample_id}.json"

        static = parse_static(objdump(wasm_path)) if wasm_path.exists() else {}
        trace = json.loads(trace_path.read_text(encoding="utf-8")) if trace_path.exists() else {}
        events = trace.get("events", [])
        observed_imports = [event["import"] for event in events]

        rows.append({
            "sample_id": sample_id,
            "label": sample["label"],
            "source_label": sample["source_label"],
            "lineage_id": sample["lineage_id"],
            "file_size": wasm_path.stat().st_size if wasm_path.exists() else 0,
            "sha256": sha256(wasm_path) if wasm_path.exists() else sample["sha256"],
            "import_count": static.get("import_count", 0),
            "export_count": static.get("export_count", 0),
            "memory_count": static.get("memory_count", 0),
            "function_count": static.get("function_count", 0),
            "data_segment_count": static.get("data_segment_count", 0),
            "static_imports": static.get("imports", ""),
            "static_exports": static.get("exports", ""),
            "dynamic_call_count": len(events),
            "distinct_host_functions": len(set(observed_imports)),
            "call_sequence": "|".join(observed_imports),
            "fuel_remaining": trace.get("fuel_remaining", ""),
            "status": trace.get("status", "not_run"),
            "validation_passed": trace.get("validation", {}).get("passed", False),
        })

    output = root / "features.csv"
    with output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle, fieldnames=list(rows[0].keys()), lineterminator="\n"
        )
        writer.writeheader()
        writer.writerows(rows)

    print(f"Wrote {len(rows)} feature rows to {output.name}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
