#!/usr/bin/env python3
"""Merge verified static and dynamic features into the v1 dataset table."""
from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path

root = Path(__file__).resolve().parent
repo = root.parent

FIELDS = [
    "sample_id", "group", "label", "source_label", "type", "lineage_id",
    "sha256", "module_path", "file_size", "sha256_match",
    "validation_passed", "import_count", "export_count", "memory_count",
    "function_count", "data_segment_count", "static_imports", "static_exports",
    "dynamic_available", "dynamic_call_count", "distinct_host_functions",
    "call_sequence", "status", "fuel_remaining", "analysis_status",
]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def group_for(label: str) -> str:
    if label.startswith("synthetic"):
        return "synthetic"
    if label == "benign_sensitive_control":
        return "control"
    if label == "suspicious_real":
        return "suspicious_real"
    return "real_benign"


def load_lab_features() -> dict[str, dict]:
    with (repo / "lab" / "features.csv").open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    return {row["sample_id"]: row for row in rows}


def load_spike() -> dict:
    static = json.loads((repo / "spike" / "real-benign" / "static_features.json").read_text())
    trace = json.loads((repo / "spike" / "real-benign" / "trace.json").read_text())
    return {"static": static, "trace": trace}


def load_real_benign_static() -> dict[str, dict]:
    result = {}
    for path in (root / "benign_real").glob("*.static.json"):
        static = json.loads(path.read_text())
        result[static["sample_id"]] = static
    return result


def load_suspicious_static() -> dict[str, dict]:
    result = {}
    for path in (root / "suspicious_real").glob("*.static.json"):
        static = json.loads(path.read_text())
        result[static["sample_id"]] = static
    return result


def main() -> int:
    manifest_path = root / "manifest.csv"
    with manifest_path.open(newline="", encoding="utf-8") as handle:
        samples = list(csv.DictReader(handle))

    lab_features = load_lab_features()
    spike = load_spike()
    benign_static = load_real_benign_static()
    suspicious_static = load_suspicious_static()

    rows = []
    for sample in samples:
        sample_id = sample["sample_id"]
        record = {name: "" for name in FIELDS}
        record.update({
            "sample_id": sample_id,
            "group": group_for(sample["label"]),
            "label": sample["label"],
            "source_label": sample["source_label"],
            "type": sample["type"],
            "lineage_id": sample["lineage_id"],
            "sha256": sample["sha256"],
            "analysis_status": sample["analysis_status"],
        })

        module_path = ""
        actual_hash = ""
        size = 0
        validation = False
        counts = {"import": 0, "export": 0, "memory": 0, "function": 0, "data": 0}
        static_imports: list[str] = []
        static_exports: list[str] = []

        if sample_id in lab_features:
            lab = lab_features[sample_id]
            module_path = f"lab/out/{sample_id}.wasm"
            path = repo / module_path
            actual_hash = sha256_file(path)
            size = path.stat().st_size
            validation = lab["validation_passed"] == "True"
            counts = {
                "import": int(lab["import_count"]),
                "export": int(lab["export_count"]),
                "memory": int(lab["memory_count"]),
                "function": int(lab["function_count"]),
                "data": int(lab["data_segment_count"]),
            }
            static_imports = [x for x in lab["static_imports"].split("|") if x]
            static_exports = [x for x in lab["static_exports"].split("|") if x]
            trace = json.loads((repo / "lab" / "traces" / f"{sample_id}.json").read_text())
            events = trace.get("events", [])
            record.update({
                "dynamic_available": "yes",
                "dynamic_call_count": len(events),
                "distinct_host_functions": len({e["import"] for e in events}),
                "call_sequence": "|".join(e["import"] for e in events),
                "status": trace.get("status", ""),
                "fuel_remaining": trace.get("fuel_remaining", ""),
            })
        elif sample_id == "BEN-WABT-001":
            static = spike["static"]
            trace = spike["trace"]
            module_path = "spike/real-benign/dhrystone.wasm"
            path = repo / module_path
            actual_hash = sha256_file(path)
            size = path.stat().st_size
            validation = static["validation"]["passed"]
            counts = static["sections"]
            static_imports = [f"{i['module']}.{i['name']}" for i in static["imports"]]
            static_exports = list(static["exports"])
            events = trace.get("events", [])
            record.update({
                "dynamic_available": "yes",
                "dynamic_call_count": len(events),
                "distinct_host_functions": len({e["import"] for e in events}),
                "call_sequence": "|".join(e["import"] for e in events),
                "status": trace.get("status", ""),
                "fuel_remaining": trace.get("fuel_remaining", ""),
            })
        elif sample_id in benign_static:
            static = benign_static[sample_id]
            module_path = f"datasets/benign_real/{static['file']}"
            path = repo / module_path
            actual_hash = sha256_file(path)
            size = path.stat().st_size
            validation = True
            counts = static["sections"]
            static_imports = list(static["imports"])
            static_exports = list(static["exports"])
            record.update({"dynamic_available": "no"})
        elif sample_id in suspicious_static:
            static = suspicious_static[sample_id]
            module_path = f"datasets/suspicious_real/{static['module']}"
            path = repo / module_path
            actual_hash = sha256_file(path)
            size = path.stat().st_size
            validation = static["validation"]["passed"]
            counts = static["sections"]
            static_imports = [f"{i['module']}.{i['name']}" for i in static["imports"]]
            static_exports = list(static["exports"])
            record.update({"dynamic_available": "no"})
        else:
            continue

        record.update({
            "module_path": module_path,
            "file_size": size,
            "sha256_match": actual_hash == sample["sha256"],
            "validation_passed": validation,
            "import_count": counts["import"],
            "export_count": counts["export"],
            "memory_count": counts["memory"],
            "function_count": counts["function"],
            "data_segment_count": counts["data"],
            "static_imports": "|".join(static_imports),
            "static_exports": "|".join(static_exports),
        })
        rows.append(record)

    output = root / "features.csv"
    with output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)

    summary = {
        "rows": len(rows),
        "groups": {},
        "dynamic_available": sum(r["dynamic_available"] == "yes" for r in rows),
        "hash_matches": sum(r["sha256_match"] for r in rows),
        "validation_passed": sum(r["validation_passed"] for r in rows),
    }
    for row in rows:
        summary["groups"][row["group"]] = summary["groups"].get(row["group"], 0) + 1
    (root / "extraction_summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    print(f"Wrote {len(rows)} rows to datasets/features.csv")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
