#!/usr/bin/env python3
"""Small rule-based detector demo over the inert synthetic capability features.

This is a teaching baseline for the lab corpus. It does not claim to detect
real-world malware. Import names are mapped to capability categories, and the
decision uses declared capabilities, observed call order, and repetition.
"""
from __future__ import annotations

import csv
from pathlib import Path

root = Path(__file__).resolve().parent

CAPABILITY = {
    "lab.canary_read": "file_read",
    "lab.mock_send": "send",
    "lab.mock_connect": "network_connect",
    "lab.work_tick": "compute_loop",
    "lab.emit_marker": "marker_emit",
    "lab.hash_step": "hash",
    "lab.log_event": "log",
}

TRUTH_CLASS = {
    "synthetic_inert_suspicious": "suspicious",
    "synthetic_variant": "suspicious",
    "benign_sensitive_control": "benign_sensitive",
    "synthetic_inert_benign": "benign",
}


def to_categories(value: str) -> list[str]:
    return [CAPABILITY.get(item, "other") for item in value.split("|") if item]


def classify(row: dict) -> tuple[str, int, str]:
    dynamic = to_categories(row["call_sequence"])
    static = to_categories(row["static_imports"])
    score = 0
    reasons: list[str] = []

    if "file_read" in dynamic and "send" in dynamic:
        if dynamic.index("file_read") < dynamic.index("send"):
            score += 3
            reasons.append("file read followed by send")

    if dynamic.count("compute_loop") >= 10:
        score += 2
        reasons.append("repeated compute-loop calls")

    if "send" in dynamic:
        score += 2
        reasons.append("mocked send capability used")

    if "network_connect" in dynamic:
        score += 2
        reasons.append("mocked connect endpoint supplied")

    if "file_read" in dynamic:
        score += 2
        reasons.append("file probe capability used")

    if "marker_emit" in dynamic and int(row["data_segment_count"]) > 0:
        score += 2
        reasons.append("marker emitted after embedded data")

    if "hash" in dynamic and "send" not in dynamic:
        reasons.append("hash capability without external transfer")

    if score >= 2:
        prediction = "suspicious"
    elif "hash" in dynamic:
        prediction = "benign_sensitive"
    else:
        prediction = "benign"

    if not reasons:
        reasons.append("no suspicious boundary evidence")

    return prediction, score, "; ".join(reasons)


def main() -> int:
    with (root / "features.csv").open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))

    output_rows = []
    correct = 0
    for row in rows:
        prediction, score, reason = classify(row)
        truth = TRUTH_CLASS.get(row["label"], row["label"])
        matched = prediction == truth
        correct += int(matched)
        output_rows.append({
            "sample_id": row["sample_id"],
            "ground_truth_class": truth,
            "predicted_class": prediction,
            "score": score,
            "matched": matched,
            "reason": reason,
        })

    with (root / "detections.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle, fieldnames=list(output_rows[0].keys()), lineterminator="\n"
        )
        writer.writeheader()
        writer.writerows(output_rows)

    print(f"Rule baseline matched {correct}/{len(rows)} synthetic controls.")
    for row in output_rows:
        print(
            f"{row['sample_id']}: truth={row['ground_truth_class']} "
            f"predicted={row['predicted_class']} score={row['score']}"
        )
        print(f"  reason: {row['reason']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
