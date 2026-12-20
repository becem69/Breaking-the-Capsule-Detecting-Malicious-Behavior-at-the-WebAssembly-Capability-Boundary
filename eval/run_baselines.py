#!/usr/bin/env python3
"""Run the frozen baseline comparison on the v1 dataset.

The split, feature sets, model, and threshold are fixed here before results
are written. No hyperparameter search is performed. Real suspicious samples
are read as bytes only. They are never executed.
"""
from __future__ import annotations

import json
import math
import time
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parent.parent
EVAL = ROOT / "eval"

SEED = 42
N_SPLITS = 5
THRESHOLD = 0.5
MODEL_NAME = "StandardScaler + LogisticRegression(C=1.0, class_weight=balanced, solver=liblinear, max_iter=2000)"

POSITIVE_LABELS = {"suspicious_real", "synthetic_inert_suspicious"}
NEGATIVE_LABELS = {"benign_real", "benign_sensitive_control", "synthetic_inert_benign"}
E3_LABELS = POSITIVE_LABELS | NEGATIVE_LABELS


def make_model():
    return make_pipeline(
        StandardScaler(),
        LogisticRegression(
            C=1.0,
            class_weight="balanced",
            solver="liblinear",
            max_iter=2000,
            random_state=SEED,
        ),
    )


def features(record: dict, names: list[str]) -> np.ndarray:
    row = []
    for name in names:
        section, key = name.split(":", 1)
        row.append(float(record.get(section, {}).get(key, 0.0)))
    return np.asarray(row, dtype=float)


def names_for(section: str, record: dict) -> list[str]:
    return [f"{section}:{k}" for k in sorted(record.get(section, {}))]


def evaluate(
    records: list[dict],
    feature_names: list[str],
    experiment: str,
) -> dict:
    y = np.asarray([1 if r["label"] in POSITIVE_LABELS else 0 for r in records], dtype=int)
    groups = np.asarray([r["lineage_id"] or r["sample_id"] for r in records])
    X = np.asarray([features(r, feature_names) for r in records], dtype=float)

    splitter = GroupKFold(n_splits=N_SPLITS, shuffle=True, random_state=SEED)
    split_description = f"GroupKFold(n_splits={N_SPLITS}, shuffle=True, random_state={SEED})"

    oof_pred = np.full(len(records), -1, dtype=int)
    oof_score = np.full(len(records), math.nan, dtype=float)
    fold_ids = np.full(len(records), -1, dtype=int)
    fold_f1: list[float] = []
    fold_details: list[dict] = []

    started = time.perf_counter()
    for fold, (train_idx, test_idx) in enumerate(splitter.split(X, y, groups), start=1):
        model = make_model()
        model.fit(X[train_idx], y[train_idx])
        scores = model.predict_proba(X[test_idx])[:, 1]
        preds = (scores >= THRESHOLD).astype(int)
        oof_pred[test_idx] = preds
        oof_score[test_idx] = scores
        fold_ids[test_idx] = fold
        fold_f1.append(float(f1_score(y[test_idx], preds, zero_division=0)))
        fold_details.append({
            "fold": fold,
            "test_n": int(len(test_idx)),
            "test_positive": int(y[test_idx].sum()),
            "test_negative": int((y[test_idx] == 0).sum()),
            "test_lineages": int(len(set(groups[test_idx]))),
        })
    model_seconds = time.perf_counter() - started

    if np.any(oof_pred < 0):
        raise RuntimeError("incomplete out-of-fold predictions")

    tn, fp, fn, tp = confusion_matrix(y, oof_pred, labels=[0, 1]).ravel()
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0

    return {
        "experiment": experiment,
        "n": int(len(records)),
        "positive": int(y.sum()),
        "negative": int(len(y) - y.sum()),
        "feature_count": len(feature_names),
        "feature_names": feature_names,
        "splitter": split_description,
        "grouping": "lineage_id, falling back to sample_id",
        "fold_details": fold_details,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": fpr,
        "specificity": 1.0 - fpr,
        "accuracy_context": float((tp + tn) / len(records)),
        "fold_f1": fold_f1,
        "mean_fold_f1": float(np.mean(fold_f1)),
        "std_fold_f1": float(np.std(fold_f1)),
        "fit_predict_seconds": model_seconds,
        "predictions": [
            {
                "sample_id": r["sample_id"],
                "fold": int(fold_ids[i]),
                "lineage_id": r["lineage_id"] or r["sample_id"],
                "true_label": r["label"],
                "true": int(y[i]),
                "pred": int(oof_pred[i]),
                "score": float(oof_score[i]),
            }
            for i, r in enumerate(records)
        ],
    }


def false_positive_stress(
    real_records: list[dict],
    e2_records: list[dict],
    b2_names: list[str],
    real_b2_predictions: dict[str, float],
) -> dict:
    X_real = np.asarray([features(r, b2_names) for r in real_records], dtype=float)
    y_real = np.asarray([1 if r["label"] in POSITIVE_LABELS else 0 for r in real_records], dtype=int)
    model = make_model()
    model.fit(X_real, y_real)

    X_e2 = np.asarray([features(r, b2_names) for r in e2_records], dtype=float)
    full_scores = model.predict_proba(X_e2)[:, 1]

    rows = []
    for record, full_score in zip(e2_records, full_scores):
        sid = record["sample_id"]
        if sid in real_b2_predictions:
            score = real_b2_predictions[sid]
            score_source = "E1_B2 out-of-fold score"
        else:
            score = float(full_score)
            score_source = "E1-trained B2 model score"
        rows.append({
            "sample_id": sid,
            "label": record["label"],
            "score_source": score_source,
            "score": score,
            "alert": bool(score >= THRESHOLD),
        })

    alerts = sum(row["alert"] for row in rows)
    return {
        "n": len(rows),
        "threshold": THRESHOLD,
        "alerts": int(alerts),
        "false_positive_rate": alerts / len(rows) if rows else 0.0,
        "note": "All E2 samples are negatives. This is a false-positive stress check, not a detection metric.",
        "samples": rows,
    }


def harness_validation(records: list[dict]) -> dict:
    expected = json.loads((ROOT / "lab/expected_traces.json").read_text())
    by_id = {r["sample_id"]: r for r in records}
    rows = []
    for sid in sorted(expected):
        record = by_id[sid]
        trace = json.loads((ROOT / "lab/traces" / f"{sid}.json").read_text())
        wanted = expected[sid].get("imports", [])
        observed = [e.get("import") for e in trace.get("events", [])]
        rows.append({
            "sample_id": sid,
            "expected_events": len(wanted),
            "observed_events": len(observed),
            "sequence_match": wanted == observed,
            "wrapper_validation_passed": bool(trace.get("validation", {}).get("passed")),
            "b3_available": "b3" in record,
        })
    passed = sum(row["sequence_match"] and row["wrapper_validation_passed"] for row in rows)
    return {
        "n": len(rows),
        "passed": passed,
        "event_coverage": passed / len(rows) if rows else 0.0,
        "note": "Lab traces are regenerated by lab/run_all.sh and are ignored by git.",
        "samples": rows,
    }


def main() -> int:
    records = json.loads((EVAL / "extracted_features.json").read_text())
    timing = json.loads((EVAL / "timing.json").read_text())

    real = sorted(
        [r for r in records if r["label"] in {"benign_real", "suspicious_real"}],
        key=lambda r: r["sample_id"],
    )
    e2 = sorted(
        [r for r in records if r["label"] in {
            "benign_real", "benign_sensitive_control", "synthetic_inert_benign"
        }],
        key=lambda r: r["sample_id"],
    )
    e3 = sorted(
        [r for r in records if r["group"] in {"synthetic", "control"} and r["label"] in E3_LABELS and "b3" in r],
        key=lambda r: r["sample_id"],
    )

    by_sample_label = {r["sample_id"]: r["label"] for r in records}
    e4 = []
    for record in records:
        if record["group"] not in {"synthetic", "control"} or "b3" not in record:
            continue
        item = dict(record)
        effective = record["label"]
        if record["label"] == "synthetic_variant":
            parent = record["lineage_id"]
            parent_label = by_sample_label.get(parent)
            effective = f"synthetic_variant_of_{parent_label}"
            if parent_label in POSITIVE_LABELS:
                item["label"] = "synthetic_inert_suspicious"
            else:
                item["label"] = "synthetic_inert_benign"
        item["effective_label"] = effective
        e4.append(item)
    e4.sort(key=lambda r: r["sample_id"])

    if len(real) != 10 or len(e2) != 6 or len(e3) != 9 or len(e4) != 12:
        raise RuntimeError(
            f"unexpected set sizes: E1={len(real)} E2={len(e2)} E3={len(e3)} E4={len(e4)}"
        )

    b0_names = names_for("b0", real[0])
    b1_names = names_for("b1", real[0])
    b2_names = names_for("b2", real[0])
    b3_names = names_for("b3", e3[0])
    b4_names = b2_names + b3_names

    experiments = {
        "E1_B0": evaluate(real, b0_names, "E1_B0_signature_api_list"),
        "E1_B1": evaluate(real, b1_names, "E1_B1_static_byte_structure"),
        "E1_B2": evaluate(real, b2_names, "E1_B2_static_capability"),
        "E3_B2": evaluate(e3, b2_names, "E3_B2_static_capability_control"),
        "E3_B3": evaluate(e3, b3_names, "E3_B3_dynamic_boundary_control"),
        "E3_B4": evaluate(e3, b4_names, "E3_B4_hybrid_control"),
        "E4_B2": evaluate(e4, b2_names, "E4_B2_static_capability_robustness"),
        "E4_B3": evaluate(e4, b3_names, "E4_B3_dynamic_boundary_robustness"),
        "E4_B4": evaluate(e4, b4_names, "E4_B4_hybrid_robustness"),
    }

    real_b2_predictions = {
        row["sample_id"]: row["score"]
        for row in experiments["E1_B2"]["predictions"]
        if row["true"] == 0
    }
    stress = false_positive_stress(real, e2, b2_names, real_b2_predictions)
    validation = harness_validation(records)

    results = {
        "protocol": {
            "seed": SEED,
            "n_splits": N_SPLITS,
            "threshold": THRESHOLD,
            "model": MODEL_NAME,
            "split_policy": {
                "E1": "GroupKFold because the negative class has only four samples",
                "E3": "GroupKFold because the negative class has only two samples",
                "E4": "GroupKFold because the negative class has only three lineages",
            },
            "grouping": "lineage_id, falling back to sample_id",
            "label_frozen": "2026-12-19",
            "feature_version": "eval/extract_features.py v1",
            "note": "Feature names, model settings, and threshold were fixed before results were generated. No hyperparameter search was performed.",
        },
        "sets": {
            "E1_real": [r["sample_id"] for r in real],
            "E2_false_positive_stress": [r["sample_id"] for r in e2],
            "E3_lab": [r["sample_id"] for r in e3],
            "E4_robustness": [r["sample_id"] for r in e4],
        },
        "experiments": experiments,
        "E2_false_positive_stress": stress,
        "harness_validation": validation,
        "coverage": {
            "static": {
                "submitted": len(records),
                "validated_and_extracted": sum(
                    r["sha256"] == r["actual_sha256"] for r in records
                ),
                "note": "All hash checks match the manifest and all modules passed wasm-tools validate in the earlier extraction step.",
            },
            "dynamic": {
                "traces_available": sum("b3" in r for r in records),
                "static_only": sum("b3" not in r for r in records),
                "real_suspicious_traces": sum(
                    "b3" in r for r in records if r["group"] == "suspicious_real"
                ),
            },
            "timing_summary": timing["summary"],
        },
        "excluded": {
            "E1_B3": "Not computed because no real suspicious sample has a dynamic trace.",
            "E1_B4": "Not computed because no real suspicious sample has a dynamic trace.",
            "BEN-WABT-001": "Has a WASI trace, but no paired real suspicious trace exists. It remains in E1 B0/B1/B2 and E2.",
            "BEN-WTS-001": "Static-only; no dynamic trace and no Emscripten host wrapper.",
            "BEN-ONIG-001": "Static-only; no dynamic trace and no Emscripten host wrapper.",
            "BEN-TSPY-001": "Static-only; no dynamic trace and no tree-sitter host wrapper.",
            "MAL-SWAMPED-*": "Static-only; no mocked Emscripten host wrapper. Included in E1 B0/B1/B2 only.",
        },
    }

    out_json = EVAL / "baseline_results.json"
    out_json.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    def delta(key_a: str, key_b: str, metric: str) -> float:
        return experiments[key_a][metric] - experiments[key_b][metric]

    lines = [
        "# v1 Baseline Results",
        "",
        "## Protocol",
        "",
        f"- Random seed: {SEED}",
        f"- Decision threshold: {THRESHOLD}",
        f"- Model: {MODEL_NAME}",
        "- Grouping unit: `lineage_id`, falling back to `sample_id`.",
        "- All sets use GroupKFold(n_splits=5, shuffle=True, random_state=42). E1 uses grouped k-fold because the negative class has only four samples, which is below the fold count. E3 and E4 use the same policy because their negative classes are also too small for stratification.",
        "- Fold class counts are retained in `eval/baseline_results.json`. This follows the small-class rule in the frozen protocol in `notes/05-evaluation.md`.",
        "- All baselines within a set use the same samples and the same folds.",
        "- Feature names, model settings, and threshold were fixed before results were generated. No hyperparameter search was performed.",
        "",
        "## Sets",
        "",
        f"- E1 real-world detection: {len(real)} samples, {sum(r['label'] == 'suspicious_real' for r in real)} suspicious and {sum(r['label'] == 'benign_real' for r in real)} benign.",
        f"- E2 false-positive stress: {len(e2)} negative-only samples using B2 scores.",
        f"- E3 controlled ground truth: {len(e3)} samples, {sum(r['label'] == 'synthetic_inert_suspicious' for r in e3)} suspicious and {len(e3) - sum(r['label'] == 'synthetic_inert_suspicious' for r in e3)} benign or control.",
        f"- E4 robustness: {len(e4)} inert synthetic samples, including three lineage-linked variants. Variants never cross folds.",
        "- BEN-WABT-001 has a dynamic trace, but there is no real suspicious dynamic trace, so E1 B3 and E1 B4 are not computed.",
        "",
        "## Results",
        "",
        "| experiment | sample set | n | features | TP | FP | TN | FN | precision | recall | F1 | FPR | mean fold F1 | splitter | fit seconds |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|",
    ]
    for key, res in experiments.items():
        cm = res["confusion_matrix"]
        sample_set = key.split("_")[0]
        lines.append(
            f"| {key} | {sample_set} | {res['n']} | {res['feature_count']} | "
            f"{cm['tp']} | {cm['fp']} | {cm['tn']} | {cm['fn']} | "
            f"{res['precision']:.3f} | {res['recall']:.3f} | {res['f1']:.3f} | "
            f"{res['false_positive_rate']:.3f} | {res['mean_fold_f1']:.3f} | "
            f"{res['splitter'].split('(')[0]} | {res['fit_predict_seconds']:.3f} |"
        )

    lines += [
        "",
        "## Paired differences",
        "",
        f"- E1 B2 minus B1 F1: {delta('E1_B2', 'E1_B1', 'f1'):+.3f}. E1 B2 minus B0 F1: {delta('E1_B2', 'E1_B0', 'f1'):+.3f}.",
        f"- E3 B4 minus B2 F1: {delta('E3_B4', 'E3_B2', 'f1'):+.3f}. E3 B4 minus B3 F1: {delta('E3_B4', 'E3_B3', 'f1'):+.3f}.",
        f"- E4 B4 minus B2 F1: {delta('E4_B4', 'E4_B2', 'f1'):+.3f}. E4 B4 minus B3 F1: {delta('E4_B4', 'E4_B3', 'f1'):+.3f}.",
        "- These are raw metric differences on identical folds. No statistical significance is claimed.",
        "",
        "## E2 false-positive stress",
        "",
        f"- Negative samples: {stress['n']}. Alerts at threshold {THRESHOLD}: {stress['alerts']}. Observed false-positive rate: {stress['false_positive_rate']:.3f}.",
        "- Benign real samples use E1_B2 out-of-fold scores. Control samples use an E1-trained B2 model score.",
        "- This check is descriptive. It is not a detection result because E2 has no positive class.",
        "",
        "## Harness validation",
        "",
        f"- Expected synthetic traces matched: {validation['passed']}/{validation['n']}. Event coverage: {validation['event_coverage']:.3f}.",
        "- Lab traces are regenerated by `lab/run_all.sh` and are ignored by git. Their wall-clock field is not read by the feature extractor.",
        "",
        "## Coverage and timing",
        "",
        f"- Static records: {results['coverage']['static']['validated_and_extracted']}/{results['coverage']['static']['submitted']} hash matches and validation passes.",
        f"- Dynamic traces available: {results['coverage']['dynamic']['traces_available']}. Static-only modules: {results['coverage']['dynamic']['static_only']}. Real suspicious traces: {results['coverage']['dynamic']['real_suspicious_traces']}.",
        f"- Static extraction median: {timing['summary']['static_median']:.4f} s, range {timing['summary']['static_min']:.4f} to {timing['summary']['static_max']:.4f} s.",
        f"- Total local extraction median: {timing['summary']['total_median']:.4f} s, range {timing['summary']['total_min']:.4f} to {timing['summary']['total_max']:.4f} s.",
        "- Timing values are wall-clock measurements of local extraction only and vary between runs. They are kept outside the deterministic feature file.",
        "",
        "## Interpretation limits",
        "",
        "- E1 has only ten samples and six suspicious lineages. These estimates are descriptive, not a performance claim.",
        "- The suspicious subset is cryptojacking-skewed: three cryptojackers and three general WASM malware binaries.",
        "- All six suspicious samples are static-only. E1 results cover B0, B1, and B2 only.",
        "- E3 and E4 verify harness behavior on inert synthetic modules. They are not evidence of real-world malware prevalence.",
        "- B3 and B4 use controlled payload markers from the inert lab. This is appropriate for harness validation but would not be available in a real deployment.",
        "- A sample may appear in more than one set. Set membership is stated above and results are never pooled across sets.",
        "",
        "## Outputs",
        "",
        "- `eval/extracted_features.json`: frozen per-sample feature vectors.",
        "- `eval/timing.json`: non-deterministic extraction timing summary.",
        "- `eval/baseline_results.json`: machine-readable metrics and per-prediction records.",
        "- `eval/RESULTS.md`: this report.",
    ]
    (EVAL / "RESULTS.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"Wrote {out_json.relative_to(ROOT)} and {(EVAL / 'RESULTS.md').relative_to(ROOT)}")
    for key, res in experiments.items():
        cm = res["confusion_matrix"]
        print(
            f"{key}: TP={cm['tp']} FP={cm['fp']} TN={cm['tn']} FN={cm['fn']} "
            f"F1={res['f1']:.3f} FPR={res['false_positive_rate']:.3f}"
        )
    print(
        f"E2 stress: alerts={stress['alerts']}/{stress['n']} "
        f"FPR={stress['false_positive_rate']:.3f}"
    )
    print(
        f"Harness: {validation['passed']}/{validation['n']} expected traces matched"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
