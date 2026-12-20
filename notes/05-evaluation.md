# Part 5: Evaluation Criteria

## Title (working)

Breaking the Capsule: Detecting Malicious Behavior at the WebAssembly Capability Boundary

## Abstract

This part fixes the evaluation criteria before any experiment is run. The evaluation is a feasibility study, not a claim about general malware detection performance. It separates real-world evidence from controlled synthetic evidence, applies lineage-aware splits, and measures both detection quality and analysis coverage. Byte and structure baselines are compared with static capability features, dynamic boundary features, and their combination. Metrics include precision, recall, F1-score, false-positive rate, confusion matrices, analysis time, and coverage of expected boundary events. Success requires a reproducible pipeline, a documented dataset, measurable out-of-sample results or a clear negative finding, and an honest statement of limits. No performance values were available when this protocol was fixed; the executed results are recorded in the addendum and in `eval/RESULTS.md`.

## 1. Purpose and Status

The purpose of this part is to fix the evaluation protocol in advance. This prevents the final numbers from being selected after seeing the results and keeps the practical work within the stated safety boundary. Fixing the protocol first also makes a negative result informative rather than merely disappointing.

The protocol was fixed before the run. Section 12 records the results produced after the feature schema, model, and threshold were frozen. The evaluation answers three questions:

1. Do capability-boundary features add detection signal beyond byte or structure features and simple API rules?
2. What is the false positive cost on benign modules that legitimately use sensitive capabilities?
3. Does the dynamic harness observe the boundary events that the synthetic modules are designed to produce?

The first two questions are evaluated on real and controlled samples separately. The third question is a harness validation question and is not treated as evidence of real-world malware prevalence.

## 2. Ground Truth and Labeling Rules

### 2.1 Label vocabulary

| Label | Meaning | Use in evaluation |
|---|---|---|
| `benign_real` | Real-world module from a benign source with documented provenance | Negative class in real-world evaluation |
| `benign_sensitive_control` | Benign module that uses crypto, clock, randomness, file, or network-like capabilities | Negative class in false positive stress analysis |
| `suspicious_real` | Real-world sample labeled malicious, suspicious, or anomalous by a published source or research dataset | Positive class in real-world evaluation, with confidence recorded |
| `synthetic_inert_suspicious` | Locally built module that models a suspicious capability pattern with mocked or bounded effects | Positive class in controlled evaluation only |
| `synthetic_inert_benign` | Locally built module with a benign purpose and harmless or no host imports | Negative class in controlled evaluation and false positive stress analysis |
| `synthetic_variant` | Functionality-preserving variant of a synthetic or benign control | Used only in robustness analysis and grouped with its parent lineage |

A sample with source label `anomaly` but not confirmed malware is recorded as `suspicious_real`, not as confirmed malicious. A sensitivity analysis will repeat the real-world evaluation without anomaly-only samples.

`synthetic_inert_suspicious` samples are never counted as real malware and are never used to claim prevalence. Their role is to verify that the pipeline observes known boundary behavior under controlled conditions.

### 2.2 Label evidence and confidence

Every sample record must contain:

- source URL, repository, or local build path;
- source label and label method;
- behavior tags;
- SHA-256 hash;
- collection or build date;
- license or source terms;
- lineage identifier;
- host wrapper availability;
- label confidence as high, medium, or low;
- reason for the confidence level.

VirusTotal detections or similar scanner summaries are source metadata. They are not treated as ground truth by themselves. If sources disagree, the conservative label is used and the disagreement is recorded.

Primary metrics use high and medium confidence labels. Low confidence labels are reported separately in a sensitivity analysis. Label values are frozen before static extraction begins.

### 2.3 Evaluation sets

| Set | Samples | Purpose |
|---|---|---|
| E1 real-world detection | `benign_real` and `suspicious_real` | Main out-of-sample detection comparison |
| E2 false positive stress | `benign_real` with sensitive imports, `benign_sensitive_control`, and `synthetic_inert_benign` | Measure false positives on benign-but-sensitive behavior |
| E3 controlled ground truth | `synthetic_inert_suspicious` and benign controls | Verify expected static and dynamic boundary events |
| E4 robustness and lineage | Original samples and their functionality-preserving variants | Test stability under structural change without counting variants as independent samples |

A sample may appear in more than one evaluation set. Set membership is recorded in the manifest, and summary tables must state which set produced each result.

## 3. Splitting and Leakage Control

Lineage is the primary grouping unit. All functionality-preserving variants of the same original sample must remain in the same training, validation, or test fold. This rule applies to WasmMal-derived variants, synthetic variants, and any locally generated robustness variants.

The evaluation uses grouped cross-validation when the dataset is small. If label counts permit, folds are stratified by label and, where possible, by behavior class. If a class is too small for reliable stratification, grouped k-fold cross-validation is used and class counts per fold are reported.

The following rules prevent common sources of leakage:

- the feature schema is frozen before split construction;
- scaling, encoding, frequency tables, and import rarity scores are fitted on training folds only;
- feature selection, if used at all, is performed inside training folds only;
- model hyperparameters and decision thresholds are fixed before test evaluation;
- all baselines use the same samples and the same folds;
- predictions are compared as paired results over identical out-of-fold samples.

If a held-out test set is introduced later, it must be built from unseen lineages. All model choices must be completed before that set is evaluated.

## 4. Metrics

### 4.1 Detection metrics

Let TP be true positives, FP be false positives, TN be true negatives, and FN be false negatives. The primary point is the positive class defined for the evaluation set.

The following metrics are reported:

- Precision = TP / (TP + FP)
- Recall = TP / (TP + FN)
- F1-score = 2 * Precision * Recall / (Precision + Recall)
- False positive rate = FP / (FP + TN)
- Specificity = TN / (TN + FP)
- Confusion matrix with raw TP, FP, TN, and FN counts

Accuracy is reported only as context. It is not a primary metric because the class balance is controlled by the dataset design and does not reflect real-world prevalence.

ROC-AUC or threshold-free score analysis may be reported when a model produces scores. These are secondary metrics. The operating threshold must be recorded, and false positive rate must be reported at that threshold.

### 4.2 Coverage and operational metrics

Detection metrics alone are insufficient because a detector can appear accurate by ignoring samples it cannot analyze. The following operational metrics are reported:

| Metric | Definition |
|---|---|
| Static coverage | Successfully validated and statically extracted modules divided by modules submitted |
| Dynamic coverage | Modules with complete traces divided by modules eligible for dynamic execution |
| Eligible for dynamic execution | Modules that pass validation and whose required host capabilities can be provided by the sandbox harness |
| Overall coverage | Modules with both static and dynamic records divided by modules eligible for both stages |
| Event coverage | Expected boundary events observed divided by expected boundary events declared for synthetic controls |
| Host-unknown rate | Modules with missing host code divided by modules requiring host context |
| Static analysis time | Wall-clock and CPU time for validation and static extraction per sample |
| Dynamic analysis time | Wall-clock and CPU time for sandbox execution and trace collection per sample |
| Total analysis time | Static and dynamic time combined per sample |
| Explanation coverage | Flagged samples with a complete explanation record divided by flagged samples |

Timeouts and failed runs are reported explicitly. They are not silently excluded from timing summaries. Medians and ranges are preferred over means alone because a small number of timeouts can distort the mean.

### 4.3 Uncertainty and comparison

With a small dataset, results are described as feasibility evidence. Confidence intervals may be reported using bootstrap resampling over lineage groups when the number of groups is sufficient. Otherwise, the sample count is reported and the result is treated as descriptive.

Model comparisons are paired over the same out-of-fold predictions. Differences are reported with raw counts and metric differences. Statistical significance is claimed only when an appropriate test is justified by the design and sample size.

## 5. Baselines and Feature Sets

The following configurations are evaluated:

| ID | Configuration | Input | Role |
|---|---|---|---|
| B0 | Signature and API list | Suspicious imports, strings, and simple rules | Simplest practical baseline |
| B1 | Static byte and structure | File size, section sizes, opcode histogram, entropy, function counts | Byte-level baseline |
| B2 | Static capability | Imports, exports, memory declarations, call-to-import structure | Static ablation |
| B3 | Dynamic boundary | Observed host call names, sequences, frequencies, argument categories, resource indicators | Dynamic ablation |
| B4 | Hybrid capability boundary | Static and dynamic boundary features combined | Proposed detector |

Interpretable classifiers such as logistic regression, random forest, and support vector machine are used where appropriate. Each model uses fixed or training-fold-selected settings that are recorded in the experiment log. The same preprocessing rules are applied to every feature set.

B4 is the proposed detector. B0 and B1 represent simpler baselines. B2 and B3 are ablations that show whether the contribution comes from static declarations, dynamic use, or their combination.

## 6. Ablation and Research Questions

| Question | Evidence required |
|---|---|
| Do boundary features improve over byte and structure features? | B2 and B4 compared with B1 on E1 using the same folds |
| Does hybrid analysis improve over single-view analysis? | B4 compared with B2 and B3 on E1 and E3 |
| Which capabilities or combinations are most discriminative? | Model coefficients, feature importance, or rule support, reported as association rather than causation |
| What is the false positive cost? | False positive rate and confusion matrix on E2 |
| Do capability features survive structural change? | E4 results grouped by lineage, with variants never split across folds |
| What happens when host code is missing? | Stratification of metrics by `host_wrapper_available` and `host-unknown rate` |
| Does dynamic execution discover behavior not visible statically? | Cases where B3 or B4 flags a sample that B2 misses, with trace evidence |
| Does static analysis catch behavior that one dynamic run misses? | Cases where B2 flags a sample that B3 misses, with static evidence |

Feature importance is used for explanation only. It is not treated as proof that a capability causes malicious behavior.

## 7. Success Criteria for a Feasible First Paper

A successful first study does not require high detection accuracy by itself. The project is testing whether a research question can be measured credibly. The following conditions define a defensible feasibility result:

1. **Reproducible pipeline.** Feature extraction, sandbox configuration, model settings, seeds, and tool versions are recorded. A second run with the same manifest produces the same extracted records.
2. **Documented dataset.** The final dataset meets the minimum viable size defined in Part 4. Every sample has provenance, hash, label, confidence, and lineage identifier.
3. **Complete measurement.** Precision, recall, F1-score, false positive rate, confusion matrix, coverage, and analysis time are reported for each applicable baseline.
4. **Clear comparison.** The hybrid boundary configuration either improves a primary metric over the baselines or produces a clear negative finding with enough evidence to explain why the boundary signal was insufficient under the current dataset and harness.
5. **Honest separation.** Real-world results and synthetic controlled results are reported separately. Synthetic modules are not used to claim real-world performance.
6. **Lineage control.** No mutated variants from the same original appear in different folds. Dataset size is reported both as file count and as lineage count where duplication exists.
7. **Safety compliance.** All dynamic runs remain inside the sandbox with sinkholed or denied capabilities. No live command and control, real exfiltration, credential theft, persistence, or real mining infrastructure is used.
8. **Explicit limits.** The final report states the effects of small sample size, cryptojacking skew, missing host code, limited dynamic triggers, and synthetic simplification.

If these conditions hold, the WASM direction is feasible for a short paper even if the empirical result is negative. If the pipeline cannot produce reproducible traces or if labels and lineage cannot be documented, the study is not ready and the fallback direction should be reconsidered.

## 8. Reporting Checklist

The final evaluation section must include:

- dataset manifest version and SHA-256 hashes;
- label freeze date;
- feature schema version;
- tool and runtime versions;
- sandbox configuration and resource limits;
- split groups, fold counts, and random seeds;
- model settings and decision thresholds;
- confusion matrices for each baseline;
- precision, recall, F1-score, and false positive rate;
- coverage and analysis time;
- excluded samples with reasons;
- separate real-world and synthetic interpretations;
- safety statement for all executed samples.

Any sample excluded after extraction begins must remain in the manifest with an exclusion reason. Exclusions must not be decided by model output.

## 9. Threats to Validity

The main threats are:

- small dataset size, which limits generalization;
- cryptojacking skew in public malicious samples;
- lineage duplication in mutation-based datasets;
- missing host wrappers, which reduce dynamic interpretability;
- dynamic traces that do not trigger all relevant paths;
- synthetic modules that simplify real malicious behavior;
- label noise from scanner-derived labels;
- dependence on one runtime and one capability schema;
- structural variants that may be correlated and not independent.

These threats must be discussed beside the results, not deferred to a final sentence.

## 10. Conclusion

This evaluation design treats capability-boundary detection as a measurable research question while keeping the evidence honest. It compares simple baselines with static, dynamic, and hybrid boundary features under lineage-aware splits. It measures false positives on benign-but-sensitive modules and validates the harness through inert synthetic controls. The design privileges interpretability and measurement discipline over raw accuracy. The outcome will be judged by reproducibility, measurement quality, clear comparison, and honest limits. A negative result remains useful if it is well measured and clearly explained.

## 11. Expected Output of Part 5

The output of this part is a fixed evaluation protocol that can be implemented directly after the dataset and pipeline are ready:

- frozen label rules;
- frozen evaluation sets;
- lineage-aware split policy;
- metric definitions;
- baseline configurations;
- ablation questions;
- feasibility success criteria;
- reporting checklist.

This protocol prepares the practical run without claiming any result before that run is performed.

## 12. Frozen Run Addendum

On 2026-12-20, the protocol was executed on the frozen 22-row manifest with `eval/extract_features.py` and `eval/run_baselines.py`. Feature names, model settings, threshold, and fold count were fixed before results were generated. No hyperparameter search was performed.

The split rule was finalized as `GroupKFold(n_splits=5, shuffle=True, random_state=42)` for every set, grouped by `lineage_id` with `sample_id` fallback. E1 uses grouped k-fold because its negative class has four samples, which is below the five-fold count. This applies the small-class rule in Section 3. Fold class counts are retained in `eval/baseline_results.json`. No scikit-learn small-class warning remains.

| Set | Configuration | F1 | False positive rate | Note |
|---|---|---:|---:|---|
| E1 | B0 signature and API list | 0.909 | 0.000 | 5 TP, 1 FN, 4 TN |
| E1 | B1 static byte and structure | 1.000 | 0.000 | 6 TP, 4 TN, descriptive only |
| E1 | B2 static capability | 0.857 | 0.500 | 6 TP, 2 FP, 2 TN |
| E2 | B2 false positive stress | not applicable | 0.333 | 2 alerts on 6 negative samples |
| E3 | B2, B3, B4 | 0.923 each | 0.000 | 6 TP, 1 FN, 2 TN, inert lab only |
| E4 | B2 | 0.900 | 0.500 | 9 TP, 1 FP, 1 FN, 1 TN |
| E4 | B3, B4 | 0.889 each | 0.000 | 8 TP, 2 FN, 2 TN, inert lab only |

Coverage was 22/22 static hash matches and validation passes. Thirteen dynamic traces were available, all from the inert lab and the WASI benign spike. No real suspicious trace was part of the frozen evaluation, so E1 B3 and E1 B4 were not computed. The harness matched 12/12 expected synthetic traces.

The real-sample comparison does not show an advantage for static capability features over the simpler baselines in this run. E1 B2 is 0.143 F1 below B1 and 0.052 below B0. This is a clear negative finding under the current ten-sample, static-only, cryptojacking-skewed subset. It is not evidence that capability-boundary features cannot work in a larger or dynamically traced corpus. E1 B1 perfect separation on ten samples and six suspicious lineages is descriptive and should not be generalized.

The hybrid configuration also shows no gain in the controlled sets. E3 B4 equals B2 and B3. E4 B4 is 0.011 below B2 and equal to B3. These results validate the harness but do not answer whether hybrid analysis improves detection on real suspicious modules. The improvement question remains open until a safe mocked host can produce comparable dynamic traces for real samples.

Timing values are non-deterministic and are kept in `eval/timing.json` outside the frozen feature file. Confusion matrices, fold counts, per-sample predictions, and machine-readable metrics are in `eval/baseline_results.json`. The human-readable report is `eval/RESULTS.md`.

A later mocked Emscripten spike traced the six suspicious modules and three benign Emscripten-style modules under a sinkholed host, but it did not produce class-comparable coverage. The suspicious runs are fuel-truncated, one benign module reaches two events, and two benign modules reach none. The frozen evaluation was not changed, and E1 B3 and B4 remain uncomputed. Details are in `spike/real-emscripten/README.md` and `spike/real-emscripten/summary.json`.
