# v1 Extraction Report

## Scope of this step

Step 4 merged verified static and dynamic capability features into one dataset-level table. The safe subset used previously pinned real benign samples and the inert synthetic lab. A later addition brought in six real suspicious samples from a pinned SWAMPED commit under an explicit authorization for real malicious research sample handling. Those six samples were processed statically only in that extraction step. A later separate spike executed them only inside a sinkholed mocked Emscripten host, as documented in `spike/real-emscripten/README.md`.

The remaining candidate pools in `datasets/candidates.csv`, including WasmMal originals and the wider SWAMPED set, are still metadata-only. No perturbed variants were selected.

## Outputs

- `datasets/features.csv`: one row per collected/seeded sample, with group, label, lineage, hash check, static counts, imports, exports, dynamic availability, boundary calls, status, and fuel where available.
- `datasets/extraction_summary.json`: machine-readable coverage summary.
- `datasets/build_features.py`: reproducible merge script.
- `datasets/suspicious_real/`: six original real suspicious binaries, static JSON summaries, and a provenance README.

## Coverage

| group | samples | labels | dynamic traces | boundary events |
|---|---:|---|---:|---:|
| real_benign | 4 | `benign_real`: 4 | 1 | 26 |
| suspicious_real | 6 | `suspicious_real`: 6 | 0 | 0 |
| control | 1 | `benign_sensitive_control`: 1 | 1 | 1 |
| synthetic | 11 | `synthetic_inert_benign`: 1, `synthetic_inert_suspicious`: 7, `synthetic_variant`: 3 | 11 | 23 |

Totals: 22 rows, 22 SHA-256 matches against source manifests, 22 validation passes, and 13 dynamic traces available. The missing dynamic traces are for 3 real benign browser/Emscripten-style modules and all 6 real suspicious browser/Emscripten-style modules. They require project-specific host wiring for `env` allocators, memory, table, time, lock, syscall, and callbacks. They are static-only for now and are labeled `dynamic_available=no`.

## Real benign detail

| sample_id | static source | dynamic source | imports | exports | functions | dynamic events |
|---|---|---|---:|---:|---:|---:|
| BEN-WABT-001 | `spike/real-benign/static_features.json` | `spike/real-benign/trace.json` | 8 | 2 | 64 | 26 |
| BEN-WTS-001 | `datasets/benign_real/BEN-WTS-001.static.json` | none | 17 | 113 | 234 | 0 |
| BEN-ONIG-001 | `datasets/benign_real/BEN-ONIG-001.static.json` | none | 4 | 15 | 209 | 0 |
| BEN-TSPY-001 | `datasets/benign_real/BEN-TSPY-001.static.json` | none | 9 | 3 | 11 | 0 |

The only dynamically traced real benign sample is the WASI benchmark `BEN-WABT-001`. Its 26 events come from 5 observed imports out of 8 declared imports. The observed set is `args_sizes_get`, `args_get`, `fd_fdstat_get`, `clock_time_get`, and `fd_write`. The unused declared imports are `fd_close`, `fd_seek`, and `proc_exit`. This is the concrete declared-versus-observed gap that motivates the hybrid method.

The three browser/Emscripten-style benign samples are static-only. Their imports are mostly `env` callbacks plus limited WASI-like descriptor writes. They are useful for capability-surface extraction and false-positive analysis but cannot yet support dynamic claims.

## Real suspicious detail

| sample_id | source set | behavior tag | imports | exports | functions | data segments |
|---|---|---|---:|---:|---:|---:|
| MAL-SWAMPED-CJ-001 | Cryptojackers_43 | cryptojacking | 14 | 8 | 30 | 3 |
| MAL-SWAMPED-CJ-002 | Cryptojackers_43 | cryptojacking | 24 | 24 | 62 | 10 |
| MAL-SWAMPED-CJ-003 | Cryptojackers_43 | cryptojacking | 14 | 7 | 29 | 3 |
| MAL-SWAMPED-GM-001 | Malware_31 | wasm_malware_unspecified | 23 | 19 | 49 | 8 |
| MAL-SWAMPED-GM-002 | Malware_31 | wasm_malware_unspecified | 23 | 23 | 61 | 9 |
| MAL-SWAMPED-GM-003 | Malware_31 | wasm_malware_unspecified | 20 | 5 | 112 | 24 |

All six come from one pinned SWAMPED commit and are original entries, not perturbed variants. Their normalized label is `suspicious_real`, with source labels retained separately in the manifest. The three `GM` samples were confirmed byte-identical to the corresponding WasmMal files, so their provenance is traceable through both published datasets. The three `CJ` samples have filename prefixes that match their computed SHA-256 values.

All six declare `env` imports in an Emscripten-style browser runtime. None declares a WASI preview1 import. They were hashed, validated, and summarized with static tools only. No dynamic trace exists for them, so B3 and B4 cannot be measured on these rows until a dedicated mocked host is built.

## Synthetic and control detail

The 12 inert lab samples remain the controlled ground truth. All 12 validated, ran under mocked `lab.*` imports, and produced traces that matched their expected import sequences. `datasets/features.csv` preserves their frozen labels and lineage IDs, including `SYN-OBF-001` linked to `SYN-STAGE-001`, and `SYN-NETIOC-002` and `SYN-OBFIOC-001` linked to `SYN-NETIOC-001`.

## Reporting separation

`features.csv` separates four reporting groups via the `group` column: `real_benign`, `suspicious_real`, `control`, and `synthetic`. Synthetic samples are not used as evidence of real-world prevalence. Real suspicious results are limited to static capability surfaces because no suspicious sample was executed. Real benign, control, and synthetic results come from separate sources and are never pooled into a single prevalence claim.

## Baseline use of this dataset

`eval/extract_features.py` and `eval/run_baselines.py` froze the feature schema, model, threshold, and folds before generating results. Every computed experiment uses `GroupKFold(n_splits=5, shuffle=True, random_state=42)` with lineage grouping. The 22-row dataset produced 22/22 static hash matches, 13 available traces, and 12/12 expected synthetic trace matches.

E1 uses the ten real rows and computes B0, B1, and B2 only. B0 F1 is 0.909 with false positive rate 0.000, B1 F1 is 1.000 with false positive rate 0.000, and B2 F1 is 0.857 with false positive rate 0.500. E2 records 2 alerts on 6 negative-only rows. E3 uses inert lab and control rows and gives F1 0.923 for B2, B3, and B4. E4 uses inert variants and gives B2 F1 0.900 and B3 and B4 F1 0.889. E1 B3 and B4 are not computed because no real suspicious row has a dynamic trace.

These results are descriptive feasibility evidence on a small, cryptojacking-skewed, static-only real subset. They do not establish general detection quality, and the hybrid improvement question remains unanswered on real samples. See `eval/RESULTS.md` for fold counts, confusion matrices, timing, and limits.

## Limits and next gate

The current dataset supports static-only evaluation on the six real suspicious samples and hybrid evaluation only on the WASI benign sample and the inert synthetic lab. The next gate before a full B0 to B4 comparison is a mocked Emscripten host that can safely supply `env` callbacks for the browser-style benign and suspicious modules. Without that host, the honest evaluation is a static-only real comparison using B0, B1, and B2, plus a hybrid harness validation on the inert lab. Any dynamic claim about the real suspicious samples must wait for the host and must remain sinkholed, fuel bounded, and wall-clock bounded.
