# v1 Extraction Report

## Scope of this step

Step 4 merged verified static and dynamic capability features into one dataset-level table. The run stayed inside the current safety boundary. It used only the pinned real benign samples already present locally and the inert synthetic lab. No real suspicious or malicious sample was downloaded or executed. Candidate real suspicious/malicious pools remain metadata-only in `datasets/candidates.csv`.

## Outputs

- `datasets/features.csv`: one row per collected/seeded sample, with group, label, lineage, hash check, static counts, imports, exports, dynamic availability, boundary calls, status, and fuel where available.
- `datasets/extraction_summary.json`: machine-readable coverage summary.
- `datasets/build_features.py`: reproducible merge script.

## Coverage

| group | samples | labels | dynamic traces | boundary events |
|---|---:|---|---:|---:|
| real_benign | 4 | `benign_real`: 4 | 1 | 26 |
| control | 1 | `benign_sensitive_control`: 1 | 1 | 1 |
| synthetic | 11 | `synthetic_inert_benign`: 1, `synthetic_inert_suspicious`: 7, `synthetic_variant`: 3 | 11 | 23 |

Totals: 16 rows, 16 SHA-256 matches against source manifests, 16 validation passes, 13 dynamic traces available. The missing dynamic traces are for 3 real benign browser/Emscripten-style modules that require project-specific host wiring (`env` allocators, memory, table, and callbacks). They are static-only for now and are labeled `dynamic_available=no`.

## Real benign detail

| sample_id | static source | dynamic source | imports | exports | functions | dynamic events |
|---|---|---|---:|---:|---:|---:|
| BEN-WABT-001 | `spike/real-benign/static_features.json` | `spike/real-benign/trace.json` | 8 | 2 | 64 | 26 |
| BEN-WTS-001 | `datasets/benign_real/BEN-WTS-001.static.json` | none | 17 | 113 | 234 | 0 |
| BEN-ONIG-001 | `datasets/benign_real/BEN-ONIG-001.static.json` | none | 4 | 15 | 209 | 0 |
| BEN-TSPY-001 | `datasets/benign_real/BEN-TSPY-001.static.json` | none | 9 | 3 | 11 | 0 |

The only dynamically traced real benign sample is the WASI benchmark `BEN-WABT-001`. Its 26 events come from 5 observed imports out of 8 declared imports. The observed set is `args_sizes_get`, `args_get`, `fd_fdstat_get`, `clock_time_get`, and `fd_write`. The unused declared imports are `fd_close`, `fd_seek`, and `proc_exit`. This is the concrete declared-versus-observed gap that motivates the hybrid method.

The three browser/Emscripten-style benign samples are static-only. Their imports are mostly `env` callbacks plus limited WASI-like descriptor writes. They are useful for capability-surface extraction and false-positive analysis but cannot yet support dynamic claims.

## Synthetic and control detail

The 12 inert lab samples remain the controlled ground truth. All 12 validated, ran under mocked `lab.*` imports, and produced traces that matched their expected import sequences. `datasets/features.csv` preserves their frozen labels and lineage IDs, including `SYN-OBF-001` linked to `SYN-STAGE-001`, and `SYN-NETIOC-002` and `SYN-OBFIOC-001` linked to `SYN-NETIOC-001`.

## Reporting separation

Real benign results are reported separately from controls and synthetic samples in this report and in `features.csv` via the `group` column. Synthetic samples are not used as evidence of real-world prevalence. Real suspicious and malicious results are absent because no such sample was collected or executed in this step.

## Limits and next gate

This completes extraction for the safe subset. The remaining gate before baseline evaluation is access to a documented, lineage-aware real suspicious/malicious subset. Under the current practical-work boundary, that acquisition and any dynamic tracing require a separate decision that explicitly permits handling real malicious research samples. If that decision is not made, the honest fallback is to run the baseline comparison on the real benign and inert synthetic subset and state that the real malicious evaluation could not be performed.
