# Feasibility Note: WASM Malware Detection at the Capability Boundary

**For:** Dr. Haifa Ben Saber

**Date:** 17 December 2026

**Revised:** 18 December 2026

**Status:** Planning note. No experimental results are claimed.

## 1. Title and Problem Statement

**Working title:** Breaking the Capsule: Detecting Malicious Behavior at the WebAssembly Capability Boundary

WebAssembly packages computation in a compact binary format with linear memory and an explicit import and export interface. This supports portability and performance, but it also limits what conventional analysis tools can observe. The study asks how malicious behavior can be detected by analyzing the boundary between a module and its host. The boundary includes declared imports and exports, memory layout, call structure, WASI or host function use, and the sequence of capabilities exercised during execution. This framing keeps the claim narrow: the study tests whether boundary observations are measurable and useful. It does not claim that a single feature set solves WASM malware detection.

Version one is WASI-first. Browser and Node.js support remains future work. This is a feasibility study rather than a claim of general malware detection performance.

## 2. Context and Limits of Existing Approaches

Existing work provides a starting point but does not solve the boundary problem directly.

- Harnes and Morrison survey WebAssembly analysis techniques and separate static, dynamic, and hybrid directions [1].
- Hilbig et al. show broad real-world WebAssembly use and a meaningful share of binaries that import potentially dangerous host APIs [2]. This supports capability analysis and the need to control false positives on benign sensitive modules.
- Minesweeper and MINOS show the value of resource and behavioral signals, but focus on browser cryptojacking [3][4].
- WasmGuard supports raw-binary detection, but raw bytes alone do not explain which host capabilities are requested or used [5].
- SWAMPED reports 22 semantics-preserving perturbations and 48,840 variants, making lineage-aware splitting necessary [6].
- JWBinder improves JavaScript and WebAssembly multilingual detection through static semantics reconstruction, highlighting the host-glue problem [7].
- CoinSpy shows the value of behavioral detection for web cryptomining, but not a general capability-boundary model [8].

The gap is a measured comparison of static declarations, dynamic host use, and their combination, with explicit treatment of benign-but-sensitive modules, lineage duplication, and missing host code.

## 3. Proposed Methodology

The pipeline has six steps.

1. **Validate and normalize.** Use `wasm-tools validate`, `wasm-tools print`, and `wasm2wat` to confirm validity and produce stable textual representations.
2. **Extract static boundary features.** Record imports, exports, memory declarations, data segments, function counts, direct calls, and mapped capability categories.
3. **Prepare the sandboxed host.** Provide WASI imports through wrappers that log calls and deny or sinkhole real effects. Network is disabled, file access is limited, and fuel or epoch limits are applied.
4. **Run controlled dynamic traces.** Execute eligible modules in Wasmtime inside Docker with strict resource limits. Record host calls, order, frequency, argument categories, timeouts, and failures.
5. **Build lineage-aware datasets.** Assign a lineage identifier to each original sample and keep all variants in the same fold.
6. **Compare baselines.** Evaluate signature rules, byte and structure features, static capability features, dynamic boundary features, and the hybrid configuration.

The main comparison is between byte or structure baselines and capability-boundary features. Dynamic execution is evidence of observed boundary use, not proof of intent.

## 4. Tools and Environment

The environment was checked on Kali Linux rolling on 17 December 2026. Key tools are `wasm-tools 1.239.0`, WABT `wasm2wat` and `wasm-objdump 1.0.42`, local `wasm-decompile 1.0.41`, Binaryen `133`, Wasmtime `48.0.11`, Wasmer `7.6.0`, WasmEdge `0.17.1`, Node.js `26.13.1`, Docker `28.5.2`, Python `3.14.10`, and scikit-learn `1.9.1`. WABT 1.0.42 removed `wasm-decompile`, so version 1.0.41 is retained locally and the difference will be logged.

The toolchain is sufficient for a first prototype. The real constraint is the absence of a reusable instrumented host schema and reliable labels for diverse malicious WASM behaviors. Time is better spent on the harness and schema than on further tool installation.

## 5. Dataset Plan

The dataset will be compact, lineage-aware, and documented. These choices follow directly from the dataset audit: public counts overstate diversity, and raw mutation counts cannot be treated as independent evidence.

- **Benign real modules.** WasmBench is the primary source. Its filtered release has 8,461 unique binaries with metadata. The repository's own programs are MIT licensed, but collected binaries are redistributed only for research purposes. Per-sample terms must be checked.
- **Malicious and suspicious modules.** Candidates include the WasmMal repository associated with WasmGuard and published SWAMPED samples. WasmMal reports 7,512 benign and 7,512 malicious files, but the malicious class derives from 62 original samples plus 7,450 `wasm-mutate` variants. SWAMPED reports 43 cryptojacker samples and 31 real-world malware binaries. Raw file counts will not be used as independent sample counts.
- **Benign sensitive controls.** Benign modules that import clock, random, crypto, or file-related functions will be used to measure false positives.
- **Inert synthetic modules.** Locally built modules will model miner-like compute loops and suspicious import combinations with mocked or bounded effects. No live mining pool, wallet, command and control, exfiltration, credential theft, persistence, or harmful payload will be used.

Every sample will have a source, hash, date, label, label confidence, behavior tags, source terms, lineage identifier, and host wrapper availability.

## 6. Evaluation Plan

The evaluation freezes label rules, feature schema, splits, and metrics before experiments. Four sets are used: real-world detection, benign-sensitive false positive stress, controlled synthetic ground truth, and robustness with lineage grouping.

Primary metrics are precision, recall, F1-score, false positive rate, and confusion matrices. Accuracy is context only. Operational metrics are static coverage, dynamic coverage, event coverage for synthetic controls, host-unknown rate, and analysis time per sample. Preprocessing is fitted on training folds only, and all variants from the same lineage remain in the same fold.

The baselines are B0 signature and API list, B1 static byte and structure, B2 static capability, B3 dynamic boundary, and B4 hybrid capability boundary. Real and synthetic results are reported separately. A negative result remains useful if the pipeline is reproducible, metrics are complete, and limits are explicit.

## 7. Expected Contribution

1. A versioned capability schema that maps imports and host calls to research features.
2. A reproducible WASI sandbox harness that records observed boundary use without enabling real harm.
3. A lineage-aware evaluation protocol that separates real evidence, benign-sensitive controls, and inert synthetic controls.
4. An ablation that shows whether static declarations, dynamic use, or their combination add signal over byte-level baselines.

I would present the novelty as the boundary-centered comparison under honest dataset and safety constraints. Scale and peak accuracy are not the contribution. The artifacts and the protocol can be inspected by other researchers.

## 8. Risks and Fallback

Risks include limited malicious diversity, cryptojacking skew, noisy labels, lineage duplication, missing host code, incomplete dynamic triggers, obfuscation, and dependence on one runtime. The go decision depends on three gates: the tooling spike produces reproducible records; a documented dataset can be assembled with known lineage and source terms; and at least one baseline comparison can be computed without leakage.

If these gates fail, the fallback is macOS Mach-O malware triage, which is more bounded, or PE loader configuration extraction, which is relevant but technically heavier.

## 9. Four-Week Plan

| Week | Work | Output |
|---|---|---|
| 1 | Confirm the WASI-first scope, schema, and safety policy; run a tooling spike on five benign and five synthetic or published samples | Validation results, static feature sample, dynamic trace sample, gate 1 |
| 2 | Assemble the lineage-aware dataset and manifest; finalize host wrappers and sandbox limits | Dataset manifest, license notes, lineage map, gate 2 |
| 3 | Run extraction and baseline models under grouped folds; compute metrics and coverage | Confusion matrices, metric tables, timing and coverage report |
| 4 | Interpret results, document limits, and issue the recommendation | Final feasibility report and go or no-go decision |

## References

[1] Harnes, H., and Morrison, D. "SoK: Analysis Techniques for WebAssembly." Future Internet, 2024. https://doi.org/10.3390/fi16030084

[2] Hilbig, A., Lehmann, D., and Pradel, M. "An Empirical Study of Real-World WebAssembly Binaries: Security, Languages, Use Cases." WWW, 2021. https://doi.org/10.1145/3442381.3450138

[3] Konoth, R. K., et al. "MineSweeper: An In-depth Look into Drive-by Cryptocurrency Mining and Its Defense." CCS, 2018. https://doi.org/10.1145/3243734.3243858

[4] Naseem, F., Aris, A., Babun, L., Tekiner, E., and Uluagac, A. S. "MINOS: A Lightweight Real-Time Cryptojacking Detection System." NDSS, 2021. https://doi.org/10.14722/ndss.2021.24444

[5] Sun, Y., Chen, H., Fu, Z., Lv, W., Liu, Z., and Liu, H. "WasmGuard: Enhancing Web Security through Robust Raw-Binary Detection of WebAssembly Malware." WWW, 2025. https://doi.org/10.1145/3696410.3714696

[6] Kim, T., Oh, S., Lee, K., Wang, W., Kwon, Y., Hong, S., and Kim, H. "When Does Wasm Malware Detection Fail? A Systematic Analysis of Their Robustness to Evasion." ASE, 2025. https://doi.org/10.1109/ASE63991.2025.00243

[7] Xia, Y., He, P., Zhang, X., Liu, P., Ji, S., and Wang, W. "Static Semantics Reconstruction for Enhancing JavaScript-WebAssembly Multilingual Malware Detection." ESORICS, 2023. https://doi.org/10.1007/978-3-031-51476-0_13

[8] Kelton, C., Balasubramanian, A., Raghavendra, R., and Srivatsa, M. "Browser-Based Deep Behavioral Detection of Web Cryptomining with CoinSpy." MADWeb 2020. https://doi.org/10.14722/madweb.2020.23002
