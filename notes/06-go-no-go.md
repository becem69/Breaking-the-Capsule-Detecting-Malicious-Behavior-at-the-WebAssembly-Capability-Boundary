# Part 6: Go/No-Go Decision

## Date

2026-12-18 (decision recorded after the real benign tooling spike)

## Decision

**Conditional GO for the WASM direction, scoped as a WASI-first feasibility study.**

The project should continue with WebAssembly capability-boundary analysis. It should not claim general real-world malware detection performance. The fallback to macOS Mach-O triage remains available only if the dataset gates below fail.

## Core literature reviewed (gap summary)

The literature review in `notes/01-problem-and-literature.md` covers the core sources below. The gap summary is the basis for this decision.

| Source | What it contributes | Limit for this study |
|---|---|---|
| Harnes and Morrison, SoK (2024) [1] | Taxonomy of WASM analysis techniques (static, dynamic, hybrid) | Survey, not a capability-boundary detector evaluation |
| Hilbig et al., empirical study (2021) [2] | Real-world WASM corpus and evidence that dangerous host APIs appear in benign binaries | No malicious-behavior detector; motivates false-positive control |
| Konoth et al., MineSweeper (2018) [3] | Cryptojacking detection via drive-by mining behavior | Browser cryptojacking specific |
| Naseem et al., MINOS (2021) [4] | Lightweight real-time cryptojacking detection | Mining focused; not a general boundary model |
| Wang et al., SEISMIC (2018) [5] | Inlined script monitors for cryptojacks | Runtime monitoring for mining behavior |
| Romano et al., MinerRay (2020) [6] | Semantics-aware cryptojacking detection | Mining specific; semantics not framed as host capability boundary |
| Bian et al., MineThrottle (2020) [7] | Defense against browser cryptojacking | Browser/mining specific |
| Kharraz et al., Outguard (2019) [8] | In-browser covert mining detection in the wild | Browser mining specific |
| Sun et al., WasmGuard / WasmMal-15K (2025) [9] | Raw-binary WASM malware detection and public dataset | Byte-level focus; malicious class has 62 original lineages expanded by mutation |
| Kim et al., SWAMPED (2025) [10] | Robustness/evasion analysis with semantics-preserving perturbations | Shows fragility; 74 unique malicious binaries, mostly cryptojacking lineage-constrained |
| Xia et al., JWBinder (2023) [11] | JavaScript-WebAssembly multilingual malware detection | Host-glue problem highlighted; not a WASI capability-boundary ablation |

### Gap that remains

The reviewed work does not provide a reproducible, lineage-aware evaluation of WASM capability-boundary features that compares static declarations, dynamic host use, and their hybrid combination across benign, benign-sensitive, and suspicious samples. Existing detectors are skewed toward cryptojacking, vulnerable to surface perturbation, or incomplete about host-boundary semantics. This is the gap the project targets.

## Evidence supporting GO

1. **Problem and scope are defined.** `notes/01-problem-and-literature.md` fixes a WASI-first scope, threat model, and explicit limits.
2. **Methodology is defined.** `notes/02-methodology.md` specifies a hybrid static/dynamic pipeline and capability schema.
3. **Toolchain is available and verified.** `notes/03-tools.md` confirms `wasm-tools`, WABT, Binaryen, Wasmtime/Wasmer/WasmEdge, Docker, Python, and scikit-learn on the local Kali environment.
4. **Inert lab works end to end.** The `lab/` corpus contains 12 inert synthetic modules; build, validation, mocked execution, trace matching, and rule-baseline detection pass (12/12), including Docker `--network none`.
5. **Real benign WASI spike works.** `spike/real-benign/` validates and traces `BEN-WABT-001` (WABT 1.0.42 Dhrystone, pinned, SHA-256 recorded). Static extraction found 8 declared WASI imports, 2 exports, 1 memory, 64 functions, and 2 data segments. A mocked Wasmtime host recorded 26 boundary calls from 5 observed imports with no binary modification and no real host side effects. The declared-vs-observed gap supports the hybrid design.
6. **Safety model is enforceable.** Mocked imports, no-network Docker, fuel limits, and wall-clock timeouts are demonstrated.
7. **Lineage-aware real subset acquired (2026-12-19 addendum).** Six original binaries were selected from a pinned SWAMPED commit: three cryptojackers and three WasmBench-Malware samples. No perturbed variants were selected. All six passed SHA-256 checks and `wasm-tools validate`, and static capability extraction is complete. They are browser/Emscripten-style modules with `env` imports, so dynamic tracing is pending a dedicated mocked host. This partially satisfies the real-sample condition; the GO remains conditional on safe dynamic coverage and honest static-only reporting where that host is unavailable. See `datasets/suspicious_real/README.md`.

## Conditions required to keep the GO

The GO remains valid only if all of the following hold during the next phase:

- **Lineage-aware real samples.** Malicious/suspicious samples must be grouped by original lineage (especially WasmMal-15K and SWAMPED). File counts must not be reported as independent malicious samples.
- **Provenance and terms.** Every real sample has source, hash, collection date, label confidence, and license/terms note.
- **Separated reporting.** Real-world, benign-sensitive, and synthetic-inert results are reported separately.
- **Safety.** No live C2, real exfiltration, real mining pool/wallet, persistence, credential theft, or uncontrolled host access.
- **Honest scope.** Claims stay at feasibility/method-validation level unless a documented, lineage-aware real corpus supports stronger evaluation.

## No-go triggers (fallback to Mach-O triage)

Switch to the Mach-O triage backup if any of these occur:

- A documented, lineage-aware malicious/suspicious WASM set cannot be assembled with clear terms.
- Dynamic tracing cannot be made reproducible for the selected real samples under safe sandbox limits.
- The capability schema cannot be applied consistently across the selected real corpus.
- The evaluation cannot be run without leakage or without separating real and synthetic evidence.

## Next actions after GO

1. Assemble the small lineage-aware dataset manifest (real benign subset, benign-sensitive controls, real suspicious/malicious samples, synthetic inert controls) per `notes/04-datasets.md`.
2. Run static extraction and mocked dynamic tracing on the selected real samples using the verified spike harness pattern.
3. Compute the baseline comparison defined in `notes/05-evaluation.md` and report results separately for real and synthetic sets.
4. Write the final feasibility/report section with limits and the final evidence-backed recommendation.

## Evaluation addendum (2026-12-20)

The frozen baseline run completed on the 22-row manifest. It supports the conditional GO at feasibility level but does not upgrade the decision to full GO. All computed sets use lineage-aware `GroupKFold(n_splits=5, shuffle=True, random_state=42)`. E1 covers the ten real samples with static B0, B1, and B2 features. B1 F1 is 1.000 and B2 F1 is 0.857 with false positive rate 0.500. B2 is below B0 and B1, so the real-sample run does not show an advantage for static capability features over the simpler baselines. This is a descriptive negative finding on a small, static-only, cryptojacking-skewed subset.

E3 and E4 produce F1 values from 0.889 to 0.923 on inert synthetic modules, with no hybrid gain over single-view features. These are harness-validation results and are not real malware evidence. The 12/12 expected trace match confirms that the mocked boundary harness observes the designed events. No frozen real suspicious trace exists, so E1 B3 and B4 remain uncomputed.

A later spike added a sinkholed mocked Emscripten host in `spike/real-emscripten/`. It traced the six suspicious modules and three real benign Emscripten-style modules under Docker `--network none`, fuel limits, wall-clock limits, and no payload capture. All six suspicious runs are fuel-truncated and record 3 to 11 boundary events. `BEN-ONIG-001` records 2 events. `BEN-WTS-001` and `BEN-TSPY-001` record 0 events because the generic call plan did not reach their imports. These traces are not comparable across classes, so they do not support computing E1 B3 or B4. The spike establishes that a safe host exists, but not that comparable dynamic coverage exists.

The GO stays conditional on class-comparable dynamic coverage for the real subset or an explicit static-only scope. The no-go triggers are unchanged. The next technical gate is project-specific host wiring or a class-balanced call plan that reaches boundary imports in benign and suspicious modules under the same limits. Metrics, fold details, predictions, and limits are in `eval/RESULTS.md` and `eval/baseline_results.json`. Spike coverage is in `spike/real-emscripten/README.md` and `spike/real-emscripten/summary.json`.

## References

[1] Harnes, H., and Morrison, D. "SoK: Analysis Techniques for WebAssembly." Future Internet, 2024. https://doi.org/10.3390/fi16030084
[2] Hilbig, A., Lehmann, D., and Pradel, M. "An Empirical Study of Real-World WebAssembly Binaries: Security, Languages, Use Cases." WWW, 2021. https://doi.org/10.1145/3442381.3450138
[3] Konoth, R. K., et al. "MineSweeper: An In-depth Look into Drive-by Cryptocurrency Mining and Its Defense." CCS, 2018. https://doi.org/10.1145/3243734.3243858
[4] Naseem, F., Aris, A., Babun, L., Tekiner, E., and Uluagac, A. S. "MINOS: A Lightweight Real-Time Cryptojacking Detection System." NDSS, 2021. https://doi.org/10.14722/ndss.2021.24444
[5] Wang, W., et al. "SEISMIC: SEcure In-lined Script Monitors for Interrupting Cryptojacks." ESORICS, 2018. https://doi.org/10.1007/978-3-319-98989-1_7
[6] Romano, A., Zheng, Y., and Wang, W. "MinerRay: Semantics-Aware Analysis for Ever-Evolving Cryptojacking Detection." ASE, 2020. https://doi.org/10.1145/3324884.3416580
[7] Bian, W., et al. "MineThrottle: Defending against Wasm In-Browser Cryptojacking." WWW, 2020. https://doi.org/10.1145/3366423.3380085
[8] Kharraz, A., et al. "Outguard: Detecting In-Browser Covert Cryptocurrency Mining in the Wild." WWW, 2019. https://doi.org/10.1145/3308558.3313665
[9] Sun, Y., et al. "WasmGuard: Enhancing Web Security through Robust Raw-Binary Detection of WebAssembly Malware." WWW, 2025. https://doi.org/10.1145/3696410.3714696
[10] Kim, T., Oh, S., Lee, K., Wang, W., Kwon, Y., Hong, S., and Kim, H. "When Does Wasm Malware Detection Fail? A Systematic Analysis of Their Robustness to Evasion." ASE, 2025. https://doi.org/10.1109/ASE63991.2025.00243
[11] Xia, Y., et al. "Static Semantics Reconstruction for Enhancing JavaScript-WebAssembly Multilingual Malware Detection." ESORICS, 2023. https://doi.org/10.1007/978-3-031-51476-0_13
