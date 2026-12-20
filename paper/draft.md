# Breaking the Capsule: Detecting Malicious Behavior at the WebAssembly Capability Boundary

## Abstract

WebAssembly (WASM) packages computation in a compact binary format with linear memory and an explicit import and export interface. The same properties that make the format portable and efficient also make internal logic difficult to inspect. This paper studies whether malicious behavior can be detected by observing the boundary between a module and its host, where declared imports, exported interfaces, memory layout, and host calls remain visible even when internal computation is opaque. We define a capability-boundary feature model, a deterministic static extractor, and a sandboxed dynamic tracer that records host crossings without enabling real effects. The study compares signature rules, byte and structure features, static capability features, dynamic boundary features, and their hybrid combination under lineage-aware splits. The evaluation uses 22 documented modules across four sets, with real and inert synthetic evidence reported separately. On the ten-sample real set, static capability features reach F1 0.857 with a false positive rate of 0.500, below the byte and structure baseline at F1 1.000 and the signature baseline at F1 0.909. On inert synthetic modules, boundary features reach F1 values between 0.889 and 0.923, with no hybrid gain over single views. A sinkholed mocked Emscripten host traced the six real suspicious modules, but fuel-truncated suspicious traces and unreached benign imports make the dynamic views non-comparable across classes. We therefore do not compute real-world dynamic or hybrid results. The contribution is a reproducible protocol, a versioned capability schema, and a measured negative result that clarifies what boundary analysis can and cannot currently establish.

## 1. Introduction

WebAssembly is designed as a sandboxed execution environment with a capability-based security model. A module has no ambient access to the operating system, the network, or browser APIs. Every external effect requires functions and resources explicitly supplied by the host. In standalone deployments these capabilities are commonly exposed through the WebAssembly System Interface (WASI). In browser deployments they are exposed through JavaScript host functions and Web APIs.

This isolation changes the malware analysis problem. Conventional analysis can often inspect JavaScript source, browser API use, or native binary behavior. A WASM module instead encapsulates computation behind a low-level binary interface with structured control flow and linear memory. Obfuscation, packing, indirect control transfer, or a missing host wrapper can reduce the value of static signatures. At the same time, a malicious routine still needs capabilities to produce an effect. A miner needs compute time and often scheduling or worker interaction. An exfiltration routine needs a channel through the host. A file abuse routine needs file-system access.

This motivates the following research question:

> How can malicious behavior encapsulated inside WebAssembly modules be detected by analyzing the module capability boundary, including imports, exports, memory access, host functions, and WASI calls, despite the opacity introduced by WASM encapsulation?

The study is a feasibility study, not a claim of general malware detection performance. Version one is WASI-first. Browser and Node.js harnesses are deferred. The central hypothesis is that boundary features are measurable, interpretable, and comparable against simple baselines under honest splits. The study tests that hypothesis against alternatives rather than in isolation, so a negative result is meaningful.

## 2. Background and threat model

### 2.1 What encapsulation hides and what remains observable

| Component | Hidden internally | Visible at the boundary |
|---|---|---|
| Code | Internal instruction patterns, control flow, obfuscated routines | Imported and exported functions, function arity, reachable call sites to imports |
| Memory | Runtime contents, decoded buffers, temporary state | Imported and exported memory, memory limits, data segments, pointer and length arguments |
| Capabilities | Semantic intent of internal computation | Declared WASI or host function surface |
| Execution | Branches not reached in one run | Observed host call sequences, argument categories, return values, and resource bounds |

The boundary cannot reveal every malicious routine. It does constrain what an effective routine must do.

### 2.2 Behaviors considered

The threat model considers cryptojacking, payload staging in linear memory, data exfiltration through host-provided channels, sensitive file or environment access, and capability combinations unusual for a declared purpose. The model also includes benign but sensitive modules. Legitimate tools use clocks, randomness, cryptography, compression, files, and network interfaces. A detector that flags any such import alone would not be usable. This is why the study evaluates combinations and false positive behavior explicitly.

### 2.3 Safety policy

No experiment uses live command and control, real exfiltration, a real mining pool or wallet, persistence, credential theft, or harmful payloads. Synthetic modules use mocked host imports that write only to a local trace. Fake or private address strings are treated as inert documentation data passed to a mock, not as network destinations. Real suspicious binaries are handled first as bytes, and any later execution occurs only in a sinkholed host with fuel, wall-clock, call, and memory bounds. The host never copies payload bytes from linear memory into a trace.

## 3. Related work

Harnes and Morrison survey static, dynamic, and hybrid WebAssembly analysis and note that hybrid methods remain underused [1]. The WebAssembly specification and WASI documentation establish the capability assumption used here: modules reach external resources only through imports supplied by the host [2], [3].

Early malicious WASM research is dominated by cryptojacking. Minesweeper identifies cryptographic kernels and instruction patterns for browser mining [4]. MinerRay adds semantics-aware analysis across WASM and JavaScript but remains mining specific [5]. MINOS applies a convolutional classifier over binary representations [6]. SEISMIC, RAPID, Outguard, MineThrottle, and CoinSpy use runtime, resource, API, or browser-visible behavior [7] to [11]. These systems show that dynamic evidence is useful, but most are specialized for mining and depend on browser-visible signals.

WasmGuard reports degradation of byte-level detectors under perturbation and releases WasmMal-15K [12]. SWAMPED systematically measures robustness under 22 semantics-preserving transformations and reports 74 unique malicious binaries [13]. A central lesson from both works is that raw file counts overstate diversity and that surface features can be brittle. JWBinder reconstructs JavaScript and WebAssembly inter-language operations into a program dependency graph, supporting the view that the host boundary carries recoverable semantics [14]. Work on WASI calls for threat identification and anomaly detection is closer to the present setting but does not compare declared and observed capabilities under lineage-aware splits with benign-sensitive controls [15], [16].

The gap is a reproducible comparison of declared capabilities, observed host use, and their combination, with explicit treatment of benign-sensitive modules, lineage duplication, and missing host code.

## 4. Method

### 4.1 Capability boundary model

The model records five feature groups. Declared capability features describe imported functions and host modules. Exposed interface features describe exported functions, memories, tables, and globals. Structural static features describe size, sections, opcodes, and entropy as a baseline. Dynamic boundary features describe observed host calls, categories, argument shapes, and sequence position. Combination features relate declared and observed views, such as a capability that is declared but not used, or a clock call followed by repeated compute activity.

A single feature is weak evidence. The model is designed so that combinations and sequences carry the claim.

### 4.2 Static extraction

Static extraction validates the module, records section inventory, imported and exported functions and resources, memory declarations and limits, data segments, direct calls where available, custom sections, printable strings, and a start function indicator. Imports are grouped by module and function name and mapped to coarse capability categories. Source labels such as `anomaly` are preserved as provenance metadata rather than normalized into a detection label. The extractor is deterministic and stores a SHA-256 hash for every sample.

### 4.3 Dynamic tracing and safety

The inert lab uses mocked `lab.*` imports in a custom host and is described as WASI-style tracing, not as real WASI execution. One real benign binary, `BEN-WABT-001`, was traced with a mocked WASI preview1 host. A later spike added a custom host for real Emscripten-style `env` imports. That host defines every import locally, including memory, tables, globals, allocators, clocks, locks, syscalls, and callbacks. No WASI host is enabled for those modules.

Limits are fixed before execution. The Emscripten-style host uses 2,000,000 fuel units, a 3 second wall-clock cap through epoch interruption, at most 8 exported calls, at most 16 arguments per callback, and no memory growth beyond declared bounds. Runs use Docker with `--network none`, 512 MiB memory, and 1 CPU. Traces record numeric arguments and coarse categories only. Every event has a null payload field. No elapsed wall-clock value is stored in the trace.

### 4.4 Baselines and evaluation configurations

Five configurations are compared.

- B0: signature and API list.
- B1: static byte and structure features.
- B2: static capability features.
- B3: dynamic boundary features.
- B4: hybrid capability-boundary features.

Preprocessing is fitted on training folds only. The model is a standard scaler followed by logistic regression with C = 1.0, balanced class weights, the liblinear solver, and 2,000 maximum iterations. The decision threshold is 0.5. No hyperparameter search was performed.

## 5. Dataset and protocol

### 5.1 Corpus

The manifest contains 22 modules with recorded source, hash, collection date, label, label confidence, behavior tags, source terms, lineage identifier, and host availability. Categories are kept separate: real benign, benign sensitive control, real suspicious, synthetic inert suspicious, synthetic inert benign, and synthetic variant. Four modules are real benign, six are real suspicious, one is a benign sensitive control, and eleven are synthetic.

Real benign modules include a pinned WABT 1.0.42 Dhrystone WASI binary and three Emscripten-style or tree-sitter modules. The six real suspicious modules are original cryptojacker and WasmBench-Malware binaries from a pinned SWAMPED commit. They are not perturbed variants. WasmMal is treated with lineage awareness: its 7,512 malicious files derive from 62 original lineages plus 7,450 `wasm-mutate` variants, and variants are never counted as independent samples. SWAMPED contributes 74 unique malicious binaries consisting of 43 cryptojackers and 31 general malware samples.

### 5.2 Splits and metrics

Every set uses `GroupKFold(n_splits=5, shuffle=True, random_state=42)` grouped by lineage identifier with sample identifier fallback. E1 uses grouped k-fold because its negative class has four samples, below the five-fold count. E3 and E4 use the same policy for the same reason. Fold class counts are retained in the machine-readable results. All baselines within a set use identical samples and folds.

Primary metrics are precision, recall, F1, false positive rate, and confusion matrices. Accuracy is context only. Static coverage, dynamic coverage, event coverage, and extraction timing are reported as operational metrics. Timing values are kept outside the frozen feature file because they vary between runs.

### 5.3 Evaluation sets

E1 is real-world detection on ten modules, six suspicious and four benign. E2 is a negative-only false positive stress check on six samples. E3 is controlled ground truth on nine inert modules. E4 is a robustness check on twelve inert synthetic modules, including three lineage-linked variants. A module may appear in more than one set, but results are never pooled across sets.

## 6. Results

### 6.1 Real-world detection

| Configuration | Features | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| E1 B0 | 24 | 5 | 0 | 4 | 1 | 1.000 | 0.833 | 0.909 | 0.000 |
| E1 B1 | 89 | 6 | 0 | 4 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| E1 B2 | 52 | 6 | 2 | 2 | 0 | 0.750 | 1.000 | 0.857 | 0.500 |

Static capability features did not beat either baseline on this set. B2 is 0.143 F1 below B1 and 0.052 below B0. Its two false positives raise the false positive rate to 0.500. B1 is perfect on this small set, which is descriptive only. E1 has ten samples and six suspicious lineages, all static-only in the frozen evaluation.

### 6.2 False positive stress

With B2 scores at threshold 0.5, two of six negative samples alert, an observed false positive rate of 0.333. This is a descriptive check because E2 has no positive class. It is consistent with the E1 false positives and with the benign-sensitive design goal.

### 6.3 Controlled synthetic sets

| Set and configuration | F1 | FPR | Note |
|---|---:|---:|---|
| E3 B2 | 0.923 | 0.000 | 6 TP, 1 FN, 2 TN |
| E3 B3 | 0.923 | 0.000 | 6 TP, 1 FN, 2 TN |
| E3 B4 | 0.923 | 0.000 | 6 TP, 1 FN, 2 TN |
| E4 B2 | 0.900 | 0.500 | 9 TP, 1 FP, 1 FN, 1 TN |
| E4 B3 | 0.889 | 0.000 | 8 TP, 2 FN, 2 TN |
| E4 B4 | 0.889 | 0.000 | 8 TP, 2 FN, 2 TN |

No hybrid gain appears on inert modules. B4 equals B2 and B3 on E3, and is 0.011 below B2 on E4. The expected trace match is 12/12 with event coverage 1.000. These results validate that the harness observes the designed events. They are not evidence about real malware. B3 and B4 use controlled payload markers that would not be available in deployment.

### 6.4 Coverage

All 22 modules match their recorded hash and validate. Thirteen dynamic traces were available in the frozen evaluation, all from inert lab modules and the one WASI benign spike. Nine modules were static-only in that evaluation. Static extraction median time was 0.0360 seconds, with a range from 0.0060 to 0.3669 seconds.

### 6.5 Dynamic gate for real suspicious modules

The sinkholed Emscripten-style host traced nine modules: six real suspicious and three real benign Emscripten-style modules. All six suspicious runs stop on fuel exhaustion inside compute-heavy cryptonight or mining entry points and record between 3 and 11 boundary events. `BEN-ONIG-001` records 2 `fd_write` events. `BEN-WTS-001` and `BEN-TSPY-001` record none because the generic call plan did not reach their imports with valid arguments. The summary is stable across reruns.

This is a negative gate, not a positive result. Fuel-truncated suspicious traces are partial executions. Zero benign events mean the call plan did not reach those imports, not that the modules lack boundary behavior. Computing E1 B3 or B4 from these traces would mix a call-plan artifact into the class comparison. E1 B3 and B4 are therefore not computed. `BEN-WABT-001` has a mocked WASI trace, but there is no comparable real suspicious trace.

## 7. Discussion

The study produces three findings. First, a safe and deterministic boundary harness can be built for both WASI-style and Emscripten-style modules, with no real host effects and no payload capture. Second, on the small real set, static capability features add no measured benefit over byte and structure features or signature rules, and introduce false positives. Third, on inert synthetic modules, dynamic and hybrid features are measurable but add no gain over static capability features.

The practical implication is that capability-boundary analysis is feasible to instrument but not yet shown to improve detection on real samples. A capability model may still be valuable for explanation and for capabilities that are hard to express as byte patterns, but this study does not demonstrate that advantage. The positive hybrid story in the synthetic set is a harness property, because the synthetic modules were designed to emit the events the feature extractor reads.

The SWAMPED robustness setting matters for interpretation. Semantics-preserving perturbations change byte and layout features while preserving required capability behavior. A capability-based detector should in principle be more stable under such changes. This study does not test that claim directly because the pinned malicious subset contains only original samples and no matched variant pairs in the evaluation.

## 8. Limitations

The real set has ten samples and six suspicious lineages. The suspicious subset is skewed toward cryptojacking, with three cryptojackers and three general malware binaries. B1 perfection on this set is descriptive and should not be read as a detection claim. All real suspicious samples are static-only in the frozen evaluation. Dynamic and hybrid results are limited to inert modules with known markers. Project-specific host wiring was not available for two benign Emscripten-style modules. Missing host code, untriggered paths, sandbox artifacts, and runtime dependence all constrain observability. Raw metric differences on identical folds are reported without significance claims. Real and synthetic evidence are never pooled.

## 9. Conclusion

We studied whether malicious behavior in WebAssembly can be detected at the module capability boundary under a safe, reproducible protocol. The boundary is observable and can be instrumented without real host effects. On a small real corpus, static capability features did not improve on byte and structure or signature baselines. On inert synthetic modules, dynamic and hybrid features worked as designed but added no detectable gain. A safe mocked host for real Emscripten-style modules exists, yet its traces are not class-comparable, so real-world dynamic and hybrid detection remains unmeasured. The appropriate outcome is a conditional feasibility result: the pipeline and schema are usable, the negative findings are recorded, and a full detection claim requires a class-comparable dynamic corpus and lineage-aware real samples beyond the mining-skewed subset.

## References

[1] Harnes, H., and Morrison, D. "SoK: Analysis Techniques for WebAssembly." Future Internet, 2024. https://doi.org/10.3390/fi16030084

[2] WebAssembly Community Group. "WebAssembly Specification." https://webassembly.github.io/spec/

[3] Bytecode Alliance. "WASI Documentation." https://wasi.dev/

[4] Konoth, R. K., et al. "MineSweeper: An In-depth Look into Drive-by Cryptocurrency Mining and Its Defense." CCS, 2018. https://doi.org/10.1145/3243734.3243858

[5] Romano, A., Zheng, Y., and Wang, W. "MinerRay: Semantics-Aware Analysis for Ever-Evolving Cryptojacking Detection." ASE, 2020. https://doi.org/10.1145/3324884.3416580

[6] Naseem, F., Aris, A., Babun, L., Tekiner, E., and Uluagac, A. S. "MINOS: A Lightweight Real-Time Cryptojacking Detection System." NDSS, 2021. https://doi.org/10.14722/ndss.2021.24444

[7] Wang, W., et al. "SEISMIC: SEcure In-lined Script Monitors for Interrupting Cryptojacks." ESORICS, 2018. https://doi.org/10.1007/978-3-319-98989-1_7

[8] Rodriguez, J. D. P., and Posegga, J. "RAPID: Resource and API-Based Detection Against In-Browser Miners." ACSAC, 2018. https://doi.org/10.1145/3274694.3274735

[9] Kharraz, A., et al. "Outguard: Detecting In-Browser Covert Cryptocurrency Mining in the Wild." WWW, 2019. https://doi.org/10.1145/3308558.3313665

[10] Bian, W., et al. "MineThrottle: Defending against Wasm In-Browser Cryptojacking." WWW, 2020. https://doi.org/10.1145/3366423.3380085

[11] Kelton, C., et al. "Browser-Based Deep Behavioral Detection of Web Cryptomining with CoinSpy." MADWeb 2020, co-located with NDSS. https://doi.org/10.14722/madweb.2020.23002

[12] Sun, Y., et al. "WasmGuard: Enhancing Web Security through Robust Raw-Binary Detection of WebAssembly Malware." WWW, 2025. https://doi.org/10.1145/3696410.3714696

[13] Kim, T., Oh, S., Lee, K., Wang, W., Kwon, Y., Hong, S., and Kim, H. "When Does Wasm Malware Detection Fail? A Systematic Analysis of Their Robustness to Evasion." ASE, 2025. https://doi.org/10.1109/ASE63991.2025.00243

[14] Xia, Y., et al. "Static Semantics Reconstruction for Enhancing JavaScript-WebAssembly Multilingual Malware Detection." ESORICS, 2023. https://doi.org/10.1007/978-3-031-51476-0_13

[15] "Uso de Chamadas WASI para a Identificacao de Ameacas em Aplicacoes WebAssembly." SBSeg, 2023. https://sol.sbc.org.br/index.php/sbseg/article/view/27210

[16] "Uma Estrategia Dinamica para a Deteccao de Anomalias em Binarios WebAssembly." SBSeg, 2023. https://sol.sbc.org.br/index.php/sbseg/article/view/27221
