# Breaking the Capsule: Detecting Malicious Behavior at the WebAssembly Capability Boundary

## Abstract

Context: WebAssembly (WASM) packages computation in a low-level binary format that executes inside a host-provided sandbox. A module has no ambient access to files, network, clocks, or operating system services; every external effect crosses an explicit import boundary. This capability model improves portability and containment, but it also lets malicious logic hide inside the module while exposing only a small host interface.

Gap: Existing WASM malware detection work is strongest for cryptojacking and often relies on byte patterns, browser-visible signals, or specialized runtime instrumentation. It is less clear whether declared and observed capability-boundary behavior can support detection under safe, reproducible conditions, especially when benign modules also use sensitive capabilities and when real samples lack runnable host wrappers.

Approach: This feasibility study defines a capability-boundary feature model for WASM modules, implements a deterministic static extractor, and builds a sandboxed dynamic tracer that records host crossings without enabling real effects. The evaluation compares five configurations under lineage-aware grouped splits (seed 42, threshold 0.5): signature rules (B0), byte and structure features (B1), static capability features (B2), dynamic boundary features (B3), and hybrid capability plus boundary features (B4). The corpus contains 22 documented modules: 4 real benign, 6 real suspicious, 1 benign sensitive control, and 11 inert synthetic modules.

Results: On the ten-sample real set (E1), B2 reached precision 0.750, recall 1.000, F1 0.857, and false positive rate 0.500, below B1 (F1 1.000, FPR 0.000) and B0 (F1 0.909, FPR 0.000). On the six-sample benign stress set (E2), B2 produced 2 false alerts (FPR 0.333). On inert synthetic control modules (E3), B2, B3, and B4 each reached F1 0.923 with FPR 0.000 and 12/12 expected trace matches. On the robustness set (E4), B2 reached F1 0.900 and B3/B4 reached F1 0.889. A sinkholed mocked Emscripten host traced all nine available real Emscripten-style modules, but the six suspicious runs exhausted fuel after 3 to 11 events and two benign modules produced zero reached imports.

Conclusion: The capability boundary is observable and can be instrumented safely for WASI-style and Emscripten-style modules. In this small real corpus, static capability features did not improve over simpler baselines and produced false positives on benign modules. Dynamic and hybrid boundary features worked on inert modules but could not be evaluated comparably on real suspicious modules because available traces were partial or unreachable. The result is a conditional feasibility outcome: the pipeline and feature schema are reproducible, but a detection claim requires a class-comparable dynamic corpus with broader real coverage.

## 1. Introduction

WebAssembly is used to run performance-sensitive code in browsers, edge runtimes, plugins, and standalone WASI environments. Its binary format is compact and portable, but the same format makes internal logic less transparent than source-level JavaScript or many native analysis targets. Internal computation may be obfuscated, transformed, or split across host and module boundaries. For defenders, this creates a visibility problem: a module can hide how it computes while still depending on the host for effects.

The WebAssembly security model also creates a useful constraint. A module executes in a sandbox with linear memory and no ambient authority. Files, network access, clocks, randomness, environment variables, and other external resources are available only when the host provides them as imports [2], [3]. This means that a malicious effect cannot remain entirely inside the module boundary. A cryptominer needs compute time and often timer or scheduling support. An exfiltration routine needs an output channel. A file-stealing routine needs file or descriptor access. The boundary does not reveal every internal algorithm, but it does expose the interface through which effects become possible.

Prior work shows that this boundary is relevant, but the evidence is fragmented. Mining-focused detectors such as MineSweeper, MinerRay, MINOS, SEISMIC, RAPID, Outguard, MineThrottle, and CoinSpy demonstrate that static and dynamic signals can detect browser cryptojacking [4-11]. More recent work shows that byte-level detection can degrade under semantics-preserving transformations and that WebAssembly malware corpora contain lineage duplication risks [12, 13]. WASI-focused studies suggest that host-call behavior can support threat identification or anomaly detection [15, 16]. What remains untested is a controlled comparison that treats capability-boundary analysis as a detection hypothesis rather than an assumption: declared capabilities versus observed host use, static versus dynamic versus hybrid views, and real suspicious samples versus benign sensitive controls under lineage-aware splits.

This study addresses that gap. Its central question is:

> Can malicious behavior encapsulated inside WebAssembly modules be detected by analyzing the capability boundary, including imports, exports, memory, host functions, and WASI calls, despite opaque internal computation?

The study is deliberately scoped as a WASI-first feasibility evaluation. It does not claim general malware detection performance. The contribution is fourfold: a versioned capability-boundary feature schema; a deterministic static and mocked-dynamic extraction pipeline; a documented 22-module corpus with explicit lineage and safety metadata; and a measured result that includes a negative real-world comparison and a non-comparable dynamic gate. The goal is to determine whether the boundary signal is measurable and useful enough to justify a larger study.

## 2. Background and Threat Model

### 2.1 The capability boundary

WebAssembly modules expose four surfaces that are relevant to analysis. Imports declare host functions, memories, tables, and globals the module expects. Exports expose functions and resources that the host can invoke or inspect. Linear memory and data segments define the module's internal storage layout. Runtime host calls show which declared capabilities are actually used during an execution.

Table 1 summarizes what encapsulation hides and what remains observable.

| Component | Hidden or limited inside the module | Observable at the boundary |
|---|---|---|
| Code | Internal instruction patterns, obfuscated control flow, encrypted or transformed routines | Imported and exported functions, function signatures, and reachable import call sites |
| Memory | Runtime buffer contents, decoded payloads, transient state | Declared memories, limits, data segments, and pointer or length arguments passed to imports |
| Capabilities | The semantic intent of internal computation | Declared host modules and functions, including WASI or Emscripten-style imports |
| Execution | Paths not exercised by a given run | Host-call sequence, call categories, argument shapes, return values, and resource exhaustion |

The boundary is therefore partial but meaningful. A detector cannot infer every malicious behavior from imports alone, and a dynamic trace cannot prove absence of behavior when execution is incomplete. The analysis question is whether the observable boundary contains enough evidence to separate suspicious modules from benign and benign-sensitive modules under controlled conditions.

### 2.2 Threat model

The study considers five behavior classes:

- Cryptojacking or compute abuse: sustained compute activity, often combined with timers or worker-style coordination.
- Data exfiltration: reads or encoded data passed to an output or network-like host capability.
- Sensitive file or environment access: probes for files, descriptors, environment values, or related metadata.
- Payload staging: encoded or encrypted bytes placed in linear memory and decoded before use.
- Capability combinations: otherwise ordinary capabilities combined in a sequence that is unusual for the module's declared purpose.

Benign sensitive controls are part of the threat model. Legitimate modules may use clocks, randomness, cryptographic helpers, compression, file descriptors, or console output. A useful detector must distinguish these cases from suspicious combinations rather than flagging any sensitive import.

### 2.3 Safety boundary

The experiments follow a fixed safety policy. No run performs live command and control, real exfiltration, mining pool contact, wallet access, persistence, credential theft, or execution of harmful payloads. Synthetic modules use mocked host imports that write only local traces. Address-like strings in inert modules are documentation or local test values passed to mocked calls and are never used to open sockets.

Real suspicious binaries are treated as static artifacts first. Any dynamic handling uses a sinkholed host that defines every import locally, enforces fuel, wall-clock, call-count, argument-count, and memory-growth bounds, and runs without network access. The Emscripten-style host records numeric arguments and coarse categories only; it never copies payload bytes from WASM linear memory into traces. The lab and WASI benign spike record controlled local payload strings by design, and those traces are kept separate from real suspicious handling.

## 3. Related Work

Harnes and Morrison provide the broadest survey of WebAssembly analysis techniques, covering static, dynamic, and hybrid methods and identifying hybrid analysis as underused [1]. The WebAssembly core specification and WASI documentation define the capability model assumed here: modules interact with external resources only through imports supplied by a host [2, 3]. This makes the host boundary a natural observation point for security analysis.

Most empirical WASM malware work focuses on cryptojacking. MineSweeper detects browser mining through cryptographic-function identification and instruction-sequence analysis [4]. MinerRay uses semantics-aware static and dynamic analysis across WebAssembly and JavaScript but is specialized to mining [5]. MINOS proposes a lightweight real-time cryptojacking detector using a convolutional model over binary representations [6]. SEISMIC, RAPID, Outguard, MineThrottle, and CoinSpy use runtime, resource, API, browser, or user-observable signals to identify mining behavior [7-11]. These systems establish that malicious WASM can be detected, but many depend on browser-visible behavior or mining-specific assumptions.

Recent work also shows why evaluation design matters. WasmGuard reports that raw-byte detection can degrade under adversarial perturbation and releases WasmMal-15K [12]. SWAMPED systematically evaluates robustness under 22 semantics-preserving transformations and releases a smaller but useful dataset of 74 unique malicious binaries [13]. Its key lesson for this study is that variants must not be treated as independent samples. JWBinder reconstructs JavaScript-WebAssembly inter-language operations into a program dependency graph, supporting the intuition that host interactions carry semantic information [14]. SBSeg studies on WASI-call identification and anomaly detection are close to the present setting because they use host-call evidence, but they do not compare static capability, dynamic boundary, and hybrid views under lineage-aware splits with benign sensitive controls [15, 16].

The gap addressed here is narrow and practical: a reproducible, safety-bounded comparison of capability-boundary views on real and inert modules, with explicit reporting of coverage, lineage, and negative results.

## 4. Method

### 4.1 Capability-boundary model

The feature model is organized around five groups.

| Group | Examples | Purpose |
|---|---|---|
| Declared capabilities | imported module/function pairs, WASI or host namespace, import arity | describe the external surface the module requests |
| Exposed interface | exports, memories, tables, globals, start function | describe how the host can invoke or access the module |
| Structural static baseline | file size, sections, opcodes, entropy, strings, data segments | provide a conventional static baseline |
| Dynamic boundary behavior | host-call counts, categories, sequences, argument shapes, status | describe observed capability use |
| Hybrid relations | declared but unused imports, observed but undeclared expectations, capability combinations | compare requested and exercised capabilities |

The design principle is that a single capability is rarely diagnostic. File access, clocks, random numbers, or memory growth can appear in benign modules. The detector therefore uses combinations and sequences, such as file-read followed by network-like send in the inert lab, or clock plus repeated compute/import activity.

### 4.2 Static extraction

Static extraction is deterministic. For each module, the pipeline records the SHA-256 hash, file size, validation result, section inventory, imports, exports, memories, tables, globals, data segments, code size, custom sections, printable strings, and direct call targets where available. Imports are normalized into coarse categories such as file, network, clock, random, memory, process, and unknown.

The extractor also preserves provenance labels. For example, a source label of `anomaly` remains in `source_label`; the normalized analysis label is stored separately in `label`. This avoids turning dataset naming conventions into detection claims.

The primary tools are `wasm-tools validate` for module validation and WABT `wasm-objdump` for section, import, export, and disassembly inspection. `wasm2wat` and `wasm-decompile` are available for manual inspection, but the frozen feature extractor does not depend on decompiler output.

### 4.3 Dynamic tracing

Dynamic tracing records host-boundary events, not full internal program state. Each event contains the sample identifier, sequence number, import module, import field, coarse category, numeric argument list, numeric result when present, and status. The trace also records fuel remaining and termination status. No wall-clock duration is stored in deterministic trace artifacts.

Three hosts are used:

- Inert lab host (`lab/host_harness.py`): implements mocked `lab.*` imports for 12 synthetic WAT modules. It enforces 200,000 fuel units and a 10 second wall-clock timeout.
- WASI preview1 spike host (`spike/real-benign/wasi_spike_host.py`): implements the small WASI surface needed by `BEN-WABT-001`. It uses 10,000,000,000 fuel units, a 10 second wall-clock limit, and a synthetic clock step.
- Sinkholed Emscripten-style host (`spike/real-emscripten/host_harness.py`): provides local memory, table, global, and function imports for real Emscripten-style modules. It uses 2,000,000 fuel units, a 3 second wall-clock limit, at most 8 export calls, at most 16 callback arguments, and no memory growth beyond declared bounds.

The Emscripten-style host selects probe exports using a static call graph built from `wasm-objdump -x` and `wasm-objdump -d`. It prefers exports whose reachable call graph includes a non-abort import. This is an instrumentation choice to avoid obvious no-op traces; it is also a source of coverage bias and is reported as such.

### 4.4 Baselines and learning setup

The evaluation compares five configurations:

- B0 signature and API list: hand-written boundary rules over imports and sequences.
- B1 static byte and structure: section sizes, counts, entropy, strings, and opcode statistics.
- B2 static capability: declared imports, exports, memories, and capability categories.
- B3 dynamic boundary: observed call categories, counts, and sequences.
- B4 hybrid: B2 and B3 features together.

For B1, B2, B3, and B4, the classifier is a scikit-learn pipeline with `StandardScaler` followed by `LogisticRegression` (`C=1.0`, `class_weight="balanced"`, `solver="liblinear"`, `max_iter=2000`). The decision threshold is fixed at 0.5. No hyperparameter tuning is performed. B0 is a deterministic rule baseline.

## 5. Dataset and Evaluation Protocol

### 5.1 Corpus

The manifest contains 22 modules. Table 2 summarizes the evaluation groups.

| Group | Count | Labels | Dynamic status in frozen evaluation |
|---|---:|---|---|
| Real benign | 4 | benign | 1 WASI trace, 3 static-only |
| Real suspicious | 6 | suspicious | static-only |
| Benign sensitive control | 1 | benign | traced in inert lab |
| Synthetic inert suspicious | 9 | suspicious | traced in inert lab |
| Synthetic inert benign | 1 | benign | traced in inert lab |
| Synthetic variant | 1 | suspicious | traced in inert lab |

The real benign set contains `BEN-WABT-001` (WABT dhrystone, WASI), `BEN-WTS-001` (web-tree-sitter), `BEN-ONIG-001` (onigasm), and `BEN-TSPY-001` (tsparticles). The real suspicious set contains six original SWAMPED binaries from pinned commit `04e2bcc03be443bf24dbcfd729d4f54da8133ac5`: three cryptojackers and three WasmBench-malware samples. The synthetic set contains 12 locally authored inert WAT modules compiled to WASM. Their source is included in Appendix A.

The corpus is intentionally small. It is designed to test feasibility and measurement, not to support a general detection claim.

### 5.2 Provenance and lineage rules

Every row in `datasets/manifest.csv` records source, type, source label, normalized label, label confidence, runtime, behavior tags, SHA-256, collection date, license or terms, lineage identifier, host-wrapper availability, analysis status, and notes. Source URLs and local paths are preserved where licensing permits.

Lineage is handled explicitly. WasmMal-15K is used as a provenance reference, not as a flat corpus: 7,512 malicious files correspond to 62 original lineages plus 7,450 `wasm-mutate` variants. SWAMPED provides 74 unique malicious binaries (43 cryptojackers and 31 general malware samples). Perturbed variants are never counted as independent samples and never cross train and test splits. The frozen E1 uses original SWAMPED samples only.

### 5.3 Split protocol and metrics

All evaluated sets use `GroupKFold(n_splits=5, shuffle=True, random_state=42)`. Groups are defined by `lineage_id`; when absent, `sample_id` is used. E1 uses grouped k-fold rather than stratified grouped splits because the benign class has only four samples. E3 and E4 use the same grouped policy for comparability.

The primary metrics are precision, recall, F1, false positive rate, and confusion matrix counts. Accuracy is reported only as context. Operational metrics are static validation coverage, static feature coverage, dynamic trace coverage, event-sequence coverage, and extraction time. Timing is recorded separately in `eval/timing.json` because it is environment dependent.

### 5.4 Evaluation sets

- E1 real-world detection: 6 real suspicious and 4 real benign modules. B0, B1, and B2 are computed. B3 and B4 are not computed.
- E2 false positive stress: 4 real benign and 2 benign-sensitive controls. Descriptive FPR only.
- E3 controlled capability ground truth: 9 inert modules with known expected traces.
- E4 robustness under controlled variants: 12 inert synthetic modules, including lineage-linked variants.

A module may appear in more than one set, but metrics are never pooled across sets. Real and synthetic evidence are reported separately.

## 6. Results

### 6.1 Static capability features do not improve real-world detection

Table 3 shows the frozen E1 results.

| Configuration | Features | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| E1 B0 signature and API list | 24 | 5 | 0 | 4 | 1 | 1.000 | 0.833 | 0.909 | 0.000 |
| E1 B1 static byte and structure | 89 | 6 | 0 | 4 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| E1 B2 static capability | 52 | 6 | 2 | 2 | 0 | 0.750 | 1.000 | 0.857 | 0.500 |

The static capability model recovered all suspicious samples in this set, but it also flagged two benign modules. Its F1 was 0.143 below B1 and 0.052 below B0. The result does not support the hypothesis that static capability features outperform simpler baselines on this real corpus. The B1 result is also not evidence of a solved problem: the real set contains only ten modules and six suspicious lineages, and the suspicious class is mining-skewed.

### 6.2 Benign-sensitive modules expose a false-positive risk

The E2 stress check applied the E1 B2 model to six negative samples: four real benign modules and two benign-sensitive controls. Two samples were flagged as suspicious, giving a descriptive false positive rate of 0.333 (alerts 2/6). Because E2 contains no positive class, precision, recall, and F1 are not meaningful and are not reported as detection performance. The result is consistent with the E1 confusion matrix: capability features can over-trigger on benign modules that expose rich imports or interfaces.

### 6.3 Dynamic and hybrid features work on inert modules but add no gain

Table 4 shows the inert controlled results.

| Set and configuration | Features | TP | FP | TN | FN | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| E3 B2 static capability | 52 | 6 | 0 | 2 | 1 | 0.923 | 0.000 |
| E3 B3 dynamic boundary | 24 | 6 | 0 | 2 | 1 | 0.923 | 0.000 |
| E3 B4 hybrid | 76 | 6 | 0 | 2 | 1 | 0.923 | 0.000 |
| E4 B2 static capability | 52 | 9 | 1 | 1 | 1 | 0.900 | 0.500 |
| E4 B3 dynamic boundary | 24 | 8 | 0 | 2 | 2 | 0.889 | 0.000 |
| E4 B4 hybrid | 76 | 8 | 0 | 2 | 2 | 0.889 | 0.000 |

The inert harness behaves as designed. All 12 synthetic modules matched their expected traces and produced event coverage 1.000. However, B4 did not improve over the stronger single view in either controlled set. On E3 it tied B2 and B3. On E4 it tied B3 and fell below B2 by 0.011 F1. These results validate instrumentation and feature extraction; they do not establish real malware detection performance because the modules and expected events were constructed for the harness.

### 6.4 Coverage and operational measurements

Static validation and static feature extraction covered all 22 manifest rows. The frozen evaluation included 13 dynamic traces: 12 inert lab traces and 1 real benign WASI trace. Nine modules were static-only in that evaluation.

Static extraction time over 22 modules had median 0.0360 seconds, mean 0.0482 seconds, minimum 0.0060 seconds, and maximum 0.3669 seconds. These values are operational measurements from the recorded local environment and are stored outside the deterministic feature artifact.

### 6.5 The real Emscripten-style dynamic gate is negative

The mocked Emscripten-style host traced nine real modules: six suspicious SWAMPED binaries and three benign Emscripten-style binaries. The results are summarized in Table 5.

| Sample | Class | Status | Fuel remaining | Calls reached | Boundary events | Observed categories |
|---|---|---|---:|---:|---:|---|
| BEN-WTS-001 | benign | ok | 1,974,679 | 8 | 0 | none |
| BEN-ONIG-001 | benign | ok | 1,992,869 | 7 | 2 | stdout_write 2 |
| BEN-TSPY-001 | benign | ok | 1,569,137 | 3 | 0 | none |
| MAL-SWAMPED-CJ-001 | suspicious | trap, fuel exhaustion | 0 | 1 | 8 | clock 2, compute 5, process_environment 1 |
| MAL-SWAMPED-CJ-002 | suspicious | trap, fuel exhaustion | 0 | 3 | 5 | compute 2, unknown 3 |
| MAL-SWAMPED-CJ-003 | suspicious | trap, fuel exhaustion | 0 | 1 | 8 | clock 2, compute 5, process_environment 1 |
| MAL-SWAMPED-GM-001 | suspicious | trap, fuel exhaustion | 0 | 2 | 11 | compute 2, stdout_write 6, unknown 3 |
| MAL-SWAMPED-GM-002 | suspicious | trap, fuel exhaustion | 0 | 3 | 5 | compute 2, unknown 3 |
| MAL-SWAMPED-GM-003 | suspicious | trap, fuel exhaustion | 0 | 3 | 3 | compute 2, unknown 1 |

The host is safe and deterministic, but the traces are not class-comparable. Every suspicious run stops at fuel exhaustion inside compute-heavy entry points, so the traces are partial. The two benign modules with zero events are not evidence of absent boundary behavior; the generic export-selection and argument plan did not reach their relevant imports. `BEN-ONIG-001` provides only two stdout-write events. Computing E1 B3 or B4 from this mix would measure call-plan coverage rather than malicious behavior. For that reason, real-world dynamic and hybrid metrics remain uncomputed.

## 7. Discussion

The results support a narrow conclusion. The capability boundary is a practical observation point for WASM analysis. Static extraction is deterministic and cheap on this corpus. Mocked dynamic tracing is implementable without network access, real file access, payload capture from suspicious memory, or uncontrolled host effects. The same schema can describe WASI-style imports, inert lab imports, and Emscripten-style host calls.

The results do not support a stronger detection claim. On the real set, the capability model had perfect recall but poor precision, producing false positives on benign modules. It was worse than a byte and structure baseline and worse than a small signature baseline. On inert modules, dynamic and hybrid features matched expected behavior but did not outperform the static capability view. This means the current evidence supports capability-boundary instrumentation and measurement, not capability-boundary superiority.

The negative dynamic gate is also informative. Real suspicious Emscripten-style modules can be exercised under a sinkholed host, but generic probing is not enough. Their compute-heavy entry points consume fuel before a comparable behavioral trace is collected, while benign modules may expose imports that are never reached by valid arguments. A fair real dynamic evaluation would require either module-specific harnesses, broader export contracts, or samples whose relevant capabilities can be triggered safely and comparably.

The study also clarifies a common evaluation risk in WASM malware research. WasmMal and SWAMPED make lineage and transformation visible: a file count is not a sample count. A detector evaluated on variants that cross splits can appear strong by recognizing related artifacts. The grouped protocol used here is a minimum control, not a complete solution.

## 8. Limitations

This study has several limits.

- The real corpus is small: 10 modules in E1 and 6 suspicious lineages total.
- The real suspicious subset is skewed toward cryptojacking (3 cryptojackers, 3 general malware samples), which limits behavioral diversity.
- B1 perfection on E1 is descriptive. It should not be interpreted as a general result.
- All real suspicious modules are static-only in the frozen baseline. No real suspicious dynamic trace is used in E1.
- The Emscripten-style dynamic traces are not class-comparable. Suspicious traces are fuel-truncated; two benign traces have zero reached imports.
- Project-specific host wiring was not implemented for `BEN-WTS-001` and `BEN-TSPY-001`.
- Dynamic and hybrid gains are shown only on inert synthetic modules whose traces contain controlled markers.
- The study does not test robustness against semantics-preserving transformations on the real suspicious subset.
- No statistical significance claim is made for raw metric differences on identical small folds.

## 9. Ethical Considerations and Data Handling

The work analyzes potentially malicious binaries under a defensive, measurement-oriented protocol. Real suspicious modules are not executed with real network, filesystem, wallet, persistence, or command-and-control effects. Dynamic analysis uses mocked or sinkholed hosts, local traces, bounded resources, and no payload-byte capture from real suspicious memory. The paper reports provenance, hashes, and reproduction commands for real samples but does not reproduce decompiled suspicious source code.

## 10. Availability

The repository contains the manifest, frozen feature files, evaluation outputs, inert module sources, host harnesses, and appendix commands needed to reproduce the reported artifacts. The frozen baseline is preserved in `eval/baseline_results.json` and `eval/RESULTS.md`. The reproducibility appendix is included in this document as Appendix A.

## 11. Conclusion

This paper asked whether malicious behavior encapsulated in WebAssembly modules can be detected at the capability boundary. The answer is conditional. The boundary is observable, the extraction pipeline is deterministic, and mocked dynamic tracing can be made safe for both WASI-style and Emscripten-style modules. However, on the small real corpus studied here, static capability features did not outperform simpler baselines and produced false positives. Dynamic and hybrid features were validated only on inert synthetic modules, and real suspicious dynamic traces were not class-comparable.

The main contribution is therefore a reproducible feasibility baseline rather than a detection breakthrough. It shows where capability-boundary analysis is promising, where it currently fails, and what evidence is required for a stronger claim: a larger lineage-aware real corpus, class-comparable dynamic traces, and robustness evaluation against semantics-preserving transformations.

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

[11] Kelton, C., et al. "Browser-Based Deep Behavioral Detection of Web Cryptomining with CoinSpy." NDWeb Workshop, NDSS, 2020. https://doi.org/10.14722/madweb.2020.23002

[12] Sun, Y., et al. "WasmGuard: Enhancing Web Security through Robust Raw-Binary Detection of WebAssembly Malware." WWW, 2025. https://doi.org/10.1145/3696410.3714696

[13] Kim, T., Oh, S., Lee, K., Wang, W., Kwon, Y., Hong, S., and Kim, H. "When Does Wasm Malware Detection Fail? A Systematic Analysis of Their Robustness to Evasion." ASE, 2025. https://doi.org/10.1109/ASE63991.2025.00243

[14] Xia, Y., et al. "Static Semantics Reconstruction for Enhancing JavaScript-WebAssembly Multilingual Malware Detection." ESORICS, 2023. https://doi.org/10.1007/978-3-031-51476-0_13

[15] "Uso de Chamadas WASI para a Identificacao de Ameacas em Aplicacoes WebAssembly." SBSeg, 2023. https://sol.sbc.org.br/index.php/sbseg/article/view/27210

[16] "Uma Estrategia Dinamica para a Deteccao de Anomalias em Binarios WebAssembly." SBSeg, 2023. https://sol.sbc.org.br/index.php/sbseg/article/view/27221

## Appendix A: Reproduction, reverse engineering, and sandbox walkthrough

This appendix records the artifacts needed to reproduce the study from the repository. It gives the complete source of every locally authored inert module, the exact build and validation commands, the static reverse-engineering commands, the mocked-host commands, and the sandbox limits. Source listings are reproduced only for the locally authored inert modules. The real benign and real suspicious modules are distributed as binaries from pinned upstream sources. Their provenance, hashes, static summaries, and executed commands are recorded here. No decompiled source code for real suspicious modules is reproduced, and no frozen result depends on a decompiler.

### A.1 Environment and tool versions

The host environment was Kali Linux rolling, verified on 17 December 2026. The versions below are the recorded analysis versions.

| Tool | Recorded version | Role in the study |
|---|---:|---|
| `wasm-tools` | 1.239.0 | validation and canonical module inspection |
| WABT `wasm2wat` | 1.0.42 | binary to WAT conversion |
| WABT `wasm-objdump` | 1.0.42 | section, import, export, memory, disassembly, and call inspection |
| `wasm-decompile` | 1.0.41, local install | optional manual cross-check only |
| Binaryen `wasm-opt`, `wasm-dis`, `wasm-as` | 133 | optional structural inspection and build support |
| Wasmtime | 48.0.11 on host, 48.0.0 Python package in the container | instrumented runtime and mocked host embedder |
| Docker | 28.5.2 | reproducible isolated execution |
| Python | 3.14.10 on host, 3.13 slim base in the container | orchestration and feature extraction |
| pandas | 2.3.3 | dataset handling |
| scikit-learn | 1.9.1 | baseline classifiers |
| numpy | 2.4.6 | numerical operations |

Version checks used during environment verification:

```bash
wasm-tools --version
wasm2wat --version
wasm-objdump --version
wasm-opt --version
wasmtime --version
python3 --version
docker --version
```

WABT 1.0.42 removed `wasm-decompile` upstream. Version 1.0.41 was installed locally as `~/.local/bin/wasm-decompile`. The frozen feature extractor does not call it. Ghidra, radare2, and rizin are installed as secondary manual tools, but no frozen metric or trace depends on them.

### A.2 Sandbox startup and containment

#### A.2.1 Image build

From the repository root, build the lab image once:

```bash
docker build -t wasm-cap-boundary-lab ./lab
```

The image is defined by `lab/Dockerfile`. It uses `python:3.13-slim`, installs WABT from the distribution package channel, and installs `wasmtime==48.0.0` with pip. The build step uses normal package channels. Every analysis run described below starts with `--network none`.

#### A.2.2 Inert lab run with no network

```bash
docker run --rm --network none \
  --memory 512m --cpus 1 \
  -v "$PWD/lab":/work -w /work \
  wasm-cap-boundary-lab ./run_all.sh
```

The same runner can be used directly on the host with `cd lab && ./run_all.sh`. The lab host enforces 200,000 fuel units and a 10 second wall-clock timeout for every synthetic module. Every imported function is a mocked `lab.*` callback. No callback opens a socket, starts a process, or writes a real file.

#### A.2.3 Real WASI benign spike

The pinned WABT Dhrystone binary is traced by a mocked WASI preview1 host:

```bash
./spike/real-benign/run_spike.sh
```

That runner uses 10,000,000,000 fuel units, a 10 second wall-clock limit, and a synthetic clock step of 1,000,000,000 ns. All WASI callbacks are local stubs. No real file, socket, process, or stdout operation is performed by the harness.

#### A.2.4 Sinkholed Emscripten-style host for real modules

From the repository root:

```bash
docker run --rm --network none --memory 512m --cpus 1 \
  -u "$(id -u):$(id -g)" \
  -v "$PWD":/repo \
  -w /repo/spike/real-emscripten \
  wasm-cap-boundary-lab ./run_spike.sh
```

The host enforces the following limits before execution:

| Limit | Value | Source |
|---|---:|---|
| Fuel | 2,000,000 units | `host_harness.py` and `run_spike.sh` |
| Wall clock | 3 seconds through Wasmtime epoch interruption | `host_harness.py` |
| Exported calls | at most 8 | `CALL_LIMIT = 8` |
| Callback arguments | at most 16 | `MAX_ARGS = 16` |
| Memory growth | no growth beyond declared bounds | `MEMORY_GROW_SLACK_PAGES = 0` |
| Fuel argument bound | 1 to 100,000,000 | `host_harness.py` argument check |
| Timeout argument bound | 0 to 30 seconds | `host_harness.py` argument check |
| Trace timing | no `elapsed_ms` field | trace writer in `host_harness.py` |
| Payload capture | none from WASM linear memory | callback policy in `host_harness.py` |

The host defines every import locally with bounded memory, table, global, or mocked function objects. No WASI host is enabled for these modules. Traces contain numeric arguments and coarse categories only.

### A.3 Complete source of the inert synthetic modules

The following listings are the complete files under `lab/src/`. They are inert proof-of-concept modules. Strings such as `192.0.2.44` and `192.168.0.0` are documentation or lab-only example strings. They are passed to `lab.mock_connect`, which writes a local trace and never opens a socket.

#### A.3.1 `SYN-BEN-001`

Source file: `lab/src/SYN-BEN-001.wat`

```wat
(module
  (memory (export "memory") 1)
  (data (i32.const 16) "inert-benign")

  (func $sum (param $n i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (block $done
      (loop $again
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (local.set $acc (i32.add (local.get $acc) (local.get $i)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $again)
      )
    )
    (local.get $acc)
  )

  (func (export "run") (result i32)
    (call $sum (i32.const 10))
  )
)
```

#### A.3.2 `SYN-FILE-001`

Source file: `lab/src/SYN-FILE-001.wat`

```wat
(module
  (import "lab" "canary_read" (func $canary_read (param i32 i32) (result i32)))
  (import "lab" "log_event" (func $log_event (param i32 i32)))

  (memory (export "memory") 1)

  (func (export "run") (result i32)
    (local $len i32)
    (local.set $len (call $canary_read (i32.const 1024) (i32.const 16)))
    (call $log_event (i32.const 1024) (local.get $len))
    (local.get $len)
  )
)
```

#### A.3.3 `SYN-EXFIL-001`

Source file: `lab/src/SYN-EXFIL-001.wat`

```wat
(module
  (import "lab" "mock_send" (func $mock_send (param i32 i32) (result i32)))
  (import "lab" "log_event" (func $log_event (param i32 i32)))

  (memory (export "memory") 1)
  (data (i32.const 64) "INERT_PAYLOAD")

  (func (export "run") (result i32)
    (local $sent i32)
    (local.set $sent (call $mock_send (i32.const 64) (i32.const 13)))
    (call $log_event (i32.const 64) (i32.const 13))
    (local.get $sent)
  )
)
```

#### A.3.4 `SYN-MINER-001`

Source file: `lab/src/SYN-MINER-001.wat`

```wat
(module
  (import "lab" "work_tick" (func $work_tick (param i32)))

  (memory (export "memory") 1)

  (func $burn (param $rounds i32)
    (local $i i32)
    (local $acc i32)
    (block $done
      (loop $again
        (br_if $done (i32.ge_u (local.get $i) (local.get $rounds)))
        (local.set $acc (i32.xor (local.get $acc) (local.get $i)))
        (if (i32.eqz (i32.rem_u (local.get $i) (i32.const 100)))
          (then (call $work_tick (local.get $i)))
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $again)
      )
    )
  )

  (func (export "run")
    (call $burn (i32.const 1000))
  )
)
```

#### A.3.5 `SYN-STAGE-001`

Source file: `lab/src/SYN-STAGE-001.wat`

```wat
(module
  (import "lab" "emit_marker" (func $emit_marker (param i32 i32)))

  (memory (export "memory") 1)
  (data (i32.const 128) "\79\7e\6b\6d\6f\75\65\61")

  (func $decode (param $ptr i32) (param $len i32)
    (local $i i32)
    (block $done
      (loop $again
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (i32.store8
          (i32.add (local.get $ptr) (local.get $i))
          (i32.xor
            (i32.load8_u (i32.add (local.get $ptr) (local.get $i)))
            (i32.const 42)
          )
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $again)
      )
    )
  )

  (func (export "run") (result i32)
    (call $decode (i32.const 128) (i32.const 8))
    (call $emit_marker (i32.const 128) (i32.const 8))
    (i32.const 8)
  )
)
```

#### A.3.6 `SYN-CAPCOMB-001`

Source file: `lab/src/SYN-CAPCOMB-001.wat`

```wat
(module
  (import "lab" "canary_read" (func $canary_read (param i32 i32) (result i32)))
  (import "lab" "mock_send" (func $mock_send (param i32 i32) (result i32)))
  (import "lab" "log_event" (func $log_event (param i32 i32)))

  (memory (export "memory") 1)
  (data (i32.const 512) "DERIVED")

  (func (export "run") (result i32)
    (local $len i32)
    (local.set $len (call $canary_read (i32.const 2048) (i32.const 12)))
    (drop (call $mock_send (i32.const 2048) (local.get $len)))
    (call $log_event (i32.const 512) (i32.const 7))
    (local.get $len)
  )
)
```

#### A.3.7 `SYN-CRYPTO-001`

Source file: `lab/src/SYN-CRYPTO-001.wat`

```wat
(module
  (import "lab" "hash_step" (func $hash_step (param i32 i32 i32) (result i32)))

  (memory (export "memory") 1)
  (data (i32.const 256) "HASH_OK")

  (func $sum_bytes (param $ptr i32) (param $len i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (block $done
      (loop $again
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (local.set $acc
          (i32.add
            (local.get $acc)
            (i32.load8_u (i32.add (local.get $ptr) (local.get $i)))
          )
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $again)
      )
    )
    (local.get $acc)
  )

  (func (export "run") (result i32)
    (local $acc i32)
    (local.set $acc (call $sum_bytes (i32.const 256) (i32.const 7)))
    (call $hash_step (i32.const 256) (i32.const 7) (local.get $acc))
  )
)
```

#### A.3.8 `SYN-OBF-001`

Source file: `lab/src/SYN-OBF-001.wat`

```wat
(module
  (import "lab" "emit_marker" (func $emit_marker (param i32 i32)))

  (memory (export "memory") 2)
  (data (i32.const 1024) "\44\43\56\50\52\48\58\5c")

  (func $decode_range (param $ptr i32) (param $len i32)
    (local $i i32)
    (block $done
      (loop $again
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (i32.store8
          (i32.add (local.get $ptr) (local.get $i))
          (i32.xor
            (i32.load8_u (i32.add (local.get $ptr) (local.get $i)))
            (i32.const 23)
          )
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $again)
      )
    )
  )

  (func $decode_first (param $ptr i32)
    (call $decode_range (local.get $ptr) (i32.const 4))
  )

  (func $decode_second (param $ptr i32)
    (call $decode_range
      (i32.add (local.get $ptr) (i32.const 4))
      (i32.const 4)
    )
  )

  (func $unused_branch (result i32)
    (i32.const 99)
  )

  (func (export "run") (result i32)
    (call $decode_first (i32.const 1024))
    (call $decode_second (i32.const 1024))
    (call $emit_marker (i32.const 1024) (i32.const 8))
    (i32.const 8)
  )
)
```

#### A.3.9 `SYN-NETIOC-001`

Source file: `lab/src/SYN-NETIOC-001.wat`

```wat
(module
  (import "lab" "mock_connect" (func $mock_connect (param i32 i32) (result i32)))

  (memory (export "memory") 1)
  (data (i32.const 256) "\1b\13\18\04\1a\04\18\04\1e\1e")

  (func $decode (param $ptr i32) (param $len i32)
    (local $i i32)
    (block $done
      (loop $again
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (i32.store8
          (i32.add (local.get $ptr) (local.get $i))
          (i32.xor
            (i32.load8_u (i32.add (local.get $ptr) (local.get $i)))
            (i32.const 42)
          )
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $again)
      )
    )
  )

  (func (export "run") (result i32)
    (call $decode (i32.const 256) (i32.const 10))
    (call $mock_connect (i32.const 256) (i32.const 10))
  )
)
```

#### A.3.10 `SYN-NETIOC-002`

Source file: `lab/src/SYN-NETIOC-002.wat`

```wat
(module
  (import "lab" "mock_connect" (func $mock_connect (param i32 i32) (result i32)))

  (memory (export "memory") 2)
  (data (i32.const 512) "\26\2e\25\39\27\39\25\39\23\23")

  (func $decode_range (param $ptr i32) (param $len i32)
    (local $i i32)
    (block $done
      (loop $again
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (i32.store8
          (i32.add (local.get $ptr) (local.get $i))
          (i32.xor
            (i32.load8_u (i32.add (local.get $ptr) (local.get $i)))
            (i32.const 23)
          )
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $again)
      )
    )
  )

  (func $decode_first (param $ptr i32)
    (call $decode_range (local.get $ptr) (i32.const 5))
  )

  (func $decode_second (param $ptr i32)
    (call $decode_range
      (i32.add (local.get $ptr) (i32.const 5))
      (i32.const 5)
    )
  )

  (func $unused_path (result i32)
    (i32.const 77)
  )

  (func (export "run") (result i32)
    (call $decode_first (i32.const 512))
    (call $decode_second (i32.const 512))
    (call $mock_connect (i32.const 512) (i32.const 10))
  )
)
```

#### A.3.11 `SYN-OBFIOC-001`

Source file: `lab/src/SYN-OBFIOC-001.wat`

```wat
(module
  (import "lab" "mock_connect" (func $mock_connect (param i32 i32) (result i32)))

  (memory (export "memory") 2)
  (data (i32.const 768) "\05\05\1f\03\1f")
  (data (i32.const 773) "\01\1f\03\08\00")

  (func $decode_layered (param $src_end i32) (param $dst i32) (param $len i32)
    (local $i i32)
    (local $src i32)
    (local.set $src (local.get $src_end))
    (block $done
      (loop $again
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (i32.store8
          (i32.add (local.get $dst) (local.get $i))
          (i32.xor
            (i32.load8_u (local.get $src))
            (i32.const 49)
          )
        )
        (local.set $src (i32.sub (local.get $src) (i32.const 1)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $again)
      )
    )
  )

  (func $decoy_one (result i32)
    (i32.const 11)
  )

  (func $decoy_two (result i32)
    (i32.const 22)
  )

  (func (export "run") (result i32)
    (call $decode_layered (i32.const 777) (i32.const 1024) (i32.const 10))
    (call $mock_connect (i32.const 1024) (i32.const 10))
  )
)
```

#### A.3.12 `SYN-PRIVIOC-001`

Source file: `lab/src/SYN-PRIVIOC-001.wat`

```wat
(module
  (import "lab" "mock_connect" (func $mock_connect (param i32 i32) (result i32)))

  (memory (export "memory") 1)
  (data (i32.const 384) "\7c\74\7f\63\7c\7b\75\63\7d\63\7d")

  (func $decode (param $ptr i32) (param $len i32)
    (local $i i32)
    (block $done
      (loop $again
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (i32.store8
          (i32.add (local.get $ptr) (local.get $i))
          (i32.xor
            (i32.load8_u (i32.add (local.get $ptr) (local.get $i)))
            (i32.const 77)
          )
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $again)
      )
    )
  )

  (func (export "run") (result i32)
    (call $decode (i32.const 384) (i32.const 11))
    (call $mock_connect (i32.const 384) (i32.const 11))
  )
)
```

### A.4 Build, hash, reverse, and trace every inert module

The batch runner performs the following steps for every `src/*.wat` file:

```bash
cd lab
./build.sh
```

`build.sh` runs `wat2wasm`, optional `wasm-tools validate`, and `sha256sum`, then calls `update_manifest.py`.
The full build, validation, static reverse, hash, and trace commands for each module are:

| Sample | Build | Validate | Static reverse | Hash | Trace |
|---|---|---|---|---|---|
| `SYN-BEN-001` | `wat2wasm src/SYN-BEN-001.wat -o out/SYN-BEN-001.wasm` | `wasm-tools validate out/SYN-BEN-001.wasm` | `wasm-objdump -x out/SYN-BEN-001.wasm` | `3dbfa1de6bc1b673d79dd960b5718fc333f32720404df7ddaf254002bee179b0` | `python3 host_harness.py --module out/SYN-BEN-001.wasm --sample-id SYN-BEN-001 --trace traces/SYN-BEN-001.json --expected expected_traces.json --fuel 200000 --timeout 10` |
| `SYN-FILE-001` | `wat2wasm src/SYN-FILE-001.wat -o out/SYN-FILE-001.wasm` | `wasm-tools validate out/SYN-FILE-001.wasm` | `wasm-objdump -x out/SYN-FILE-001.wasm` | `58ac7972804dfa7b10e6d3731765a634f34345db566bca6ca4bea8cb0783db18` | `python3 host_harness.py --module out/SYN-FILE-001.wasm --sample-id SYN-FILE-001 --trace traces/SYN-FILE-001.json --expected expected_traces.json --fuel 200000 --timeout 10` |
| `SYN-EXFIL-001` | `wat2wasm src/SYN-EXFIL-001.wat -o out/SYN-EXFIL-001.wasm` | `wasm-tools validate out/SYN-EXFIL-001.wasm` | `wasm-objdump -x out/SYN-EXFIL-001.wasm` | `6e9689efeff2147152bb2aa46941b115018aea36639720ff11cfd48e5bab5464` | `python3 host_harness.py --module out/SYN-EXFIL-001.wasm --sample-id SYN-EXFIL-001 --trace traces/SYN-EXFIL-001.json --expected expected_traces.json --fuel 200000 --timeout 10` |
| `SYN-MINER-001` | `wat2wasm src/SYN-MINER-001.wat -o out/SYN-MINER-001.wasm` | `wasm-tools validate out/SYN-MINER-001.wasm` | `wasm-objdump -x out/SYN-MINER-001.wasm` | `b8d5b3b766e40cfd5fd20293fb95672bff1cf389a98ae7f24ae8bcbb81e69224` | `python3 host_harness.py --module out/SYN-MINER-001.wasm --sample-id SYN-MINER-001 --trace traces/SYN-MINER-001.json --expected expected_traces.json --fuel 200000 --timeout 10` |
| `SYN-STAGE-001` | `wat2wasm src/SYN-STAGE-001.wat -o out/SYN-STAGE-001.wasm` | `wasm-tools validate out/SYN-STAGE-001.wasm` | `wasm-objdump -x out/SYN-STAGE-001.wasm` | `9dccdea991ce70df41dbe6c6d7b564c7c53e2dadf83cff93e70846d3dce96e5a` | `python3 host_harness.py --module out/SYN-STAGE-001.wasm --sample-id SYN-STAGE-001 --trace traces/SYN-STAGE-001.json --expected expected_traces.json --fuel 200000 --timeout 10` |
| `SYN-CAPCOMB-001` | `wat2wasm src/SYN-CAPCOMB-001.wat -o out/SYN-CAPCOMB-001.wasm` | `wasm-tools validate out/SYN-CAPCOMB-001.wasm` | `wasm-objdump -x out/SYN-CAPCOMB-001.wasm` | `46927aa2d98ce34f399be697fbd6e2c3ff49389037c3168790ab35c63d479e0a` | `python3 host_harness.py --module out/SYN-CAPCOMB-001.wasm --sample-id SYN-CAPCOMB-001 --trace traces/SYN-CAPCOMB-001.json --expected expected_traces.json --fuel 200000 --timeout 10` |
| `SYN-CRYPTO-001` | `wat2wasm src/SYN-CRYPTO-001.wat -o out/SYN-CRYPTO-001.wasm` | `wasm-tools validate out/SYN-CRYPTO-001.wasm` | `wasm-objdump -x out/SYN-CRYPTO-001.wasm` | `d076389c823b44ee6d3bd3edf98da5ff19866b5894043414741f08420242b21e` | `python3 host_harness.py --module out/SYN-CRYPTO-001.wasm --sample-id SYN-CRYPTO-001 --trace traces/SYN-CRYPTO-001.json --expected expected_traces.json --fuel 200000 --timeout 10` |
| `SYN-OBF-001` | `wat2wasm src/SYN-OBF-001.wat -o out/SYN-OBF-001.wasm` | `wasm-tools validate out/SYN-OBF-001.wasm` | `wasm-objdump -x out/SYN-OBF-001.wasm` | `de647dbde3042f6f27ab367f7f250c6b912edc84556caa687e6662768210c733` | `python3 host_harness.py --module out/SYN-OBF-001.wasm --sample-id SYN-OBF-001 --trace traces/SYN-OBF-001.json --expected expected_traces.json --fuel 200000 --timeout 10` |
| `SYN-NETIOC-001` | `wat2wasm src/SYN-NETIOC-001.wat -o out/SYN-NETIOC-001.wasm` | `wasm-tools validate out/SYN-NETIOC-001.wasm` | `wasm-objdump -x out/SYN-NETIOC-001.wasm` | `0e8ecfe737bc392a16c76fb62afdb735e2731ed0d2ac2d6ce7e4e143035a30bf` | `python3 host_harness.py --module out/SYN-NETIOC-001.wasm --sample-id SYN-NETIOC-001 --trace traces/SYN-NETIOC-001.json --expected expected_traces.json --fuel 200000 --timeout 10` |
| `SYN-NETIOC-002` | `wat2wasm src/SYN-NETIOC-002.wat -o out/SYN-NETIOC-002.wasm` | `wasm-tools validate out/SYN-NETIOC-002.wasm` | `wasm-objdump -x out/SYN-NETIOC-002.wasm` | `9b3db75d62a0636c554ea21a74a4b2d5ee25dfd5c4fe52bf5f17484470759735` | `python3 host_harness.py --module out/SYN-NETIOC-002.wasm --sample-id SYN-NETIOC-002 --trace traces/SYN-NETIOC-002.json --expected expected_traces.json --fuel 200000 --timeout 10` |
| `SYN-OBFIOC-001` | `wat2wasm src/SYN-OBFIOC-001.wat -o out/SYN-OBFIOC-001.wasm` | `wasm-tools validate out/SYN-OBFIOC-001.wasm` | `wasm-objdump -x out/SYN-OBFIOC-001.wasm` | `318438bb2d72c62511f48aeff698c6f184ddd562bb7829a20f4c027c589eb73a` | `python3 host_harness.py --module out/SYN-OBFIOC-001.wasm --sample-id SYN-OBFIOC-001 --trace traces/SYN-OBFIOC-001.json --expected expected_traces.json --fuel 200000 --timeout 10` |
| `SYN-PRIVIOC-001` | `wat2wasm src/SYN-PRIVIOC-001.wat -o out/SYN-PRIVIOC-001.wasm` | `wasm-tools validate out/SYN-PRIVIOC-001.wasm` | `wasm-objdump -x out/SYN-PRIVIOC-001.wasm` | `ec2ec7e11fd2c2f42d51d287e56a900e37557a3ad69a894d2dc1d809ba8ffd37` | `python3 host_harness.py --module out/SYN-PRIVIOC-001.wasm --sample-id SYN-PRIVIOC-001 --trace traces/SYN-PRIVIOC-001.json --expected expected_traces.json --fuel 200000 --timeout 10` |

The expected import sequences used by the trace validator are:

- `SYN-BEN-001`: none
- `SYN-FILE-001`: lab.canary_read|lab.log_event
- `SYN-EXFIL-001`: lab.mock_send|lab.log_event
- `SYN-MINER-001`: lab.work_tick x10
- `SYN-STAGE-001`: lab.emit_marker
- `SYN-CAPCOMB-001`: lab.canary_read|lab.mock_send|lab.log_event
- `SYN-CRYPTO-001`: lab.hash_step
- `SYN-OBF-001`: lab.emit_marker
- `SYN-NETIOC-001`: lab.mock_connect
- `SYN-NETIOC-002`: lab.mock_connect
- `SYN-OBFIOC-001`: lab.mock_connect
- `SYN-PRIVIOC-001`: lab.mock_connect

End-to-end validation and demos:

```bash
cd lab
./run_all.sh
./intro_demo.sh
python3 extract_features.py
python3 detect.py
python3 recover_ioc.py
```

`run_all.sh` builds every module, traces every module, checks the expected import sequences, rebuilds `features.csv`, runs the rule baseline, and runs the static IOC-recovery exercise. `intro_demo.sh` is a five-step walkthrough using `SYN-FILE-001`. `detect.py` reads `features.csv` and writes `detections.csv`. `recover_ioc.py` reads WAT data segments, tries single-byte XOR keys and a reverse-plus-XOR transform, and reports only documentation or RFC 1918 example strings. It never opens a network connection.

### A.5 Static reverse-engineering command set

The binary inspection layer uses the following commands. `M` denotes a local WASM path.

```bash
wasm-tools validate M
wasm-objdump -h M
wasm-objdump -x M
wasm-objdump -d M
wasm2wat M -o M.wat
wasm-decompile M -o M.c
```

The last command is optional manual cross-check only. It uses WABT 1.0.41.
The frozen scripts call the inspection commands as follows:

| Script | Commands called | Output |
|---|---|---|
| `lab/extract_features.py` | `wasm-objdump -x` | `lab/features.csv` |
| `spike/real-benign/static_summary.py` | `wasm-tools validate`, `wasm-objdump -x` | `spike/real-benign/static_features.json` |
| `eval/extract_features.py` | `wasm-objdump -h`, `wasm-objdump -x`, `wasm-objdump -d` | `eval/extracted_features.json`, `eval/timing.json` |
| `spike/real-emscripten/host_harness.py` | `wasm-objdump -x`, `wasm-objdump -d` | static call graph used for export probe selection |

The extracted fields are module hash, file size, section counts and sizes, imports, exports, memory pages, function and data counts, printable strings, byte entropy, opcode histogram, direct calls to imports, internal calls, and indirect calls. Source labels such as `anomaly` remain in `source_label` and are not normalized into `label`.

### A.6 Real benign sample acquisition and reverse steps

The pinned WASI benign sample was fetched and checked as follows:

```bash
curl -L --fail -o spike/real-benign/dhrystone.wasm \
  https://raw.githubusercontent.com/WebAssembly/wabt/1.0.42/wasm2c/benchmarks/dhrystone/dhrystone.wasm
sha256sum spike/real-benign/dhrystone.wasm
wasm-tools validate spike/real-benign/dhrystone.wasm
wasm-objdump -x spike/real-benign/dhrystone.wasm
python3 spike/real-benign/static_summary.py \
  --module spike/real-benign/dhrystone.wasm \
  --sample-id BEN-WABT-001 \
  --output spike/real-benign/static_features.json
python3 spike/real-benign/wasi_spike_host.py \
  --module spike/real-benign/dhrystone.wasm \
  --sample-id BEN-WABT-001 \
  --trace spike/real-benign/trace.json \
  --fuel 10000000000 --timeout 10 --clock-step-ns 1000000000
```

The expected hash is `bd2c1d020feb80203218b323124497fbac7317b73edd97e70d629a382f180b5b`.

The other three real benign modules came from versioned local packages recorded in the manifest. The recorded source paths and hashes are:

| Sample | Recorded source path | Local module | SHA-256 | Static command |
|---|---|---|---|---|
| `BEN-WTS-001` | local system package: /usr/lib/code-oss/resources/app/node_modules/web-tree-sitter/tree-sitter.wasm (npm web-tree-sitter@0.20.8, tree-sitter/tree-sitter) | `datasets/benign_real/BEN-WTS-001.web-tree-sitter.wasm` | `17382e1a69bd628107e8dfe37d31d57f7ba948e5f2da77e56a8aa010488dc5ae` | `python3 spike/real-benign/static_summary.py --module datasets/benign_real/BEN-WTS-001.web-tree-sitter.wasm --sample-id BEN-WTS-001 --output datasets/benign_real/BEN-WTS-001.static.json` |
| `BEN-ONIG-001` | local system package: /usr/lib/code-oss/resources/app/node_modules/vscode-oniguruma/release/onig.wasm (npm vscode-oniguruma@1.7.0, microsoft/vscode-oniguruma) | `datasets/benign_real/BEN-ONIG-001.onig.wasm` | `fd885c2d12e5951e59d761ebd4a006e06254b1491fd6f530c92b69fb4d8d77d9` | `python3 spike/real-benign/static_summary.py --module datasets/benign_real/BEN-ONIG-001.onig.wasm --sample-id BEN-ONIG-001 --output datasets/benign_real/BEN-ONIG-001.static.json` |
| `BEN-TSPY-001` | local system package: /usr/lib/code-oss/resources/app/node_modules/@vscode/tree-sitter-wasm/wasm/tree-sitter-python.wasm (npm @vscode/tree-sitter-wasm@0.1.4, Microsoft/vscode-tree-sitter-wasm) | `datasets/benign_real/BEN-TSPY-001.tree-sitter-python.wasm` | `4df477b5ccbddb0a2dfc151309ba564bab19f4310e8031f782b07e99ed0a8090` | `python3 spike/real-benign/static_summary.py --module datasets/benign_real/BEN-TSPY-001.tree-sitter-python.wasm --sample-id BEN-TSPY-001 --output datasets/benign_real/BEN-TSPY-001.static.json` |

Those three modules are static-only in the frozen evaluation. They were later traced by the sinkholed Emscripten-style host described in section A.8, but that separate spike did not change `datasets/features.csv` or the frozen baselines.

### A.7 Real suspicious sample acquisition and static-only reverse steps

The six real suspicious samples come from the pinned SWAMPED commit `04e2bcc03be443bf24dbcfd729d4f54da8133ac5`. The selection rule is the first three lexicographically named files in each of `experimental_data/Cryptojackers_43` and `experimental_data/Malware_31`. The files were stored locally with mode `0600`, hashed, validated, and summarized with static tools only during the extraction step.

| Sample | Pinned source path | Local module | SHA-256 | Static reverse command |
|---|---|---|---|---|
| `MAL-SWAMPED-CJ-001` | https://github.com/SKKU-SecLab/SWAMPED/blob/04e2bcc03be443bf24dbcfd729d4f54da8133ac5/experimental_data/Cryptojackers_43/046dc081.wasm | `datasets/suspicious_real/Cryptojackers_43_046dc081.wasm` | `046dc081076d9cea6831967619b862cc80fa8c2381346406ec639c899cda640f` | `python3 spike/real-benign/static_summary.py --module datasets/suspicious_real/Cryptojackers_43_046dc081.wasm --sample-id MAL-SWAMPED-CJ-001 --output datasets/suspicious_real/MAL-SWAMPED-CJ-001.static.json` |
| `MAL-SWAMPED-CJ-002` | https://github.com/SKKU-SecLab/SWAMPED/blob/04e2bcc03be443bf24dbcfd729d4f54da8133ac5/experimental_data/Cryptojackers_43/1040bab3.wasm | `datasets/suspicious_real/Cryptojackers_43_1040bab3.wasm` | `1040bab3e481385fa4194bc41110f40ae6880b797b653218cdcd2320c3250604` | `python3 spike/real-benign/static_summary.py --module datasets/suspicious_real/Cryptojackers_43_1040bab3.wasm --sample-id MAL-SWAMPED-CJ-002 --output datasets/suspicious_real/MAL-SWAMPED-CJ-002.static.json` |
| `MAL-SWAMPED-CJ-003` | https://github.com/SKKU-SecLab/SWAMPED/blob/04e2bcc03be443bf24dbcfd729d4f54da8133ac5/experimental_data/Cryptojackers_43/14bc804f.wasm | `datasets/suspicious_real/Cryptojackers_43_14bc804f.wasm` | `14bc804f3437d251dcfae6328e60d42fb21e7e1bc98795aa7b237efb67281c71` | `python3 spike/real-benign/static_summary.py --module datasets/suspicious_real/Cryptojackers_43_14bc804f.wasm --sample-id MAL-SWAMPED-CJ-003 --output datasets/suspicious_real/MAL-SWAMPED-CJ-003.static.json` |
| `MAL-SWAMPED-GM-001` | https://github.com/SKKU-SecLab/SWAMPED/blob/04e2bcc03be443bf24dbcfd729d4f54da8133ac5/experimental_data/Malware_31/00e3e6e8bd9f4d9ad0ff0569fc84687900ae09deabce0569a9aaf545ace06dd5.wasm | `datasets/suspicious_real/Malware_31_00e3e6e8bd9f4d9ad0ff0569fc84687900ae09deabce0569a9aaf545ace06dd5.wasm` | `0279ceb9f464fbc04f5122dd5b557ab0f17a5c422b3e6a30aec3934389c3b643` | `python3 spike/real-benign/static_summary.py --module datasets/suspicious_real/Malware_31_00e3e6e8bd9f4d9ad0ff0569fc84687900ae09deabce0569a9aaf545ace06dd5.wasm --sample-id MAL-SWAMPED-GM-001 --output datasets/suspicious_real/MAL-SWAMPED-GM-001.static.json` |
| `MAL-SWAMPED-GM-002` | https://github.com/SKKU-SecLab/SWAMPED/blob/04e2bcc03be443bf24dbcfd729d4f54da8133ac5/experimental_data/Malware_31/03d1b473fc9c87fc115fc21075019b488fe07140f3c603406bfb0af95c8ac4e6.wasm | `datasets/suspicious_real/Malware_31_03d1b473fc9c87fc115fc21075019b488fe07140f3c603406bfb0af95c8ac4e6.wasm` | `47d299593572faf8941351f3ef8e46bc18eb684f679d87f9194bb635dd8aabc0` | `python3 spike/real-benign/static_summary.py --module datasets/suspicious_real/Malware_31_03d1b473fc9c87fc115fc21075019b488fe07140f3c603406bfb0af95c8ac4e6.wasm --sample-id MAL-SWAMPED-GM-002 --output datasets/suspicious_real/MAL-SWAMPED-GM-002.static.json` |
| `MAL-SWAMPED-GM-003` | https://github.com/SKKU-SecLab/SWAMPED/blob/04e2bcc03be443bf24dbcfd729d4f54da8133ac5/experimental_data/Malware_31/0be1b3caa68a9fe6d1f218bf93e684fae2caca8e91b2d684650e2dd95afaf03a.wasm | `datasets/suspicious_real/Malware_31_0be1b3caa68a9fe6d1f218bf93e684fae2caca8e91b2d684650e2dd95afaf03a.wasm` | `fb15929fb454d62f2dbabb306d9b73b3b1fe4526e6b4a76a7a23519273c6c519` | `python3 spike/real-benign/static_summary.py --module datasets/suspicious_real/Malware_31_0be1b3caa68a9fe6d1f218bf93e684fae2caca8e91b2d684650e2dd95afaf03a.wasm --sample-id MAL-SWAMPED-GM-003 --output datasets/suspicious_real/MAL-SWAMPED-GM-003.static.json` |

The static capability profiles recorded from those binaries are:

| Sample | Behavior tag | Imports | Exports | Functions | Data segments | Notable static exports |
|---|---|---:|---:|---:|---:|---|
| `MAL-SWAMPED-CJ-001` | cryptojacking | 14 | 8 | 30 | 3 | _cryptonight_create, _cryptonight_hash_variant_0 |
| `MAL-SWAMPED-CJ-002` | cryptojacking | 24 | 24 | 62 | 10 | _processOneNonce, _work, _stop |
| `MAL-SWAMPED-CJ-003` | cryptojacking | 14 | 7 | 29 | 3 | _cryptonight_create, _cryptonight_hash_variant_0 |
| `MAL-SWAMPED-GM-001` | wasm_malware_unspecified | 23 | 19 | 49 | 8 | _mine |
| `MAL-SWAMPED-GM-002` | wasm_malware_unspecified | 23 | 23 | 61 | 9 | _cryptonight_create, _cryptonight_hash |
| `MAL-SWAMPED-GM-003` | wasm_malware_unspecified | 20 | 5 | 112 | 24 | _cryptonight_create, _cryptonight_hash |

All six declare `env` imports in an Emscripten-style browser runtime. None declares a WASI preview1 import. No dynamic run was attempted during dataset extraction. The labels come from the published source, with source labels retained separately in the manifest. No real command and control, mining pool, wallet, credential operation, persistence mechanism, or uncontrolled file or network access was enabled.

### A.8 Mocked dynamic traces for the real Emscripten-style modules

The driver builds a deterministic sample list from `datasets/features.csv` and invokes the same bounded host for each module:

```bash
cd spike/real-emscripten
./run_spike.sh
```

The expanded per-module commands are:

| Sample | Module | Direct trace command |
|---|---|---|
| `BEN-WTS-001` | `datasets/benign_real/BEN-WTS-001.web-tree-sitter.wasm` | `python3 host_harness.py --module ../../datasets/benign_real/BEN-WTS-001.web-tree-sitter.wasm --sample-id BEN-WTS-001 --trace traces/BEN-WTS-001.json --fuel 2000000 --timeout 3` |
| `BEN-ONIG-001` | `datasets/benign_real/BEN-ONIG-001.onig.wasm` | `python3 host_harness.py --module ../../datasets/benign_real/BEN-ONIG-001.onig.wasm --sample-id BEN-ONIG-001 --trace traces/BEN-ONIG-001.json --fuel 2000000 --timeout 3` |
| `BEN-TSPY-001` | `datasets/benign_real/BEN-TSPY-001.tree-sitter-python.wasm` | `python3 host_harness.py --module ../../datasets/benign_real/BEN-TSPY-001.tree-sitter-python.wasm --sample-id BEN-TSPY-001 --trace traces/BEN-TSPY-001.json --fuel 2000000 --timeout 3` |
| `MAL-SWAMPED-CJ-001` | `datasets/suspicious_real/Cryptojackers_43_046dc081.wasm` | `python3 host_harness.py --module ../../datasets/suspicious_real/Cryptojackers_43_046dc081.wasm --sample-id MAL-SWAMPED-CJ-001 --trace traces/MAL-SWAMPED-CJ-001.json --fuel 2000000 --timeout 3` |
| `MAL-SWAMPED-CJ-002` | `datasets/suspicious_real/Cryptojackers_43_1040bab3.wasm` | `python3 host_harness.py --module ../../datasets/suspicious_real/Cryptojackers_43_1040bab3.wasm --sample-id MAL-SWAMPED-CJ-002 --trace traces/MAL-SWAMPED-CJ-002.json --fuel 2000000 --timeout 3` |
| `MAL-SWAMPED-CJ-003` | `datasets/suspicious_real/Cryptojackers_43_14bc804f.wasm` | `python3 host_harness.py --module ../../datasets/suspicious_real/Cryptojackers_43_14bc804f.wasm --sample-id MAL-SWAMPED-CJ-003 --trace traces/MAL-SWAMPED-CJ-003.json --fuel 2000000 --timeout 3` |
| `MAL-SWAMPED-GM-001` | `datasets/suspicious_real/Malware_31_00e3e6e8bd9f4d9ad0ff0569fc84687900ae09deabce0569a9aaf545ace06dd5.wasm` | `python3 host_harness.py --module ../../datasets/suspicious_real/Malware_31_00e3e6e8bd9f4d9ad0ff0569fc84687900ae09deabce0569a9aaf545ace06dd5.wasm --sample-id MAL-SWAMPED-GM-001 --trace traces/MAL-SWAMPED-GM-001.json --fuel 2000000 --timeout 3` |
| `MAL-SWAMPED-GM-002` | `datasets/suspicious_real/Malware_31_03d1b473fc9c87fc115fc21075019b488fe07140f3c603406bfb0af95c8ac4e6.wasm` | `python3 host_harness.py --module ../../datasets/suspicious_real/Malware_31_03d1b473fc9c87fc115fc21075019b488fe07140f3c603406bfb0af95c8ac4e6.wasm --sample-id MAL-SWAMPED-GM-002 --trace traces/MAL-SWAMPED-GM-002.json --fuel 2000000 --timeout 3` |
| `MAL-SWAMPED-GM-003` | `datasets/suspicious_real/Malware_31_0be1b3caa68a9fe6d1f218bf93e684fae2caca8e91b2d684650e2dd95afaf03a.wasm` | `python3 host_harness.py --module ../../datasets/suspicious_real/Malware_31_0be1b3caa68a9fe6d1f218bf93e684fae2caca8e91b2d684650e2dd95afaf03a.wasm --sample-id MAL-SWAMPED-GM-003 --trace traces/MAL-SWAMPED-GM-003.json --fuel 2000000 --timeout 3` |

The derived summary is:

| Sample | Status | Fuel remaining | Calls reached | Boundary events | Categories |
|---|---|---:|---:|---:|---|
| `BEN-WTS-001` | ok | 1974679 | 8 | 0 | none observed |
| `BEN-ONIG-001` | ok | 1992869 | 7 | 2 | stdout_write 2 |
| `BEN-TSPY-001` | ok | 1569137 | 3 | 0 | none observed |
| `MAL-SWAMPED-CJ-001` | trap, fuel exhaustion | 0 | 1 | 8 | clock 2, compute 5, process_environment 1 |
| `MAL-SWAMPED-CJ-002` | trap, fuel exhaustion | 0 | 3 | 5 | compute 2, unknown 3 |
| `MAL-SWAMPED-CJ-003` | trap, fuel exhaustion | 0 | 1 | 8 | clock 2, compute 5, process_environment 1 |
| `MAL-SWAMPED-GM-001` | trap, fuel exhaustion | 0 | 4 | 3 | compute 1, unknown 2 |
| `MAL-SWAMPED-GM-002` | trap, fuel exhaustion | 0 | 5 | 11 | clock 2, compute 6, process_environment 1, unknown 2 |
| `MAL-SWAMPED-GM-003` | trap, fuel exhaustion | 0 | 4 | 6 | clock 2, compute 3, process_environment 1 |

The host-side category map is:

| Import or name pattern | Category |
|---|---|
| `abort`, `_abort`, `abortOnCannotGrowMemory`, `___assert_fail`, `_exit`, `__exit`, `exit` | process_control |
| `_ftime`, `_gmtime`, `emscripten_get_now`, `_emscripten_get_now`, `_emscripten_get_now_is_monotonic` | clock |
| `getTotalMemory`, `enlargeMemory`, memcpy-big helpers, `emscripten_resize_heap`, allocator and string helpers | compute |
| `___lock`, `___unlock` | unknown |
| `___syscall6` | descriptor_management |
| `___syscall20` | process_environment |
| `___syscall54` | descriptor_metadata |
| `___syscall140` | file_probe |
| `___syscall146`, `wasi_snapshot_preview1.fd_write` | stdout_write |
| `wasi_snapshot_preview1.fd_close` | descriptor_management |
| `wasi_snapshot_preview1.fd_seek` | file_probe |
| Other analyzed callbacks | unknown |

The return-value policy is conservative. Void imports return null. Abort-style imports record an event and raise a local mock abort. Memory helpers return pointer-like values without copying bytes. Allocators return `8192`. Numbered syscalls and WASI preview1 imports return `-1`. Other numeric results return `0`, and floating-point results return `0.0`.

Export probe selection uses `wasm-objdump -x` and `wasm-objdump -d` to build a static call graph, then selects up to four exports whose call graph reaches a non-abort import within 20 hops. Zero boundary events for `BEN-WTS-001` and `BEN-TSPY-001` mean the generic call plan did not reach their imports with valid arguments. They are not evidence that those modules lack boundary behavior. All six suspicious runs stop on fuel exhaustion in compute-heavy entry points, so their traces are partial executions. E1 B3 and B4 remain uncomputed because these traces are not class-comparable.

### A.9 Freeze dataset features and reproduce the baselines

The dataset-level feature table is rebuilt from the recorded static and dynamic artifacts with:

```bash
python3 datasets/build_features.py
```

The frozen evaluator is reproduced in a fresh checkout with:

```bash
python3 eval/extract_features.py
python3 eval/run_baselines.py
```

The first command reads only local files and executes no module. It writes `eval/extracted_features.json` and `eval/timing.json`. The second command fixes the seed, fold policy, feature sets, model, and threshold before writing `eval/baseline_results.json` and `eval/RESULTS.md`. Those outputs are frozen in this repository and were not rewritten while preparing this appendix. A rerun in a fresh checkout should reproduce the recorded metrics. Timing values are expected to vary because they are wall-clock measurements.

The frozen protocol is:

- Seed: 42.
- Splitter: `GroupKFold(n_splits=5, shuffle=True, random_state=42)` for every computed set.
- Grouping: `lineage_id`, with `sample_id` fallback.
- Threshold: 0.5.
- Model: `StandardScaler` followed by `LogisticRegression(C=1.0, class_weight=balanced, solver=liblinear, max_iter=2000)`.
- Hyperparameter search: none.

The recorded outputs are:

| Artifact | Meaning |
|---|---|
| `eval/extracted_features.json` | frozen B0 to B4 vectors for all 22 records |
| `eval/timing.json` | non-deterministic local extraction timing |
| `eval/baseline_results.json` | metrics, folds, predictions, coverage, and exclusions |
| `eval/RESULTS.md` | human-readable frozen report |

### A.10 Safety audit for the walkthrough

| Check | Status | Evidence |
|---|---|---|
| Live C2, real exfiltration, mining pool, wallet, persistence, credential theft | absent | synthetic mock imports and sinkholed callbacks only |
| Network during analysis runs | disabled | Docker `--network none` and no socket callbacks |
| Wall-clock bounds | present | 10 s lab, 10 s WASI spike, 3 s Emscripten spike |
| Fuel bounds | present | 200,000 lab, 10,000,000,000 WASI spike, 2,000,000 Emscripten spike |
| Call and argument bounds | present | at most 8 exported calls and at most 16 callback arguments in the Emscripten host |
| Payload capture from real suspicious memory | absent | Emscripten host records numeric arguments and categories only |
| Frozen baseline artifacts | unchanged by this appendix | only `paper/draft.md` and `README.md` were edited for this expansion |

The lab and WASI benign spike write controlled payload strings to local traces. The real Emscripten-style spike writes no payload bytes from WASM linear memory. All three trace classes are kept separate from the frozen baseline result tables.
