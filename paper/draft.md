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

Limits are fixed before execution. The Emscripten-style host uses 2,000,000 fuel units, a 3 second wall-clock cap through epoch interruption, at most 8 exported calls, at most 16 arguments per callback, and no memory growth beyond declared bounds. Runs use Docker with `--network none`, 512 MiB memory, and 1 CPU. Traces record numeric arguments and coarse categories only. Every event has a null payload field. No elapsed wall-clock value is stored in the trace. Appendix A records the full source listings, compilation commands, static reverse-engineering commands, host policies, and sandbox startup steps needed to reproduce every artifact.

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
