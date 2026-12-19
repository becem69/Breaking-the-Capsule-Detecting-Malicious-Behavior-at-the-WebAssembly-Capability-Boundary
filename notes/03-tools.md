# Part 3: Tools Available and Adequacy

## Title (working)

Breaking the Capsule: Detecting Malicious Behavior at the WebAssembly Capability Boundary

## Abstract

This part evaluates the tools required by the hybrid methodology in Part 2. It covers parsing and validation, static inspection, reverse engineering support, dynamic execution, boundary tracing, sandboxing, and data analysis. The practical finding is that the core toolchain is already available: WABT and Binaryen expose structural information, wasm-tools validates and prints modules, Wasmtime and Wasmer run WASI modules, WasmEdge provides a second runtime, and Python with scikit-learn supports baselines. The remaining work is integration. A reproducible harness must map host imports and WASI calls into a stable capability schema and record boundary crossings without altering the analyzed module. Building that harness is part of the practical contribution.

## 1. Purpose of This Part

The purpose of this part is to answer three practical questions:

1. Which tools can reliably extract imports, exports, memory information, and call information from WASM modules?
2. Can boundary crossings be captured dynamically without modifying the WASM sample?
3. What is missing, and can that missing piece become a research contribution?

The tool evaluation is based on the current environment, a Kali Linux rolling system verified on 17 December 2026. The tools were checked by command availability and version output. Practical verdicts are given as `usable now`, `needs test`, or `not suitable`. The aim is to choose tools that can be used now.

## 2. Installed and Verified Environment

### 2.1 Core WASM tools

| Tool | Version | Status | Location |
|---|---:|---|---|
| wasm-tools | 1.239.0 | installed | /usr/bin/wasm-tools |
| WABT wasm2wat | 1.0.42 | installed | /usr/bin/wasm2wat |
| WABT wasm-objdump | 1.0.42 | installed | /usr/bin/wasm-objdump |
| wasm-decompile | 1.0.41 | installed locally | /home/becem69/.local/bin/wasm-decompile |
| Binaryen wasm-opt | 133 | installed | /usr/bin/wasm-opt |
| Binaryen wasm-dis | 133 | installed | /usr/bin/wasm-dis |
| Binaryen wasm-as | 133 | installed | /usr/bin/wasm-as |
| Binaryen wasm2js | 133 | installed | /usr/bin/wasm2js |

WABT 1.0.42 removed `wasm-decompile` upstream. To keep the decompiler available, version 1.0.41 was installed locally. This is acceptable for research use, but the version difference must be recorded in the experiment log.

### 2.2 Runtimes and sandboxes

| Tool | Version | Status | Location |
|---|---:|---|---|
| Wasmtime | 48.0.11 | installed | /home/becem69/.wasmtime/bin/wasmtime |
| Wasmer | 7.6.0 | installed | /home/becem69/.wasmer/bin/wasmer |
| WasmEdge | 0.17.1 | installed | /usr/bin/wasmedge |
| Node.js | 26.13.1 | installed | /usr/bin/node |
| Docker | 28.5.2 | installed | /usr/bin/docker |

Wasmtime and Wasmer were installed under the user home directory. In a new shell, Wasmer can be loaded with:

```bash
source "$HOME/.wasmer/wasmer.sh"
```

Wasmtime can be added to the current path with:

```bash
export PATH="$HOME/.wasmtime/bin:$PATH"
```

For reproducibility, the final pipeline should record exact runtime paths and versions in each experiment result.

### 2.3 Reverse engineering and data tools

| Tool | Version or status | Purpose |
|---|---|---|
| Ghidra | installed | manual reverse engineering support |
| radare2 | installed | binary inspection and disassembly |
| rizin | 0.9.1 | binary inspection and disassembly |
| YARA | 4.5.8 | signature and pattern baseline |
| Python 3 | 3.14.10 | scripting and orchestration |
| pandas | 2.3.3 | dataset handling |
| scikit-learn | 1.9.1 | baseline classifiers |
| numpy | 2.4.6 | numerical operations |
| matplotlib | 3.10.9 | plotting and result inspection |

The installed Python environment is sufficient for the first set of baselines. It supports feature tables, classifier training, cross validation, metrics, and confusion matrix generation.

## 3. Tool Matrix

The following matrix evaluates each tool against the needs of the WASM capability-boundary study.

| Tool | Purpose | Works on WASM? | Maturity | Limitation | How we will use it | Verdict |
|---|---|---|---|---|---|---|
| wasm-tools | validate, print, parse, demangle, component support | Yes | Mature | Call-level semantics are limited compared with a custom analyzer | Validate modules and produce canonical WAT for static extraction | usable now |
| wasm2wat | convert binary WASM to WAT | Yes | Mature | WAT output is textual and must be parsed for features | Produce human readable modules and support static parsing | usable now |
| wasm-objdump | inspect sections, imports, exports, memory, code | Yes | Mature | Output format is not ideal as a machine learning feature source | Quick inspection and cross checking extracted fields | usable now |
| wasm-decompile 1.0.41 | produce C-like pseudo code | Yes | Experimental | Removed in WABT 1.0.42; output can be hard to trust for exact semantics | Manual investigation of suspicious samples, not primary features | needs test |
| wasm-interp | interpret WASM with WABT | Yes | Mature | Not suitable as the main instrumented boundary harness | Small sanity checks on benign modules | usable now |
| wasm-opt | optimize and transform WASM | Yes | Mature | Modifies sample structure; not appropriate for original evidence | Create copies for robustness and perturbation tests | usable now |
| wasm-dis | disassemble module to WAT | Yes | Mature | Similar role to wasm2wat | Secondary disassembly path | usable now |
| wasm-as | build WASM from WAT | Yes | Mature | Only builds from text, not a detector | Build inert synthetic proof-of-concept modules | usable now |
| wasm2js | translate WASM to JavaScript | Yes | Experimental | Translation changes execution context and may hide boundary behavior | Optional cross-check only | needs test |
| Wasmtime | run WASI modules with limits | Yes | Mature | CLI alone does not provide a rich host call trace | Primary WASI sandbox, using an instrumented host embedder | usable now |
| Wasmer | run WASI modules | Yes | Mature | Embedding API must be configured for call tracing | Secondary runtime for reproducibility checks | usable now |
| WasmEdge | run WASI modules | Yes | Mature | Different WASI behavior may affect comparability | Secondary runtime for cross-runtime checks | usable now |
| Node.js harness | run browser-style WASM with JS imports | Yes | Mature | Requires mocked browser APIs and careful sandboxing | Optional browser-side boundary tracing later | needs test |
| Docker | isolate execution | Indirectly | Mature | Not sufficient alone for sandbox security | Reproducible isolated execution with no network and resource limits | usable now |
| Ghidra | manual reverse engineering | Partial | Mature | WASM support may require plugins or may be limited | Manual inspection when static features need explanation | needs test |
| radare2 | disassembly and binary inspection | Partial | Mature | WASM support is not as complete as for native binaries | Secondary inspection only | needs test |
| rizin | disassembly and binary inspection | Partial | Mature | WASM support must be validated on target samples | Secondary inspection only | needs test |
| Custom Python scripts | parse WAT, JSON, and section data | Yes | Under development | Must handle WASM text variation and version changes | Main capability feature extractor | usable now |
| Custom Rust scripts | robust binary parsing through wasm-tools crates | Yes | Feasible | More implementation effort than Python | Later high performance extractor if needed | needs test |
| YARA | string and byte pattern rules | Partial | Mature | Brittle against obfuscation and encoding | Signature-only baseline | usable now as baseline |
| pandas and scikit-learn | feature tables and classification | Not WASM specific | Mature | Depends on feature quality | Train and evaluate baseline detectors | usable now |
| Wasabi | WASM instrumentation | Yes | Research tool | Not installed; build and API stability must be checked | Evaluate later for taint or instrumentation extensions | needs test |
| Wastrumentation | WASM instrumentation | Yes | Research tool | Not installed; may target older toolchains | Evaluate later for dynamic instrumentation | needs test |
| Walrus | Rust WASM analysis library | Yes | Active library | Requires custom Rust implementation | Evaluate later for robust binary analysis | needs test |

## 4. Evaluation by Analysis Stage

### 4.1 Parsing and validation

`wasm-tools validate` is the preferred first step because it gives a clear pass or fail result and reduces the chance of analyzing malformed modules. `wasm-tools print` and `wasm2wat` provide WAT representations that can be parsed into import, export, memory, function, and instruction features.

Recommended commands for the first prototype:

```bash
wasm-tools validate sample.wasm
wasm-tools print sample.wasm -o sample.wat
wasm2wat sample.wasm -o sample.wat
wasm-objdump -x sample.wasm
```

These tools reliably extract:

- import names and modules;
- export names and kinds;
- memory declarations and limits;
- data section presence;
- function and type sections;
- custom sections;
- instruction sequences in WAT form.

They are less reliable for semantic interpretation. For example, a function name or import name can be generic or stripped. Capability categories must be inferred through a custom schema.

### 4.2 Static reverse engineering

Ghidra, radare2, and rizin can help with manual inspection, but they should not be treated as the primary feature source. Their WASM support varies by version and plugin setup, and their output is not optimized for capability-boundary feature extraction.

The primary static analyzer should be a custom script built on stable textual or binary representations from `wasm-tools` and WABT. This keeps the feature source auditable and tied to versioned tool output. Python is sufficient for version one. Rust can be considered later if parsing volume becomes a problem.

### 4.3 Dynamic boundary tracing

The dynamic stage should use Wasmtime as the primary WASI runtime. The important point is that the host imports must be wrapped with logging functions. If a WASM module imports `wasi_snapshot_preview1.path_open`, the harness can provide a host function with the same signature that:

1. logs the call name;
2. records sanitized arguments;
3. applies the sandbox policy;
4. forwards or denies the call;
5. logs the return value.

This allows boundary crossings to be captured without changing the analyzed WASM file. The sample remains byte-for-byte unchanged. The harness changes only the host side of the interface.

For browser WASM, the same principle applies. Before module instantiation, the harness can wrap imported JavaScript functions such as `fetch`, `WebSocket`, `postMessage`, `Worker`, timers, or crypto APIs. The wrapper logs the call and then either forwards it to a mock implementation or denies it.

The default Wasmtime, Wasmer, and WasmEdge command line interfaces can run modules. They do not produce a complete trace on their own. A custom embedder or harness is needed to record structured boundary events. This is why the harness is the central implementation task for the practical part of the paper.

The Wasmtime embedder path was verified on a real benign WASI binary during the tooling spike in `spike/real-benign/`. A Python host defined mocked implementations for the eight WASI preview1 imports of the pinned WABT Dhrystone benchmark and recorded 26 boundary calls across five observed imports. The sample was not modified. The run required 10 billion fuel units and a synthetic 1-second clock step. The lab value of 200,000 fuel units is sufficient only for tiny synthetic modules and must not be reused for real binaries.

### 4.4 Sandboxing

Docker is available and useful for reproducibility. It should be configured with:

- no host network access;
- no privileged mode;
- read-only sample mount;
- temporary writable directory only where needed;
- CPU and memory limits;
- wall-clock timeout in the harness;
- non-root execution where possible.

Runtime-level limits should also be used. Wasmtime supports fuel and epoch based interruption, which can bound long running computation. The current lab harness enforces both fuel and a signal-based wall-clock timeout. WASI preopened directories should be empty or limited to a dummy test directory.

### 4.5 Data and machine learning

The installed Python stack is adequate for the first evaluation. A feature table can be built where each row is a module and columns represent static capability features, dynamic call features, hybrid features, and baseline structural features.

Recommended first classifiers:

- logistic regression as a simple interpretable baseline;
- random forest for nonlinear feature combinations;
- support vector machine as a comparison point.

YARA can be used only as a signature baseline. It should not be treated as the main detector because capability abuse is often contextual and semantic.

## 5. Proposed Capability Schema

A custom capability schema is needed to convert raw import names into research features. The schema should be versioned and documented.

| Category | Example indicators | Research meaning |
|---|---|---|
| file read | WASI path_open, fd_read, fd_prestat_get | accesses files or directory metadata |
| file write | WASI fd_write, path_create_directory | writes files or creates paths |
| network-like | socket imports, poll_oneoff, host network functions | communicates or prepares communication |
| process and environment | args_get, environ_get, host process APIs | reads execution context |
| clock | clock_time_get, Date.now equivalents | supports timing, throttling, or scheduling |
| randomness | random_get, crypto random APIs | supports keys, nonce generation, or evasion |
| memory boundary | exported memory, memory.grow, pointer and length arguments | exposes or transfers in-memory data |
| worker and concurrency | Worker, postMessage, shared memory | enables parallel or background activity |
| crypto-like host API | subtle crypto or hashing host functions | supports encoding, hashing, or mining |

This schema provides a common language for static and dynamic features. It is deliberately conservative: a capability category describes what a module can access. It does not explain why the module accesses it.

## 6. Answers to the README Questions

### 6.1 Which tools can reliably extract imports, exports, memory, and call information?

`wasm-objdump -x` and `wasm-tools print` reliably extract imports, exports, memory declarations, and section information. WAT output from `wasm2wat` supports function body and call instruction analysis. Direct calls can be extracted with good reliability. Indirect calls and opaque host interactions require deeper analysis and should be reported with lower confidence.

For the first prototype, the most reliable combination is:

- `wasm-tools validate` for validation;
- `wasm-tools print` for canonical WAT;
- `wasm-objdump -x` for section verification;
- custom Python parsing for feature extraction.

### 6.2 Can we capture boundary crossings dynamically without modifying the malware sample?

Yes, for the capabilities exposed through imports. The WASM binary does not need to be modified. The host must provide instrumented import implementations that log calls before forwarding or denying them.

For WASI, this means a Wasmtime or Wasmer embedder with wrapped WASI functions. For browser WASM, this means a JavaScript harness that wraps imported functions before instantiation.

There is one important limitation. If the sample relies on host code that is not available, the harness cannot know all semantic details of that host code. It can still record call names, arguments, sequences, and data lengths. Missing host code reduces semantic interpretation but does not remove the boundary trace.

### 6.3 What is missing?

The main missing items are:

1. a stable harness that records host and WASI boundary events in a structured format;
2. a versioned capability schema that maps imports to categories;
3. a small labeled dataset with benign, synthetic inert, and real suspicious samples;
4. a reproducibility layer that records tool versions, hashes, runtime limits, and traces;
5. an evaluation of whether boundary features outperform byte-level and signature baselines.

These gaps belong to the research contribution. The harness, schema, manifest, and reproducibility layer are practical artifacts that can be released with the paper and evaluated by other researchers.

## 7. Practical Verdict Summary

### Usable now

- wasm-tools
- WABT tools: wasm2wat, wasm-objdump, wasm-interp
- Binaryen tools: wasm-opt, wasm-dis, wasm-as, wasm2js
- wasm-decompile 1.0.41
- Wasmtime
- Wasmer
- WasmEdge
- Docker
- Python with pandas, numpy, scikit-learn, and matplotlib
- YARA
- radare2 and rizin for secondary inspection
- Ghidra for manual inspection

### Needs test

- Wasmtime embedder with wrapped WASI imports
- Wasmer embedder with wrapped host imports
- Node.js browser-style harness with mocked imports
- wasm-decompile output reliability
- Ghidra WASM loading on target samples
- radare2 and rizin WASM support on target samples
- Wasabi, Wastrumentation, and Walrus
- Rust based extraction pipeline

### Not suitable as primary tools

- YARA as the only detector
- raw runtime command line without an instrumented host
- byte-only static features as the main research contribution
- decompiler output as exact ground truth

## 8. Recommended Toolchain for Version One

The first prototype should use the following minimal toolchain:

1. `wasm-tools validate` for module validation.
2. `wasm-tools print` and `wasm2wat` for WAT generation.
3. `wasm-objdump -x` for section verification.
4. Custom Python static extractor for imports, exports, memory, and call features.
5. Wasmtime embedder with wrapped WASI imports for dynamic tracing.
6. Docker with no network access and strict resource limits.
7. Python and scikit-learn for baseline evaluation.
8. YARA as a simple signature baseline.

This toolchain is sufficient to run the first experiment on benign modules and inert synthetic proof-of-concept modules. It also supports later expansion to cross-runtime testing with WasmEdge and Wasmer.

## 9. Conclusion

The environment is adequate for the first experimental stage. The main remaining work is integration rather than software acquisition. The highest value implementation work is the boundary harness and the capability schema. These artifacts allow static and dynamic observations to be compared in a reproducible way. They also directly support the research claim that the WASM capability boundary is a measurable detection surface.
