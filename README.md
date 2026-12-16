# WASM Malware Research: Action Plan

This folder tracks the first research-paper direction discussed with Dr. Haifa Ben Saber.

## Chosen direction

**Primary topic (motivating, to validate):** Detection of malicious behaviors hidden by WebAssembly encapsulation, through analysis of the capability boundary between a WASM module and its host environment.

**Why this angle is interesting:** WebAssembly encapsulates computation behind a compact binary format, a linear-memory model, and an explicit import/export interface. This encapsulation is useful for portability and performance, but it can also hide malicious logic from traditional web and malware analysis tools. The research focuses on how malicious modules abuse this encapsulation boundary (imports, exports, memory, WASI/host capabilities, and opaque control flow) to conceal behavior.

**Backup topics (more feasible / better scoped):**
1. Triage analysis of macOS Mach-O malware (most feasible for a first paper).
2. Configuration extraction from PE loaders (relevant but technically heavier: emulation, memory analysis, crypto routine identification).

## Dr. Haifa's feedback (summary)

- The three proposals are interesting, but feasibility and complexity differ.
- Mach-O malware triage is the most feasible for a first research work because the problem is well bounded and results can be evaluated with an automated analysis pipeline.
- PE loader config extraction is relevant but more complex (emulation, memory analysis, crypto routine identification).
- WASM malware analysis is interesting and potentially original, but harder to make concrete. It requires checking availability of tools, datasets, and scientific references, and the feasibility of analyzing obfuscation, encryption, and interactions with the host environment.
- Since WASM motivates me most, I should deepen it around a clear problem statement and verify feasibility.

## Working problem statement (to refine)

> **How can malicious behaviors encapsulated inside WebAssembly modules be detected by analyzing the module's capability boundary (imports, exports, memory access, host functions, and WASI calls), despite the opacity introduced by WASM encapsulation?**

Possible refined title:

> **Breaking the Capsule: Detecting Malicious Behavior at the WebAssembly Capability Boundary**

## Goal

Produce a short feasibility note that proves the WASM topic has:
- a clear scientific problem,
- a realistic methodology,
- available tools and data,
- measurable evaluation criteria,
- a contribution that balances technical feasibility, originality, and scientific relevance.

## What to do next

### 1) Define the problem statement and limits of existing work (literature review)

**Deliverable:** `notes/01-problem-and-literature.md`

- [ ] Write the core research question in one sentence.
  - Example direction: *How can malicious intent encapsulated in a WASM module be detected by modeling its exposed capabilities and boundary crossings, beyond static byte signatures?*
- [ ] Define scope (to keep it feasible):
  - Target: one primary runtime first (browser WASM or WASI/Node.js WASM).
  - Focus: encapsulation boundary and capability surface (imports, exports, memory, host/WASI calls, data passed across the boundary).
  - Out of scope (for v1): full support for every runtime, kernel-level sandbox escapes, large-scale production deployment.
- [ ] Define the threat model:
  - Malicious behaviors of interest (e.g., cryptomining, payload staging, credential/token exfiltration, fingerprinting, C2 communication, filesystem abuse in WASI).
  - What counts as malicious vs benign-but-sensitive (e.g., legitimate crypto, compression, networking).
- [ ] Explain WASM encapsulation as the defensive/offensive property:
  - What WASM hides: internal control flow, memory contents, compiled logic, obfuscated routines.
  - What WASM cannot fully hide: requested capabilities, imports/exports, host calls, resource usage patterns, memory interactions at the boundary.
- [ ] Build a small literature map (10-20 papers/resources max for the first pass):
  - WASM security model and sandbox/capability model.
  - WASM malware in the wild (cryptojacking, evasive payloads, obfuscation).
  - Static/dynamic analysis for WASM (binary analysis, tainting, instrumentation).
  - WASI capability abuse and host-boundary security.
  - Gaps/limits of existing approaches (signatures brittle, dynamic-only misses paths, little ground truth, environment dependence, weak handling of obfuscation/encapsulation).
- [ ] End with a gap statement: what existing work does not solve well, and why analyzing the encapsulation boundary is a useful angle.

**Questions to answer:**
- Which malicious behaviors remain visible at the WASM capability boundary even when internals are obfuscated?
- Which existing detectors fail because WASM encapsulates the payload?
- Is there prior work specifically on capability-boundary abuse in malicious WASM? If sparse, document that gap (it supports originality).

### 2) Methodology and analysis techniques

**Deliverable:** `notes/02-methodology.md`

- [ ] Choose an analysis strategy (prefer a hybrid, but start simple):
  - **Static:** parse WASM, extract imports/exports/functions, call graph, strings/constants, memory init data, suspicious instruction patterns, imported host/WASI capabilities.
  - **Dynamic:** run in a sandboxed instrumented runtime to log host/WASI calls, arguments, memory reads/writes, network/file/crypto usage.
  - **Hybrid (recommended):** static analysis identifies requested capabilities and suspicious structure; dynamic tracing confirms actual boundary behavior.
- [ ] Define the feature/model to detect "malicious behavior":
  - Capability-boundary features (API categories, call sequences, frequency, sensitive capability combinations, memory export usage).
  - Possible baselines: rule-based signatures, classical ML (Random Forest/SVM) on extracted features, simple graph/sequence model.
- [ ] Design the pipeline:
  1. Collect WASM sample (binary + host wrapper if available).
  2. Normalize/validate module (`wasm-tools validate/print`).
  3. Static extraction (imports/exports/call graph/strings/memory sections/capabilities).
  4. Dynamic execution in sandboxed instrumented environment (record boundary crossings).
  5. Feature extraction / labeling.
  6. Detection + report (why flagged, which capabilities/interactions were abused).
- [ ] Define what is realistic for v1:
  - v1: curated dataset + static+dynamic feature extraction + baseline classifier/rules.
  - v2: richer taint tracking, obfuscation robustness, larger corpus, cross-runtime comparison.

**Questions to answer:**
- Can we detect malicious behavior from boundary capabilities alone, or do we need internal WASM features too?
- How to sandbox execution safely (no real exfiltration, no real mining impact, no uncontrolled filesystem access)?

### 3) Tools available and adequacy

**Deliverable:** `notes/03-tools.md`

Build a tool matrix: `tool | purpose | works on WASM? | maturity | limitation | how we will use it`.

- [ ] WASM parsing/inspection:
  - `wasm-tools` (parse/validate/print/demangle/component model)
  - `wabt` (`wasm2wat`, `wasm-objdump`, `wasm-decompile`)
  - `binaryen` (`wasm-opt`, `wasm-dis`)
- [ ] Static analysis / reverse:
  - Ghidra WASM support (check current capability/limits)
  - radare2 / rizin (WASM support level)
  - custom Python/Rust scripts over WASM bytecode/WAT
  - Wasabi / Wastrumentation / Walrus (instrumentation frameworks, evaluate)
- [ ] Dynamic analysis / instrumentation:
  - Wasmtime/Wasmer/WasmEdge for controlled WASI execution
  - Node.js or browser harness with instrumented imports
  - API/WASI call tracing (proxy/wrapper around host functions)
  - Dockerized sandbox for reproducible runs
- [ ] Data/ML:
  - Python (pandas/scikit-learn) for baseline classification
  - YARA-like rules for string/API patterns (where applicable)
- [ ] Record a practical verdict per tool: `usable now / needs test / not suitable`.

**Questions to answer:**
- Which tools can reliably extract imports, exports, memory, and call information?
- Can we capture boundary crossings dynamically without modifying the malware sample?
- What is missing (this becomes a contribution opportunity: dataset, harness, or capability schema).

### 4) Benign and malicious datasets

**Deliverable:** `notes/04-datasets.md`

- [ ] Inventory accessible benign WASM samples:
  - real-world WASM modules (open-source projects, libraries, games, codecs, compilers)
  - benign WASI modules and browser modules (with provenance)
- [ ] Inventory malicious/suspicious WASM samples:
  - known cryptojacking WASM samples (public repos/research datasets where available)
  - security-vendor/blog-referenced samples (only from legitimate sources; respect terms)
  - synthetic/inert lab samples we generate ourselves (safe, labeled ground truth)
- [ ] Define dataset policy (important for malware work):
  - no live C2, no real exfiltration, no uncontrolled execution
  - store hashes, provenance, licenses/terms, collection date
  - keep samples in isolated storage; prefer inert/synthetic when possible
- [ ] Build an initial dataset table: `sample_id | source | type | label | runtime | behaviors | hash | notes`.
- [ ] Decide minimum viable dataset size for v1 (small but clean is better than large/noisy).

**Questions to answer:**
- Are there enough labeled malicious WASM samples for evaluation?
- If not, can we complement with synthetic malicious-like-but-inert samples? (must be stated transparently.)

### 5) Evaluation criteria

**Deliverable:** `notes/05-evaluation.md`

- [ ] Define ground truth and labeling rules.
- [ ] Define metrics:
  - Precision, Recall, F1-score
  - False Positive Rate (critical for benign WASM)
  - Confusion matrix
  - Analysis time per sample (static / dynamic / total)
  - Coverage (e.g., % samples analyzed successfully, % boundary events captured)
- [ ] Define baselines to compare against:
  - static-only
  - dynamic-only
  - hybrid (capability-boundary features)
  - simple signature/API-list baseline
- [ ] Define ablation/questions:
  - Do boundary/capability features improve detection over byte/static-only features?
  - Which capabilities or API combinations are most discriminative?
  - What is the FP cost on benign modules?
- [ ] Define success criteria for "feasible first paper":
  - reproducible pipeline
  - small but documented dataset
  - measurable improvement or clear empirical finding
  - honest limits section

## Proposed short note to send back to Dr. Haifa

Create `notes/feasibility-note.md` (1-2 pages max) with this structure:

1. **Title / problem statement**
2. **Context and limits of existing approaches** (5-8 key references)
3. **Proposed methodology** (pipeline diagram/steps)
4. **Tools and environment** (what is available now on Kali / easy to install)
5. **Dataset plan** (benign + malicious + synthetic, with legal/safety handling)
6. **Evaluation plan** (metrics + baselines)
7. **Expected contribution** (what would be new)
8. **Risks and fallback** (if WASM data/tools are insufficient, fallback to Mach-O triage or PE loader config extraction)
9. **4-week plan**

## Suggested 4-week plan

- **Week 1:** Literature map + finalize problem statement + confirm WASM scope (browser or WASI).
- **Week 2:** Tooling spike (`wasm-tools`/`wabt` + instrumented runtime) on 5 benign + 5 malicious/synthetic samples.
- **Week 3:** Build tiny labeled dataset + run static/dynamic extraction + baseline metrics.
- **Week 4:** Write feasibility note with results, limits, and go/no-go recommendation.

## Risks to watch (be explicit)

- Malicious WASM datasets are limited or poorly labeled.
- Obfuscation/encryption may hide static indicators (need dynamic confirmation).
- Behavior depends on host/runtime glue; missing host code reduces observability.
- Dynamic execution is risky unless sandboxed and network-sinked.
- "Interesting" is not enough: the contribution must be measurable.

## Immediate next actions (this week)

- [ ] Create `research/notes/` and the 5 note files listed above.
- [ ] Read 5-10 core papers/resources on WASM malware/security and summarize gaps.
- [ ] Run a tooling spike: pick one benign WASM and one test WASM, extract imports/exports/memory and log host/WASI calls.
- [ ] Draft the 1-page feasibility note for Dr. Haifa.
- [ ] Decide go/no-go: continue with WASM, or fallback to Mach-O triage.

## Working rule

When a finding is confirmed (tool behavior, dataset source, metric result, limitation), record it in the KB as well (`kb add ...`) so it is not lost.
