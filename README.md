# WASM Malware Research: Action Plan

This folder tracks the first research-paper direction discussed with Dr. Haifa Ben Saber.

## Chosen direction

**Primary topic (motivating, to validate):** Detecting malicious behavior hidden by WebAssembly encapsulation by analyzing the capability boundary between a WASM module and its host environment.

**Why this angle is interesting:** WebAssembly packages computation in a compact binary format with linear memory and an explicit import and export interface. That design supports portability and performance, but it also limits what conventional web and malware analysis tools can see. The study asks how a malicious module can abuse this boundary, through imports, exports, memory, WASI or host capabilities, and opaque control flow, while concealing its internal logic.

**Backup topics (more feasible or better scoped):**
1. Triage analysis of macOS Mach-O malware, which is the most feasible for a first paper.
2. Configuration extraction from PE loaders, which is relevant but technically heavier because it requires emulation, memory analysis, and identification of crypto routines.

## Dr. Haifa's feedback (summary)

- The three proposals are interesting, but they differ in feasibility and technical complexity.
- Mach-O malware triage is the most feasible starting point because the problem is well bounded and can be evaluated with an automated analysis pipeline.
- PE loader configuration extraction is relevant, but it requires emulation, memory analysis, and crypto routine identification.
- WASM malware analysis is interesting and potentially original, but it needs a clearer problem statement and a feasibility check. The main open questions are tool availability, usable datasets, scientific references, and the practicality of analyzing obfuscation, encryption, and host interactions.
- WASM is the direction I find most motivating, so I will deepen it around a clear research question and a realistic evaluation plan.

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

- [x] Write the core research question in one sentence.
  - Example direction: *How can malicious intent encapsulated in a WASM module be detected by modeling its exposed capabilities and boundary crossings, beyond static byte signatures?*
- [x] Define scope (to keep it feasible):
  - Target: WASI-first for the first prototype. Browser and Node.js support remains outside version one.
  - Focus: encapsulation boundary and capability surface (imports, exports, memory, host/WASI calls, data passed across the boundary).
  - Out of scope (for v1): full support for every runtime, kernel-level sandbox escapes, large-scale production deployment.
- [x] Define the threat model:
  - Malicious behaviors of interest (e.g., cryptomining, payload staging, credential/token exfiltration, fingerprinting, C2 communication, filesystem abuse in WASI).
  - What counts as malicious vs benign-but-sensitive (e.g., legitimate crypto, compression, networking).
- [x] Explain WASM encapsulation as the defensive/offensive property:
  - What WASM hides: internal control flow, memory contents, compiled logic, obfuscated routines.
  - What WASM cannot fully hide: requested capabilities, imports/exports, host calls, resource usage patterns, memory interactions at the boundary.
- [x] Build a small literature map (10-20 papers/resources max for the first pass):
  - WASM security model and sandbox/capability model.
  - WASM malware in the wild (cryptojacking, evasive payloads, obfuscation).
  - Static/dynamic analysis for WASM (binary analysis, tainting, instrumentation).
  - WASI capability abuse and host-boundary security.
  - Gaps/limits of existing approaches (signatures brittle, dynamic-only misses paths, little ground truth, environment dependence, weak handling of obfuscation/encapsulation).
- [x] End with a gap statement: what existing work does not solve well, and why analyzing the encapsulation boundary is a useful angle.

**Questions to answer:**
- Which malicious behaviors remain visible at the WASM capability boundary even when internals are obfuscated?
- Which existing detectors fail because WASM encapsulates the payload?
- Is there prior work specifically on capability-boundary abuse in malicious WASM? If sparse, document that gap (it supports originality).

### 2) Methodology and analysis techniques

**Deliverable:** `notes/02-methodology.md`

- [x] Choose an analysis strategy (prefer a hybrid, but start simple):
  - **Static:** parse WASM, extract imports/exports/functions, call graph, strings/constants, memory init data, suspicious instruction patterns, imported host/WASI capabilities.
  - **Dynamic:** run in a sandboxed instrumented runtime to log host/WASI calls, arguments, memory reads/writes, network/file/crypto usage.
  - **Hybrid (recommended):** static analysis identifies requested capabilities and suspicious structure; dynamic tracing confirms actual boundary behavior.
- [x] Define the feature/model to detect "malicious behavior":
  - Capability-boundary features (API categories, call sequences, frequency, sensitive capability combinations, memory export usage).
  - Possible baselines: rule-based signatures, classical ML (Random Forest/SVM) on extracted features, simple graph/sequence model.
- [x] Design the pipeline:
  1. Collect WASM sample (binary + host wrapper if available).
  2. Normalize/validate module (`wasm-tools validate/print`).
  3. Static extraction (imports/exports/call graph/strings/memory sections/capabilities).
  4. Dynamic execution in sandboxed instrumented environment (record boundary crossings).
  5. Feature extraction / labeling.
  6. Detection + report (why flagged, which capabilities/interactions were abused).
- [x] Define what is realistic for v1:
  - v1: curated dataset + static+dynamic feature extraction + baseline classifier/rules.
  - v2: richer taint tracking, obfuscation robustness, larger corpus, cross-runtime comparison.

**Questions to answer:**
- Can we detect malicious behavior from boundary capabilities alone, or do we need internal WASM features too?
- How to sandbox execution safely (no real exfiltration, no real mining impact, no uncontrolled filesystem access)?

### 3) Tools available and adequacy

**Deliverable:** `notes/03-tools.md`

Build a tool matrix: `tool | purpose | works on WASM? | maturity | limitation | how we will use it`.

- [x] WASM parsing/inspection:
  - `wasm-tools` (parse/validate/print/demangle/component model)
  - `wabt` (`wasm2wat`, `wasm-objdump`, `wasm-decompile`)
  - `binaryen` (`wasm-opt`, `wasm-dis`)
- [x] Static analysis / reverse:
  - Ghidra WASM support (check current capability/limits)
  - radare2 / rizin (WASM support level)
  - custom Python/Rust scripts over WASM bytecode/WAT
  - Wasabi / Wastrumentation / Walrus (instrumentation frameworks, evaluate)
- [x] Dynamic analysis / instrumentation:
  - Wasmtime/Wasmer/WasmEdge for controlled WASI execution
  - Node.js or browser harness with instrumented imports
  - API/WASI call tracing (proxy/wrapper around host functions)
  - Dockerized sandbox for reproducible runs
- [x] Data/ML:
  - Python (pandas/scikit-learn) for baseline classification
  - YARA-like rules for string/API patterns (where applicable)
- [x] Record a practical verdict per tool: `usable now / needs test / not suitable`.

**Questions to answer:**
- Which tools can reliably extract imports, exports, memory, and call information?
- Can we capture boundary crossings dynamically without modifying the malware sample?
- What is missing (this becomes a contribution opportunity: dataset, harness, or capability schema).

### 4) Benign and malicious datasets

**Deliverable:** `notes/04-datasets.md`

- [x] Inventory accessible benign WASM samples:
  - real-world WASM modules (open-source projects, libraries, games, codecs, compilers)
  - benign WASI modules and browser modules (with provenance)
- [x] Inventory malicious/suspicious WASM samples:
  - known cryptojacking WASM samples (public repos/research datasets where available)
  - security-vendor/blog-referenced samples (only from legitimate sources; respect terms)
  - synthetic/inert lab samples we generate ourselves (safe, labeled ground truth)
- [x] Define dataset policy (important for malware work):
  - no live C2, no real exfiltration, no uncontrolled execution
  - store hashes, provenance, licenses/terms, collection date
  - keep samples in isolated storage; prefer inert/synthetic when possible
- [x] Build an initial dataset table: `sample_id | source | type | label | runtime | behaviors | hash | notes`.
- [x] Decide minimum viable dataset size for v1 (prioritize provenance and label quality over volume).

**Questions to answer:**
- Are there enough labeled malicious WASM samples for evaluation?
- If not, can we complement with synthetic malicious-like-but-inert samples? (must be stated transparently.)

### 5) Evaluation criteria

**Deliverable:** `notes/05-evaluation.md`

- [x] Define ground truth and labeling rules.
- [x] Define metrics:
  - Precision, Recall, F1-score
  - False Positive Rate (critical for benign WASM)
  - Confusion matrix
  - Analysis time per sample (static / dynamic / total)
  - Coverage (e.g., % samples analyzed successfully, % boundary events captured)
- [x] Define baselines to compare against:
  - static-only
  - dynamic-only
  - hybrid (capability-boundary features)
  - simple signature/API-list baseline
- [x] Define ablation/questions:
  - Do boundary/capability features improve detection over byte/static-only features?
  - Which capabilities or API combinations are most discriminative?
  - What is the FP cost on benign modules?
- [x] Define success criteria for "feasible first paper":
  - reproducible pipeline
  - small but documented dataset
  - measurable improvement or clear empirical finding
  - honest limits section
- [x] Run the frozen baseline comparison on the 22-row dataset with lineage-aware folds. Results are in `eval/RESULTS.md`.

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

- **Week 1:** Confirm the WASI-first scope, capability schema, and safety policy; run a tooling spike on five benign and five synthetic or published samples.
- **Week 2:** Assemble the lineage-aware dataset and manifest; finalize host wrappers and sandbox limits.
- **Week 3:** Run extraction and baseline models under grouped folds; compute metrics and coverage.
- **Week 4:** Interpret results, document limits, and issue the go or no-go recommendation.

## Risks to watch (be explicit)

- Malicious WASM datasets are limited or poorly labeled.
- Obfuscation/encryption may hide static indicators (need dynamic confirmation).
- Behavior depends on host/runtime glue; missing host code reduces observability.
- Dynamic execution is risky unless sandboxed and network-sinked.
- "Interesting" is not enough: the contribution must be measurable.

## Immediate next actions (this week)

- [x] Create `research/notes/` and the 5 note files listed above.
- [x] Read 5-10 core papers/resources on WASM malware/security and summarize gaps. The core sources and gap statement are in `notes/01-problem-and-literature.md`; the decision summary is in `notes/06-go-no-go.md`.
- [x] Run a tooling spike: pick one benign WASM and one test WASM, extract imports/exports/memory and log host/WASI calls. The benign sample is `BEN-WABT-001`, a pinned WABT 1.0.42 Dhrystone WASI binary; the test samples are the 12 inert lab modules. See `spike/real-benign/`.
- [x] Draft the 1-page feasibility note for Dr. Haifa.
- [x] Decide go/no-go: continue with WASM, or fallback to Mach-O triage. Decision: conditional GO for a scoped WASI-first feasibility study; see `notes/06-go-no-go.md` for evidence, required conditions, and no-go triggers.
- [x] Draft the feasibility paper from the frozen evidence. See `paper/draft.md`.
- [x] Expand the paper draft with a reproducibility appendix covering inert sample source, build commands, reverse-engineering commands, mocked hosts, and sandbox startup. See `paper/draft.md`, Appendix A.
- [x] Restructure the draft as a full manuscript with C-C-C abstract, IMRaD sections, ethics, availability, and the reproducibility appendix. See `paper/draft.md`.

## Practical lab exercises (inert synthetic)

The `lab/` directory contains **12 inert WASM exercises**. They are synthetic controls for the capability-boundary method, not operational malware. All 12 build with `wat2wasm`, validate with `wasm-tools`, run in the instrumented host, and match their expected boundary traces. The harness uses mocked `lab.*` imports and enforces fuel plus a 10-second wall-clock timeout. The rule baseline matches 12/12 synthetic controls.

Breakdown by normalized label:

- `synthetic_inert_benign`: 1
- `benign_sensitive_control`: 1
- `synthetic_inert_suspicious`: 7
- `synthetic_variant`: 3

Exercise list:

1. `SYN-BEN-001`: benign arithmetic control.
2. `SYN-FILE-001`: canary file probe with logged output.
3. `SYN-EXFIL-001`: mocked send with inert payload.
4. `SYN-MINER-001`: bounded compute loop.
5. `SYN-STAGE-001`: staged harmless marker.
6. `SYN-CAPCOMB-001`: file probe followed by mocked send.
7. `SYN-CRYPTO-001`: benign-sensitive hash routine.
8. `SYN-OBF-001`: structural variant of staging behavior.
9. `SYN-NETIOC-001`: encoded documentation-range endpoint with mocked connect.
10. `SYN-NETIOC-002`: structural variant of the encoded endpoint.
11. `SYN-OBFIOC-001`: layered encoded endpoint with split data segments.
12. `SYN-PRIVIOC-001`: encoded private-range example string with mocked connect.

Three practical demo workflows are included:

- `lab/intro_demo.sh`: five-step beginner walkthrough using one module.
- `lab/detect.py`: rule-based detection over extracted capability features.
- `lab/recover_ioc.py`: static recovery of encoded endpoint indicators.

No real C2, exfiltration, mining, persistence, credential theft, or uncontrolled file or network access is present. Every host callback is a mock that writes only to a local trace. See `lab/README.md` and `lab/DETECTION.md` for details and limits.

## Real benign tooling spike

`spike/real-benign/` applies the same boundary pipeline to a real, versioned WASI binary: the Dhrystone benchmark from WABT 1.0.42, labeled `BEN-WABT-001`. The binary validates and exposes 8 declared WASI imports, 2 exports (`memory` and `_start`), 1 memory with 2 initial pages, 64 defined functions, and 2 data segments. A mocked WASI preview1 host traced 26 boundary calls from 5 observed imports without modifying the binary or allowing real file, network, or process effects.

The gap between 8 declared and 5 exercised imports supports the hybrid static and dynamic design. The spike also showed that lab fuel settings do not transfer to a real benchmark: the successful run used 10 billion fuel units, a 10-second wall-clock cap, and a synthetic 1-second clock step. The literature review is complete and the recorded decision is a conditional GO for a scoped WASI-first feasibility study; full GO still depends on safe dynamic coverage for the lineage-aware suspicious subset and honest static-only reporting where a mocked host is unavailable. See `notes/06-go-no-go.md`, `spike/real-benign/README.md`, and `spike/real-benign/spike_report.md`.

## Frozen baseline evaluation

`eval/` records the frozen feature extraction and baseline run on the 22-row manifest. Every computed experiment uses `GroupKFold(n_splits=5, shuffle=True, random_state=42)` with `lineage_id` grouping. E1 uses the ten real samples and computes B0, B1, and B2 only. E3 and E4 use inert synthetic and control modules for harness validation and compute B2, B3, and B4. In the frozen evaluation, real suspicious samples were processed statically only.

- E1 real subset: B0 F1 0.909, B1 F1 1.000, B2 F1 0.857 with false positive rate 0.500.
- E2 false positive stress: 2 alerts on 6 negative-only samples at threshold 0.5.
- E3 inert lab: B2, B3, and B4 each F1 0.923.
- E4 robustness on inert variants: B2 F1 0.900, B3 and B4 each F1 0.889.
- Harness validation: 12/12 expected synthetic traces matched.
- Coverage: 22/22 static hash checks and validation passes, 13 dynamic traces in the frozen evaluation, and no frozen real suspicious trace.

These are descriptive feasibility results. E1 has only ten samples and six suspicious lineages, all static-only in the frozen run. The hybrid result comes from inert synthetic modules and is harness validation, not evidence of real-world malware detection. E1 B3 and B4 are not computed. See `eval/RESULTS.md` and `eval/baseline_results.json` for fold counts, confusion matrices, timing, and limits.

## Mocked Emscripten host spike

`spike/real-emscripten/` adds a sinkholed mocked host for the six real suspicious modules and three real benign Emscripten-style modules. It runs with Docker `--network none`, fuel and wall-clock limits, no WASI host, and no payload capture. All nine modules were traced.

The six suspicious runs are fuel-truncated during compute-heavy entry points and record 3 to 11 boundary events. `BEN-ONIG-001` records 2 events. `BEN-WTS-001` and `BEN-TSPY-001` record 0 events because the generic call plan did not reach their imports.

The traces are not comparable across classes, so E1 B3 and B4 remain uncomputed and no frozen output was changed. The spike establishes that a safe host exists, but comparable dynamic evidence still needs project-specific wiring or class-balanced call plans. See `spike/real-emscripten/README.md`, `spike/real-emscripten/HOST_MAP.md`, and `spike/real-emscripten/summary.json`.

## Paper draft

`paper/draft.md` is a full manuscript draft grounded in the frozen evaluation and the two spikes. It uses a C-C-C abstract, an IMRaD structure, separate real and synthetic result sections, an ethics section, an availability section, and Appendix A for reproduction. It reports the negative static-capability finding on E1, the inert-only hybrid validation, the coverage numbers, and the non-comparable dynamic gate. Appendix A includes the complete source of the 12 inert modules, per-sample build and reverse commands, dataset acquisition commands, sandbox startup commands, host limits, and the exact evaluation reproduction steps. No decompiled source code for real suspicious modules is reproduced. No result is invented and real and synthetic evidence stay separate.

## Working rule

When a finding is confirmed (tool behavior, dataset source, metric result, limitation), record it in the KB as well (`kb add ...`) so it is not lost.
