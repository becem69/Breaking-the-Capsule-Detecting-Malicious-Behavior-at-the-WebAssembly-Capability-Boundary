# Part 2: Methodology and Analysis Techniques

## Title (working)

Breaking the Capsule: Detecting Malicious Behavior at the WebAssembly Capability Boundary

## Abstract

This part turns the research question into a testable methodology. The design is hybrid: static analysis records the capabilities a module declares and structurally exposes, and dynamic analysis observes the capabilities it actually exercises in a sandbox. These views address complementary weaknesses. Static-only methods miss behavior that appears only at runtime; dynamic-only methods miss unexecuted paths and depend on a particular host. The methodology is intentionally modest: a small curated dataset, an instrumented sandbox, interpretable boundary features, and baselines that can show whether the boundary view adds value.

## 1. Research Design

The study follows a feasibility-oriented experimental design. The unit of analysis is a WebAssembly module, represented by its binary file and, where available, its host integration code. Each module is processed by a pipeline that produces static features, dynamic boundary traces, and a detection decision with an explanation.

The methodology is built around the following hypothesis:

> Capability-boundary features extracted from WASM modules and their sandboxed host interactions can detect malicious behavior more reliably and more interpretably than byte-level static features or host-only dynamic features.

The study compares several analysis configurations:

1. Signature or rule-based analysis using known suspicious imports, strings, and API lists.
2. Static byte or structure analysis using opcode and section statistics.
3. Static capability-boundary analysis using declared imports, exports, memory interfaces, and call structure.
4. Dynamic capability-boundary analysis using observed host or WASI call traces.
5. Hybrid analysis combining static and dynamic boundary features.

The comparison is designed to answer whether boundary features add detection value and whether the hybrid design improves reliability without excessive analysis cost. The boundary hypothesis is tested against simpler alternatives rather than in isolation, which keeps the claim falsifiable.

## 2. Analysis Strategy

### 2.1 Static analysis

Static analysis is applied to the WASM binary before execution. It extracts the declared and structural capability surface. The static stage should be deterministic and reproducible, with all extracted fields stored in a structured record.

The static extractor collects the following information:

- module format validation result;
- file size and section inventory;
- imported functions grouped by module name and function name;
- imported memories, tables, and globals;
- exported functions, memories, tables, and globals;
- function type signatures;
- direct call relationships where available;
- reachable call sites to imported host functions;
- memory declarations, limits, data segments, and memory growth attributes;
- custom sections;
- printable strings and constants;
- opcode histogram and section entropy for baseline comparison;
- presence of a start function.

The static stage produces both an interpretable capability summary and a machine-readable feature vector. Examples of interpretable summaries are "this module imports three WASI file functions," "this module exports linear memory," and "this module declares networking and clock capabilities."

### 2.2 Dynamic analysis

Dynamic analysis observes boundary crossings during controlled execution. The module is run against an instrumented host that implements only the imports required by the sample. Each call from the module into the host is logged. The dynamic stage records:

- imported or WASI function name;
- call timestamp and sequence position;
- sanitized argument categories;
- pointer and length arguments when relevant;
- return status;
- repeated calls and burst patterns;
- memory growth events;
- exported function invocation count;
- resource usage indicators such as runtime and fuel consumption;
- attempted network or file operations, always sinkholed or denied.

The dynamic host must not provide real harmful capabilities. Network calls are redirected to a local log sink. File capabilities are limited to an empty temporary directory or dummy canary files. Time and clock functions may be controlled to improve reproducibility.

### 2.3 Hybrid analysis

The hybrid design combines the declared capability surface with observed capability use. The static stage answers what the module can request. The dynamic stage answers what the module actually requests during the observed run.

Hybrid features include:

- declared but unused capabilities;
- used capabilities that were not obvious from strings or byte patterns;
- imported capabilities with abnormal call frequency;
- suspicious capability combinations;
- sequences of host calls across the boundary;
- memory exported statically and then used in host calls dynamically;
- mismatch between module purpose and requested capabilities.

This combination is expected to improve both detection and explanation. For example, a module that imports file and network capabilities may be harmless. A module that reads a canary file and then passes a derived buffer to a mocked network import is more suspicious. The hybrid view captures this relationship. This is the project's core analytical bet: relationships between capabilities are more informative than isolated API names.

## 3. Feature Model

The feature model is organized into five groups.

### 3.1 Declared capability features

These features come from the module import section.

Examples:

- number of imported functions;
- number of distinct imported host modules;
- presence of WASI file functions;
- presence of WASI socket or poll functions;
- presence of clock and randomness functions;
- presence of environment or argument functions;
- presence of process-like host imports;
- rarity of imported function names in the benign dataset.

### 3.2 Exposed interface features

These features come from the export and memory sections.

Examples:

- number of exported functions;
- exported memory present;
- exported table present;
- imported memory present;
- memory size and maximum size;
- start function present;
- ratio of exported functions to imported functions.

### 3.3 Structural static features

These features describe module structure without using host behavior.

Examples:

- file size;
- opcode histogram;
- section size distribution;
- number of functions;
- average function size;
- data segment count;
- custom section count;
- byte entropy.

These features are mainly used as a baseline. They are not treated as the main contribution because prior work has shown that byte-level and layout-sensitive features can be brittle.

### 3.4 Dynamic boundary features

These features come from the sandboxed trace.

Examples:

- number of host calls during execution;
- distinct host functions called;
- sequence of host calls;
- n-grams of host call names;
- call frequency per capability category;
- repeated calls in short intervals;
- presence of memory growth events;
- use of pointer and length argument patterns;
- number of exported function invocations;
- denied or sinkholed sensitive operations.

### 3.5 Capability combination features

These features are derived from combinations of static and dynamic observations.

Examples:

- file access followed by network-like host call;
- memory export combined with encoded buffer transfer;
- clock access combined with repeated compute loops;
- environment reading combined with data transformation;
- network capability declared but not used;
- network capability used without a plausible benign purpose.

The detector should treat any single feature as weak evidence. Combinations and sequences are stronger because malicious behavior usually requires multiple capabilities to work together.

## 4. Dataset Plan

### 4.1 Benign modules

Benign modules should be collected from reliable sources with provenance. Candidate sources include:

- open-source projects that publish WASM builds;
- codecs and compression libraries compiled to WASM;
- small games and demos;
- scientific or numeric computing modules;
- WASI command line tools;
- compiler and language runtime test modules.

Each benign module is recorded with source URL, collection date, license, hash, build instructions if available, and declared runtime.

### 4.2 Malicious and suspicious modules

Known malicious modules may be collected from public research datasets and published sources. The WasmMal-15K dataset and cryptojacking samples referenced in prior work are candidates. Their license and label quality must be checked before use.

A key limitation is that many available malicious samples are cryptojacking samples. To avoid a mining-only study, the dataset will include inert synthetic modules that represent other threat-model behaviors. This is a deliberate design choice: the synthetic set tests boundary coverage using known events.

### 4.3 Synthetic inert modules

Synthetic modules are created by the researcher for controlled experimentation. They are labeled as synthetic and are never treated as real-world malware.

The planned synthetic set includes:

- a benign baseline module;
- a file probe module that reads a dummy canary file in a temporary directory;
- an exfiltration simulation module that calls a mocked host import which writes to a local log sink;
- a miner-like compute module that performs a bounded loop under strict resource limits;
- a staging module that decodes a harmless payload in memory and passes it to a logged host call.

These modules are useful because they produce known ground truth and allow precise testing of whether the analysis pipeline observes the expected boundary events.

### 4.4 Dataset record format

Each sample should be stored with the following metadata:

- sample identifier;
- source;
- label;
- label confidence;
- runtime;
- behavior class;
- hash;
- collection date;
- license or source terms;
- synthetic or real-world flag;
- host wrapper availability;
- analysis notes.

## 5. Sandbox Design

Safe execution is a requirement of the research.

The dynamic environment should satisfy these constraints:

- run as a non-privileged user;
- use a temporary directory with no sensitive files;
- avoid preopening real user directories in WASI;
- deny or sinkhole all network activity;
- apply strict wall-clock timeout;
- apply runtime fuel or epoch limits where supported;
- restrict CPU and memory with container or process limits;
- log all host calls;
- preserve the sample as read-only;
- do not execute unknown samples outside the sandbox.

For WASI-first experiments, the runtime can be Wasmtime or Wasmer with a custom host layer. For browser or Node experiments, imports should be mocked and network APIs should be replaced with logging stubs.

## 6. Detection and Baselines

The detector will be evaluated at two levels.

### 6.1 Rule baseline

The rule baseline uses simple indicators such as suspicious imports, suspicious strings, and known mining-related patterns. This baseline represents common signature-style detection.

### 6.2 Machine learning baselines

The study will use interpretable classical models, such as:

- logistic regression;
- random forest;
- support vector machine;
- gradient boosting if needed.

The input feature sets are named to match the evaluation protocol:

- B1 static byte and structure features;
- B2 static capability features;
- B3 dynamic boundary features;
- B4 hybrid capability-boundary features.

The comparison between these feature sets is the main experiment.

### 6.3 Explainability

For every flagged sample, the system should produce a short explanation:

- which capabilities were requested;
- which capabilities were used;
- which combinations were suspicious;
- which host calls contributed most to the decision;
- whether the behavior was confirmed dynamically.

This explanation is important because capability-boundary detection is intended to be more interpretable than raw byte classification.

## 7. Experimental Procedure

The experiment proceeds as follows:

1. Register each sample and verify its hash.
2. Validate the module format.
3. Extract static features.
4. Run the module in the sandbox with the appropriate host harness.
5. Collect the dynamic trace.
6. Extract dynamic and hybrid features.
7. Apply rule and model baselines.
8. Store detection outputs and explanations.
9. Compute evaluation metrics.
10. Perform ablation analysis.

The same procedure is applied to benign, malicious, and synthetic samples.

## 8. Runtime Choice

The first practical implementation will begin with a WASI-first harness. Other runtimes remain outside version one.

WASI is the v1 target because:

- capabilities are explicit imports;
- execution can be controlled with a runtime;
- host calls are easier to instrument;
- file and clock capabilities can be restricted or mocked;
- the same sample can produce a reproducible trace.

A browser-focused study has richer real-world cryptojacking data, but it depends more heavily on host JavaScript and browser APIs. It may be added later as a second evaluation setting.

## 9. Practical Component

The practical component consists of developing inert proof-of-concept modules and a harness that records boundary crossings. The work stays within the boundary of inert proof-of-concept development. The modules simulate suspicious capability patterns safely so that the pipeline can be tested against known events.

The practical component supports the paper in three ways:

1. It validates that the extraction pipeline can observe the intended boundary events.
2. It provides controlled ground truth for behaviors that are rare in public datasets.
3. It allows a preliminary robustness test by changing static structure while preserving the same capability behavior.

All practical modules will be documented with source code, build commands, hashes, runtime configuration, expected behavior, and observed trace summary.

## 10. Limitations and Risks

Several limitations are expected:

- dynamic execution may not trigger all malicious paths;
- missing host code may reduce observability;
- synthetic modules may not fully represent real-world malware;
- real-world malicious WASM datasets may be skewed toward cryptojacking;
- sandbox artifacts may influence behavior;
- capability-based detection may create false positives for benign tools that require sensitive capabilities.

These limitations determine how far the final claims can reach. They will be reported explicitly and will guide the interpretation of results.

## 11. Expected Output of Part 2

The output of this methodology part is a reproducible plan that can be implemented as a pipeline:

- a static extractor;
- a sandboxed dynamic harness;
- a boundary-trace logger;
- a feature extraction module;
- baseline detectors;
- a sample metadata schema;
- an experiment protocol.

This pipeline provides the basis for the dataset and evaluation parts that follow.
