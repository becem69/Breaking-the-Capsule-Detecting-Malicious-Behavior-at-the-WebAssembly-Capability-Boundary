# Part 1: Problem Definition and Literature Review

## Title (working)

Breaking the Capsule: Detecting Malicious Behavior at the WebAssembly Capability Boundary

## Abstract

WebAssembly (WASM) is now a standard execution format for web and server-side applications because it is portable, compact, and close to native performance. Those same qualities make it attractive for abuse. A malicious actor can hide harmful logic inside a module whose internal control flow and memory state are hard to inspect, while exposing only the minimum interface needed to interact with the host. This paper argues that the capability boundary is a useful place to detect such behavior. Even when the computation inside a module is opaque, malicious effects still depend on imports, exports, memory, and host or WASI calls. Part 1 states the problem, fixes a feasible scope, defines the threat model, and reviews prior work on WASM malware detection and analysis. The literature shows strong progress on cryptojacking and adversarial robustness, but it leaves a gap: capability-boundary features have not been evaluated as a general detection surface across static declarations and dynamic host use.

## 1. Introduction

WebAssembly is designed as a sandboxed execution environment with a capability-based security model. A WASM module has no ambient access to the operating system, network, or browser APIs. Every external effect depends on functions and resources explicitly provided by the host environment. In browser deployments, those capabilities are exposed through JavaScript host functions and Web APIs. In standalone deployments, they are commonly exposed through the WebAssembly System Interface (WASI).

This design improves isolation, but it also changes the malware analysis problem. Traditional web malware analysis can often inspect JavaScript source code, browser API usage, or native binary behavior. A WASM module instead encapsulates computation in a low-level binary format with linear memory and structured control flow. Obfuscation, encryption, packing, or indirect control transfer can reduce the value of static signatures. The practical implication is that the boundary can still be observed even when the internals cannot be fully understood. The defensive question therefore has two parts: whether the module is internally suspicious, and whether the capabilities it requests and exercises at the host boundary reveal malicious intent.

This research addresses the following question:

> How can malicious behaviors encapsulated inside WebAssembly modules be detected by analyzing the module capability boundary, including imports, exports, memory access, host functions, and WASI calls, despite the opacity introduced by WASM encapsulation?

## 2. Problem Statement

The problem studied in this work is the detection of malicious behavior in WebAssembly modules when internal module logic is partially or fully opaque. The term "encapsulation" is used here in a security analysis sense: WASM packages executable logic behind a binary interface that separates internal computation from host-visible effects.

A detector that relies only on byte signatures, raw opcode patterns, or mining-specific heuristics may fail when the malicious module is repacked, obfuscated, or adapted to a different malicious goal. A detector that relies only on dynamic execution may miss behaviors that are not triggered during a run, and it may be difficult to deploy safely. The direction taken here is to treat the capability boundary as the first observable surface. This is a scope choice made for measurability; internal features may still contribute in later work. The boundary includes:

- imported host functions and WASI functions;
- exported functions and exported memory or tables;
- memory declarations, data segments, and memory sharing;
- sequences of host calls observed during execution;
- data and resource interactions that cross the module and host interface.

The central hypothesis is that malicious modules can hide how they compute. External effects still require requested and used capabilities through this boundary.

## 3. Scope

The scope of the first version is intentionally narrow so that the work remains feasible as a first research paper.

### 3.1 In scope

- One primary runtime target for the first prototype: WASI-first. Browser and Node.js support remains future work.
- Static extraction of the capability surface from WASM binaries.
- Dynamic tracing of boundary crossings in an instrumented sandbox.
- A hybrid analysis that combines static capability extraction with dynamic boundary observation.
- A small, curated, and documented dataset containing benign modules, known malicious or suspicious modules where available, and inert synthetic modules created for controlled evaluation.
- A baseline detector based on interpretable rules or classical machine learning over capability-boundary features.

These choices keep the first study testable within a short research cycle.

### 3.2 Out of scope

- Complete coverage of all WASM runtimes and host environments.
- Exploitation of WASM runtime vulnerabilities, sandbox escapes, or compiler bugs.
- Large-scale production deployment.
- Full deobfuscation of arbitrary WASM binaries.
- Real-world command and control infrastructure, real data exfiltration, or real cryptocurrency mining for profit.

### 3.3 Practical component in a research environment

A practical component can strengthen the paper if it is controlled and well documented. Its value lies in measuring detection coverage under controlled conditions. The appropriate artifact is an inert proof-of-concept WASM module that exercises selected malicious capability patterns inside an isolated environment.

A defensible practical component would satisfy the following conditions:

1. **Inert behavior:** the modules simulate suspicious capability use without causing harm. For example, a module may call a mocked network import that writes to a local sink, read a dummy canary file in a temporary directory, or perform a CPU-intensive loop for a bounded time under resource limits.
2. **Isolation:** execution runs under a non-privileged user, preferably in a container or a constrained runtime with no external network access, no sensitive preopened directories, and strict time or fuel limits.
3. **No real misuse:** no live command and control, no credential theft, no unauthorized data exfiltration, no persistence, and no mining connected to a real pool or wallet.
4. **Clear labeling:** synthetic modules are labeled as synthetic and are separated from real-world samples in the dataset.
5. **Reproducibility:** source code, build commands, hashes, runtime configuration, and observed traces are recorded.
6. **Research purpose:** the goal is to evaluate detection coverage and measurement quality.

This approach is consistent with the dataset plan in the project README, which allows synthetic inert lab samples with transparent labeling. It also addresses a practical limitation in WASM malware research: publicly available malicious samples are limited, often mining-focused, and not always well labeled.

## 4. Threat Model

### 4.1 Assets and actor

The defender is an analyst or automated detection system that receives a WASM binary and, when available, its host integration code. The attacker is a developer or distributor of a WASM module that attempts to perform a harmful action while avoiding detection.

### 4.2 Malicious behaviors considered

The first version considers the following behavior classes:

- **Cryptojacking:** unauthorized or concealed resource consumption for mining.
- **Payload staging:** decoding, unpacking, or reconstructing hidden data or code inside linear memory before use.
- **Data exfiltration:** sending sensitive data to an external endpoint through host-provided network capabilities.
- **Sensitive file or environment access:** reading files, environment variables, or configuration data that are not needed for the declared purpose of the module.
- **Host abuse through capability misuse:** using imported functions in combinations that are unusual for benign modules, such as network access combined with encoded memory transfer.

### 4.3 Benign but sensitive behaviors

Some benign modules legitimately use cryptography, compression, file access, clocks, randomness, or network interfaces. The detector must therefore distinguish malicious capability abuse from benign capability use. This is a core reason to use combinations, sequences, and context of boundary interactions rather than single API names alone.

### 4.4 Assumptions

- The analyst can inspect the WASM binary.
- The host runtime can be instrumented or emulated.
- The module may be obfuscated.
- The sample may be missing original host code.
- Dynamic analysis is performed in a controlled sandbox.

## 5. WebAssembly Encapsulation as an Analysis Problem

WASM encapsulation affects the defender and the attacker differently.

| Component | What encapsulation hides | What remains visible at the boundary |
|---|---|---|
| Code | Internal instruction patterns, control flow, and obfuscated routines | Imported functions, exported functions, function arity, and reachable call sites to imports |
| Memory | Runtime memory contents, decoded payloads, and temporary buffers | Memory imports and exports, memory limits, data segments, and pointer or length arguments passed to host calls |
| Capabilities | The semantic intent of internal computation | The declared capability surface, such as WASI file, network, clock, random, or environment functions |
| Execution | Internal branches not reached during one run | Observed host call sequences, argument categories, return values, and resource usage during traced execution |

This asymmetry motivates the capability-boundary view. The module may conceal the implementation of a malicious routine, but the routine still needs capabilities to affect the host environment. A miner needs compute cooperation and often scheduling or worker interaction. An exfiltration routine needs a channel to the host or network. A file-stealing routine needs file-system access. The implication for detection is straightforward: the boundary cannot reveal every malicious routine. It does constrain what any effective routine must do.

## 6. Related Work

This section summarizes the first pass of relevant work. The selection is deliberately narrow and identifies the main approaches and their limits.

### 6.1 Surveys and security background

Harnes and Morrison provide a systematization of WebAssembly analysis techniques, covering vulnerability analysis, cryptojacking detection, and smart contract security [1]. Their review distinguishes static, dynamic, and hybrid methods and observes that static methods are efficient but can struggle with complex binaries, while dynamic methods can provide better visibility at higher runtime cost. This survey is useful as a taxonomy and as evidence that hybrid analysis remains underused.

The official WebAssembly and WASI security model also establishes the capability-based assumption used in this work: modules interact with external resources only through explicit imports provided by the host [2][3]. This property is the basis for treating imports, exports, and host calls as a security-relevant boundary.

### 6.2 Cryptojacking and malicious WASM detection

Early work on malicious WASM focused mainly on cryptojacking.

Minesweeper detects browser-based cryptojacking by identifying cryptographic functions and related instruction patterns in WASM modules [4]. This approach is effective for mining workloads but is tied to the computational fingerprint of mining algorithms.

MinerRay proposes a semantics-aware static detector for cryptojacking that analyzes WASM and JavaScript behavior and checks whether mining is initiated without user consent [5]. Its cross-language analysis is relevant because it shows that malicious behavior may be distributed across the WASM module and its host wrapper. Its limitation is that the semantic model is mining-specific.

MINOS uses a lightweight convolutional neural network over binary representations of WASM modules to detect cryptojacking in real time [6]. It demonstrates strong performance for cryptojacking detection, but later work shows that byte-level classifiers can be sensitive to adversarial or semantics-preserving transformations.

SEISMIC monitors runtime instruction features and compares them with mining signatures [7]. RAPID uses dynamic performance and API features with machine learning [8]. Outguard uses runtime behavioral features such as workers, WebSockets, and hashing-related activity [9]. MineThrottle focuses on browser-side throttling and detection based on runtime signals [10]. CoinSpy uses neural-network classification over dynamic JavaScript and runtime behavior [11]. These systems show that dynamic evidence is useful, but most are specialized for cryptojacking and depend on browser-visible behavior.

WasmGuard addresses adversarial robustness in WASM malware detection and introduces the WasmMal-15K dataset [12]. The paper reports that a MINOS-like detector can degrade sharply under adversarial perturbation, while adversarially trained models improve robustness. This result is important for the present research because it shows that robustness must be evaluated, not assumed.

SWAMPED systematically evaluates the robustness of WASM malware detectors under semantics-preserving perturbations [13]. The framework generates many perturbed variants and shows that different detector families fail in different ways: byte and layout-sensitive models are affected by structural changes, profiling methods by frequency changes, and semantic methods by control-flow or dependency changes. This supports the need for detection features that are tied to required capabilities rather than fragile surface patterns.

### 6.3 Cross-language and boundary-aware analysis

JWBinder studies JavaScript and WebAssembly multilingual malware [14]. It reconstructs inter-language operations into a program dependency graph to improve static detection by existing antivirus engines. The reported result is a large improvement in detection rate on VirusTotal. This work is close to the present topic because it confirms that the JavaScript/WASM boundary is a useful place to recover malicious semantics. The difference is that JWBinder reconstructs multilingual behavior for antivirus analysis, whereas the present proposal focuses on capability-boundary features as a detection model for WASM modules.

### 6.4 WASI and anomaly detection

Recent work has also considered WASI calls as a signal for threat identification and anomaly detection in WebAssembly applications [15][16]. These studies are directly relevant because they treat host-call behavior as observable evidence. Their focus is narrower than the present plan: they evaluate WASI-call signals, while this study compares declared and observed capabilities under lineage-aware splits and benign-sensitive controls.

## 7. Limits of Existing Work

The reviewed literature suggests five main limitations.

1. **Cryptojacking bias.** Many detectors are designed around mining behavior, cryptographic kernels, or browser resource abuse. They do not directly generalize to other malicious behaviors such as exfiltration or file abuse.
2. **Fragility of surface features.** Byte-level and layout-sensitive models can be degraded by semantics-preserving transformations, as shown by adversarial evaluations and SWAMPED.
3. **Incomplete observability.** Static analysis can miss runtime-only behavior, while dynamic analysis can miss unexecuted paths and depends on the host environment.
4. **Limited boundary modeling.** Several systems use imports, API calls, or instruction features, but few evaluate the capability boundary as a unified model combining declared capabilities, exposed interfaces, and observed host interactions.
5. **Dataset constraints.** Public malicious WASM datasets are limited, skewed toward cryptojacking, or difficult to interpret without careful provenance and labeling.

## 8. Gap and Expected Contribution

The gap addressed by this work is the absence of a clear, reproducible evaluation of capability-boundary features for detecting malicious WASM behavior beyond mining-specific signatures. The expected contribution of the full study is:

- a capability-boundary feature model for WASM modules;
- a hybrid static and dynamic extraction pipeline;
- a small but documented dataset that includes benign, suspicious, and inert synthetic samples;
- an empirical comparison between boundary features and simple static or signature baselines;
- an analysis of false positives on benign but sensitive modules.

This project does not claim a complete solution to WASM malware detection. The strongest defensible outcome is a test of whether the boundary adds measurable signal under controlled conditions. The value of the work therefore rests on careful measurement and explicit limits.

## 9. Conclusion of Part 1

WASM encapsulation makes internal malicious logic harder to inspect, but it does not remove the need for a module to request and use host capabilities. This creates a practical detection opportunity. The literature shows active progress in cryptojacking detection, adversarial robustness, and boundary-aware analysis, but it also shows fragmentation across methods and limited generalization beyond mining. The next part of this research will define the methodology for extracting capability-boundary features and for testing them in a controlled and reproducible environment.

## References (first-pass working list)

[1] Harnes, H., and Morrison, D. "SoK: Analysis Techniques for WebAssembly." Future Internet, 2024. https://doi.org/10.3390/fi16030084

[2] WebAssembly Community Group. "WebAssembly Specification." https://webassembly.github.io/spec/

[3] Bytecode Alliance. "WASI Documentation." https://wasi.dev/

[4] Konoth, R. K., et al. "Minesweeper: An In-depth Look into Drive-by Cryptocurrency Mining and Its Defense." CCS, 2018. https://doi.org/10.1145/3243734.3243858

[5] Romano, A., Zheng, Y., and Wang, W. "MinerRay: Semantics-Aware Analysis for Ever-Evolving Cryptojacking Detection." ASE, 2020. https://doi.org/10.1145/3324884.3416580

[6] Naseem, F., Aris, A., Babun, L., Tekiner, E., and Uluagac, A. S. "MINOS: A Lightweight Real-Time Cryptojacking Detection System." NDSS, 2021. https://doi.org/10.14722/ndss.2021.24444

[7] Wang, W., et al. "SEISMIC: SEcure In-lined Script Monitors for Interrupting Cryptojacks." ESORICS, 2018. https://doi.org/10.1007/978-3-319-98989-1_7

[8] Rodriguez, J. D. P., and Posegga, J. "RAPID: Resource and API-Based Detection Against In-Browser Miners." ACSAC, 2018. https://doi.org/10.1145/3274694.3274735

[9] Kharraz, A., et al. "Outguard: Detecting In-Browser Covert Cryptocurrency Mining in the Wild." WWW, 2019. https://doi.org/10.1145/3308558.3313665

[10] Bian, W., et al. "MineThrottle: Defending against Wasm In-Browser Cryptojacking." WWW, 2020. https://doi.org/10.1145/3366423.3380085

[11] Kelton, C., et al. "Browser-Based Deep Behavioral Detection of Web Cryptomining with CoinSpy." MADWeb 2020, co-located with NDSS. https://doi.org/10.14722/madweb.2020.23002

[12] Sun, Y., et al. "WasmGuard: Enhancing Web Security through Robust Raw-Binary Detection of WebAssembly Malware." WWW, 2025. Paper: https://doi.org/10.1145/3696410.3714696 Dataset: https://github.com/Yuxia-Sun/WasmMal

[13] Kim, T., Oh, S., Lee, K., Wang, W., Kwon, Y., Hong, S., and Kim, H. "When Does Wasm Malware Detection Fail? A Systematic Analysis of Their Robustness to Evasion." ASE, 2025. https://doi.org/10.1109/ASE63991.2025.00243

[14] Xia, Y., et al. "Static Semantics Reconstruction for Enhancing JavaScript-WebAssembly Multilingual Malware Detection." ESORICS, 2023. https://arxiv.org/abs/2310.17304

[15] "Uso de Chamadas WASI para a Identificacao de Ameacas em Aplicacoes WebAssembly." SBSeg, 2023. https://sol.sbc.org.br/index.php/sbseg/article/view/27210

[16] "Uma Estrategia Dinamica para a Deteccao de Anomalias em Binarios WebAssembly." SBSeg, 2023. https://sol.sbc.org.br/index.php/sbseg/article/view/27221
