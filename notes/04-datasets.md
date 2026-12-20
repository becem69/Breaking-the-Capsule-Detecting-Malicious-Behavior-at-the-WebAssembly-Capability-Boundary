# Part 4: Benign and Malicious Datasets

## Title (working)

Breaking the Capsule: Detecting Malicious Behavior at the WebAssembly Capability Boundary

## Abstract

This part defines the dataset plan for the WebAssembly capability-boundary study. The central constraint is that public malicious WASM samples are scarce and strongly skewed toward cryptojacking. WasmMal-15K contains 7,512 benign and 7,512 malicious files, but the malicious class comes from 62 original samples plus 7,450 functionality-preserving variants. SWAMPED uses only 74 unique malicious binaries. Raw file counts therefore overstate the available diversity. The evaluation must group samples by lineage, label synthetic modules transparently, and prefer a compact, well-documented corpus to a large noisy one. This part inventories benign sources, malicious and suspicious sources, and locally generated inert proof-of-concept modules. It also defines the safety policy, metadata schema, initial dataset table, and minimum viable size for version one.

## 1. Purpose of This Part

The dataset plan must support the research question without overstating the evidence. The study uses a controlled corpus that can answer three questions:

1. Do capability-boundary features separate benign modules from malicious or suspicious modules?
2. Do those features reduce false positives on benign-but-sensitive modules?
3. Can the pipeline observe known boundary events in inert proof-of-concept modules with high confidence?

The dataset functions as an instrument for testing the hypothesis. Its value comes from provenance and honest labels, which matter more here than raw volume.

## 2. Dataset Principles

The dataset will follow these principles:

1. **Provenance first.** Every sample must have a source, collection date, license or terms, and hash.
2. **Lineage aware.** Mutated variants must be linked to their original sample. Training and test splits must not put variants of the same original in both sets.
3. **Label transparency.** Labels must state whether the sample is real-world, research-referenced, or synthetic inert.
4. **Behavior labels.** Each malicious sample should carry behavior tags such as cryptojacking, payload staging, exfiltration-like, or file abuse.
5. **Safety by default.** No live command and control, no real exfiltration, no real credential theft, no real mining pool or wallet, and no uncontrolled execution.
6. **Reproducibility.** Store tool versions, build commands, runtime configuration, and trace summaries with each sample record.
7. **Bounded scope.** Version one will use a curated corpus of manageable size.

These principles constrain the study in useful ways: they make the evidence auditable and prevent synthetic volume from being mistaken for real-world diversity.

## 3. Benign Dataset Inventory

### 3.1 WasmBench

WasmBench is the primary benign source. It contains more than 8,000 real-world WebAssembly binaries collected from websites, GitHub, NPM, browser extensions, and other sources. The filtered release contains 8,461 unique binaries with metadata. The dataset is associated with the WWW 2021 empirical study of real-world WebAssembly binaries [1][2]. The repository's own crawling and analysis programs are MIT licensed, but the authors state that they do not assume ownership or copyright of the collected binaries and redistribute them only for research purposes. Per-sample terms must therefore be checked before use.

Use in this research:

- select a diverse subset of valid modules;
- include modules with different use cases such as codecs, games, libraries, compilers, and web applications;
- include modules with imported APIs that are benign but sensitive, such as clock, random, crypto, or file-related functions;
- use the metadata to record source and collection provenance.

WasmBench is important because it documents that 21 percent of real-world binaries import potentially dangerous host APIs. This supports the need to distinguish malicious capability use from benign capability use. A detector that flags every clock or file import would be unusable in practice.

### 3.2 Open-source WASM builds

A second benign pool can be built from open-source projects that publish WASM artifacts or can be compiled to WASM. Candidate categories include:

- compression libraries;
- media codecs;
- small games;
- numeric and scientific libraries;
- command line utilities compiled to WASI;
- language runtime and compiler test modules.

Each module must have a clear source URL, license, build command, and hash. If the binary is downloaded from a release, the release page must be recorded.

One such sample has already been pinned for the tooling spike. `BEN-WABT-001` is the Dhrystone benchmark WASM from WebAssembly/wabt 1.0.42, downloaded from the pinned tag, recorded in `spike/real-benign/manifest.csv`, and traced with a mocked WASI host. The result is a small but concrete benign real-world anchor for the pipeline.

### 3.3 Locally built benign controls

Locally built benign modules are useful because they provide clean ground truth and controlled capability sets. They can be written in WAT and compiled with `wat2wasm` or `wasm-as`, or compiled from source where a suitable toolchain is available.

Planned benign controls:

| sample_id | purpose | expected capability profile |
|---|---|---|
| SYN-BEN-001 | arithmetic and string processing | no host imports |
| SYN-CRYPTO-001 | legitimate hash computation | function-level crypto pattern, no exfiltration-like host call |
| BEN-CTRL-003 | compression-like routine | high memory use, no sensitive host imports |
| BEN-CTRL-004 | benign clock usage | clock import only |
| BEN-CTRL-005 | benign temp file read | file import limited to allowed temp directory |
| BEN-CTRL-006 | benign mocked network call | network-like host import with harmless payload |

These controls are essential for false positive analysis. A detector that flags every module with crypto or file imports is not useful.

## 4. Malicious and Suspicious Dataset Inventory

### 4.1 WasmMal-15K

WasmMal-15K is a public dataset released with WasmGuard at WWW 2025 [3][4]. It contains 7,512 benign and 7,512 malicious WASM files and is released under the Apache-2.0 license.

Important construction details:

- 8,631 WASM binaries were initially collected from a GitHub repository;
- after filtering duplicates and non-compliant files, VirusTotal labeling produced 7,512 benign and 62 malicious samples;
- 7,450 functionality-preserving variants of the 62 malicious samples were generated with `wasm-mutate`;
- the final malicious class therefore contains 7,512 files but only 62 original malicious lineages.

This distinction is critical. WasmMal-15K is useful for training and robustness experiments, but the 7,512 malicious files must not be treated as 7,512 independent malware samples. Lineage grouping is required for any honest split. For this research, malicious samples selected from WasmMal-15K must be grouped by original lineage, and train and test splits must be made at the lineage level.

Use in this research:

- static capability extraction on a small balanced subset;
- comparison of boundary features against byte-level baselines;
- robustness experiments using lineage-aware splits;
- provenance record with citation to WasmGuard and the dataset repository.

### 4.2 SWAMPED malicious samples

SWAMPED uses 74 unique malicious WASM binaries [5]. They consist of:

- 43 Wasm-Cryptojacker samples from prior work;
- 31 WasmBench-Malware samples extracted from WasmGuard's evaluation set by matching hashes to original sources.

These samples are small in number but valuable because they are real-world malicious binaries with prior use in peer-reviewed evaluation. They are suitable for a malicious evaluation subset and for testing whether capability signals survive semantics-preserving perturbation.

Use in this research:

- real malicious static extraction;
- sandboxed dynamic tracing where host requirements are available;
- comparison of original and perturbed variants;
- documentation of behavior class as cryptojacking or general WASM malware where known.

### 4.3 MINOS-era collections

The MINOS study reports a training dataset of 150 malicious and 150 benign WASM binaries collected from sources including SEISMIC, MineSweeper, Musch et al., VirusTotal, VirusShare, NoCoin, and MadeWithWasm [6]. Some of these sources may not permit redistribution. They are useful as provenance references and as a guide to earlier collection methods, but they should not be treated as a directly available dataset unless terms are confirmed.

Use in this research:

- literature grounding;
- identifying known cryptojacking sample families;
- checking lineage overlap with other datasets.

### 4.4 WASI anomaly dataset

A 2026 SN Computer Science study reports a compiled dataset with 18 categories of attack samples, 377 anomaly samples, and 263 normality samples [7]. The data is published at the `h31nr1ch/wasm-binary-database` repository. The study extracts WASI calls using the Wasmtime runtime and categorizes calls by functionality and risk.

This dataset is directly relevant to the capability-boundary approach, especially the WASI subset of the work. It should be inspected for:

- sample format;
- license and terms;
- label detail;
- runtime assumptions;
- overlap with locally generated WASI proof-of-concept modules.

Use in this research:

- WASI capability-category validation;
- comparison with locally generated inert WASI samples;
- evaluation of whether our schema agrees with published WASI call categories.

### 4.5 Security vendor and blog references

Security blogs and vendor reports may reference WASM samples, especially cryptojacking modules. These sources can be used only when the source is legitimate and terms permit analysis. For each such sample, record the exact URL, author, publication date, license or statement, collection date, and hash.

Vendor samples should not be used if they require unauthorized access, bypass terms, or contain active infrastructure that would be contacted during execution. All dynamic runs must use mocked or sinkholed capabilities.

## 5. Synthetic Inert Dataset

### 5.1 Purpose

Synthetic inert modules are needed for three reasons:

1. Public malicious WASM datasets are limited and mining-heavy.
2. Real samples often lack host glue code, which reduces dynamic observability.
3. Controlled modules provide exact ground truth for boundary events.

Synthetic samples must be labeled as synthetic. They cannot support claims about real-world prevalence. A synthetic module can validate harness coverage without providing evidence about real-world frequency.

### 5.2 Planned synthetic sample set

| sample_id | type | behavior_class | behavior modeled | safety mechanism |
|---|---|---|---|---|
| SYN-BEN-001 | benign synthetic | benign | arithmetic and string processing | no host imports |
| SYN-FILE-001 | suspicious synthetic | file probe | reads a dummy canary file | empty or dummy temp directory only |
| SYN-EXFIL-001 | suspicious synthetic | exfiltration-like | calls mocked `send(ptr,len)` | writes payload to local trace log only |
| SYN-MINER-001 | suspicious synthetic | miner-like | bounded CPU loop | fuel limit and wall-clock timeout |
| SYN-STAGE-001 | suspicious synthetic | payload staging | XOR decode in linear memory | harmless marker passed to logging import |
| SYN-CAPCOMB-001 | suspicious synthetic | capability combination | dummy file read then mocked send | no network and no real files |
| SYN-CRYPTO-001 | benign-sensitive synthetic | benign | legitimate hash routine | no external transfer |
| SYN-OBF-001 | suspicious synthetic variant | lineage variant | same behavior as SYN-STAGE-001 with structural changes | generated from inert source only |
| SYN-NETIOC-001 | suspicious synthetic | encoded endpoint | documentation-only IP string encoded with XOR, passed to mocked connect | no socket; mock writes to local trace |
| SYN-NETIOC-002 | suspicious synthetic variant | encoded endpoint variant | structural variant with a different XOR key | no socket; same lineage as SYN-NETIOC-001 |
| SYN-OBFIOC-001 | suspicious synthetic variant | layered encoded endpoint | split data segments, reversed bytes, and a second XOR layer | no socket; mock writes to local trace |
| SYN-PRIVIOC-001 | suspicious synthetic | private-range string | RFC 1918 example string encoded and passed to mocked connect | no socket; not a usable host endpoint |

The `behavior_class` column is descriptive and is not the frozen evaluation label. Evaluation labels are assigned in the manifest using the Part 5 vocabulary.

Each synthetic module will include:

- source file, usually WAT;
- build command;
- SHA-256 hash;
- expected static import and export set;
- expected dynamic trace;
- runtime configuration;
- safety note;
- behavior label and confidence.

### 5.3 Robustness variants

Functionality-preserving variants can be generated for synthetic modules and for benign controls using `wasm-opt` or controlled byte-level transformations. These variants are useful for testing whether capability features remain stable when surface structure changes.

Variants must be labeled by lineage. They must not be counted as independent samples when reporting dataset size.

## 6. Dataset Policy and Safety Rules

### 6.1 Execution policy

- No live command and control.
- No real data exfiltration.
- No real credential or token theft.
- No real cryptocurrency mining pool or wallet.
- No persistence.
- No uncontrolled filesystem access.
- No uncontrolled network access.
- No execution outside the sandbox.

All dynamic analysis must run under constrained runtime settings and, where possible, inside Docker with no network access.

### 6.2 Storage policy

- Keep original samples read-only.
- Store hashes and provenance in the manifest.
- Store samples in a dedicated dataset directory outside the main writing tree when terms require restricted handling.
- Keep synthetic source files in the research repository for reproducibility.
- Do not commit large public datasets into the paper repository unless license and size are acceptable.
- Maintain separate directories for benign, real suspicious, synthetic inert, traces, and reports.

Recommended layout:

```text
datasets/
  manifest.csv
  benign/
  suspicious_real/
  synthetic_inert/
  traces/
  reports/
```

### 6.3 Manifest schema

The required manifest fields are:

| field | meaning |
|---|---|
| sample_id | unique identifier |
| source | source URL, repository, or local build |
| type | real, control, synthetic, or synthetic_variant |
| source_label | source-reported label, such as benign, malicious, suspicious, or anomaly |
| label | normalized label from the Part 5 vocabulary: benign_real, benign_sensitive_control, suspicious_real, synthetic_inert_suspicious, synthetic_inert_benign, or synthetic_variant |
| label_confidence | high, medium, or low with reason |
| runtime | browser, WASI, Node.js, or unknown |
| behaviors | behavior tags |
| sha256 | file hash |
| collection_date | date collected or built |
| license_terms | license or source terms |
| lineage_id | original sample identifier for mutated variants |
| host_wrapper_available | yes or no |
| analysis_status | pending, static_done, dynamic_done, complete |
| notes | safety and provenance notes |

The README requires the initial table format `sample_id | source | type | label | runtime | behaviors | hash | notes`. The manifest expands this with provenance and safety fields.

## 7. Initial Dataset Table

Hashes are marked as pending until samples are actually collected or built. Built lab modules have their recorded hashes in `lab/manifest.csv`. No hash is invented in this document.

| sample_id | source | type | label | runtime | behaviors | hash | notes |
|---|---|---|---|---|---|---|---|
| BEN-WB-001 | WasmBench filtered release | real | benign_real | browser or unknown | diverse real-world uses | pending | select with metadata and check per-sample terms |
| BEN-WB-020 | WasmBench filtered release | real | benign_real | browser or unknown | diverse real-world uses | pending | sample range placeholder |
| BEN-WM-001 | WasmMal benign split | real | benign_real | browser or unknown | labeled benign by source study | pending | record VirusTotal labeling caveat |
| SYN-BEN-001 | local WAT build | control | synthetic_inert_benign | custom host | arithmetic and strings | lab/manifest.csv | no host imports |
| SYN-CRYPTO-001 | local WAT build | control | benign_sensitive_control | custom host | hash routine | lab/manifest.csv | tests crypto false positives |
| BEN-CTRL-005 | local WAT build | control | benign_sensitive_control | WASI | temp file read | pending | allowed dummy temp file only |
| BEN-CTRL-006 | local WAT build | control | benign_sensitive_control | Node or custom host | mocked network call | pending | no real network |
| MAL-WM-001 | WasmMal malicious split | real | suspicious_real | browser or unknown | mining or obfuscated behavior | pending | must record lineage_id |
| MAL-WM-020 | WasmMal malicious split | real | suspicious_real | browser or unknown | mining or obfuscated behavior | pending | select by lineage, not file count |
| MAL-SW-001 | SWAMPED sample set | real | suspicious_real | browser | cryptojacking | pending | from 43 cryptojacker set where available |
| MAL-SW-010 | SWAMPED sample set | real | suspicious_real | browser | cryptojacking | pending | sample range placeholder |
| MAL-WASI-001 | wasm-binary-database | real | suspicious_real | WASI | WASI call anomaly categories | pending | source_label anomaly; terms require inspection |
| SYN-FILE-001 | local WAT build | synthetic | synthetic_inert_suspicious | custom host | dummy canary read | lab/manifest.csv | no real files |
| SYN-EXFIL-001 | local WAT build | synthetic | synthetic_inert_suspicious | custom host | mocked send to local log | lab/manifest.csv | no network |
| SYN-MINER-001 | local WAT build | synthetic | synthetic_inert_suspicious | custom host | bounded compute loop | lab/manifest.csv | fuel and timeout limits |
| SYN-STAGE-001 | local WAT build | synthetic | synthetic_inert_suspicious | custom host | XOR decode and marker handoff | lab/manifest.csv | harmless payload only |
| SYN-CAPCOMB-001 | local WAT build | synthetic | synthetic_inert_suspicious | custom host | canary read then mocked send | lab/manifest.csv | tests capability combination |
| SYN-OBF-001 | generated variant | synthetic_variant | synthetic_variant | custom host | staged behavior variant | lab/manifest.csv | same lineage as SYN-STAGE-001 |
| SYN-NETIOC-001 | local WAT build | synthetic | synthetic_inert_suspicious | custom host | encoded documentation-only endpoint | lab/manifest.csv | no socket; mock logs to trace |
| SYN-NETIOC-002 | generated variant | synthetic_variant | synthetic_variant | custom host | encoded endpoint variant | lab/manifest.csv | same lineage as SYN-NETIOC-001 |
| SYN-OBFIOC-001 | generated variant | synthetic_variant | synthetic_variant | custom host | layered encoded endpoint | lab/manifest.csv | same lineage as SYN-NETIOC-001 |
| SYN-PRIVIOC-001 | local WAT build | synthetic | synthetic_inert_suspicious | custom host | encoded private-range string | lab/manifest.csv | no socket; not a usable endpoint |

This table is an acquisition plan, not a claim that samples are already present.

As of 2026-12-19, six real suspicious rows have been added to `datasets/manifest.csv` from a pinned SWAMPED commit: `MAL-SWAMPED-CJ-001` to `MAL-SWAMPED-CJ-003` and `MAL-SWAMPED-GM-001` to `MAL-SWAMPED-GM-003`. They are original binaries, not perturbed variants, and are static-only pending a mocked Emscripten host. Their provenance is documented in `datasets/suspicious_real/README.md`.

The frozen 22-row manifest was used for the baseline run reported in `eval/RESULTS.md`. It remains below the minimum target in Section 8, so all results are descriptive feasibility evidence. The real subset supplies ten static-only rows for E1 B0, B1, and B2. The inert lab and control rows supply harness validation and robustness evidence. E1 B3 and B4 are not computed because no real suspicious row has a dynamic trace.

## 8. Minimum Viable Dataset Size

### 8.1 Minimum for a First Experiment

The minimum viable dataset for version one is:

| group | minimum count | purpose |
|---|---:|---|
| benign real-world modules | 20 | basic negative class |
| benign controls | 6 | false positive analysis on benign-but-sensitive behavior |
| real suspicious or malicious modules | 15 | evidence from real samples |
| synthetic inert modules | 12 | controlled boundary ground truth |
| total core samples | 53 | usable for descriptive evaluation and simple baselines |

A slightly stronger recommended target is:

| group | recommended count |
|---|---:|
| benign real-world modules | 30 |
| benign controls | 6 to 8 |
| real suspicious or malicious modules | 20 to 25 |
| synthetic inert modules | 12 |
| total core samples | 68 to 75 |

Functionality-preserving variants can add robustness evidence, but they must not be counted as independent samples. A dataset of 60 well-documented samples with lineage control is more defensible than thousands of duplicated files.

### 8.2 Statistical caution

A dataset of this size is suitable for a feasibility study, not for broad generalization claims. The evaluation should report confidence intervals where possible, use cross validation carefully, and group splits by lineage. Results should be described as evidence that the boundary signal is measurable, not as final detection performance on all WASM malware.

## 9. Labeling Rules

### 9.1 Benign

A sample is labeled benign when:

- it comes from a trusted benign source;
- it has no security vendor detection in the source dataset;
- it does not contain obvious malicious capability combinations;
- its provenance is documented.

### 9.2 Suspicious real

A sample is labeled suspicious real when:

- it comes from a research dataset or published source;
- the source labels it malicious or anomalous;
- the label method is recorded;
- no live harmful execution is performed.

### 9.3 Synthetic inert

A synthetic sample is labeled synthetic inert when:

- it was built locally for this research;
- harmful effects are mocked or bounded;
- source, build command, and expected trace are available;
- it is excluded from claims about real-world prevalence.

### 9.4 Benign sensitive control

A sample is labeled benign sensitive when:

- it uses capabilities that may appear risky, such as crypto, clock, randomness, or file access;
- the use is legitimate and bounded;
- the sample is used to measure false positives.

## 10. Questions to Answer

### 10.1 Are there enough labeled malicious WASM samples for evaluation?

There are enough for a small feasibility evaluation, but not enough independent diversity for a strong generalization claim. WasmMal-15K provides many files, but only 62 original malicious lineages. SWAMPED provides 74 unique malicious binaries, mostly cryptojacking. The WASI anomaly dataset appears promising but requires inspection. Therefore, the available data is adequate for method validation if lineage and label limits are stated clearly.

### 10.2 Can synthetic malicious-like-but-inert samples complement the dataset?

Yes. Synthetic inert modules are necessary for controlled ground truth and for behavior classes that are rare in public datasets. They must be labeled transparently and kept separate from real-world samples. They should be used to validate that the pipeline observes expected boundary events, not to claim real-world malware prevalence.

## 11. Conclusion

The dataset plan favors provenance, lineage control, and safety over raw size. Public sources provide a usable starting point, especially WasmBench for benign modules and WasmMal-15K plus SWAMPED for malicious or suspicious modules. However, the effective diversity of real malicious WASM samples remains small. Synthetic inert modules and benign sensitive controls are therefore required to test the capability-boundary hypothesis honestly and to measure false positives.

## References and Data Sources

[1] sola-st. "WasmBench: A large dataset of real-world WebAssembly binaries." https://github.com/sola-st/WasmBench

[2] Hilbig et al. "An Empirical Study of Real-World WebAssembly Binaries: Security, Languages, Use Cases." WWW, 2021. https://software-lab.org/publications/www2021.pdf

[3] Yuxia-Sun. "WasmMal: A Dataset of Wasm malware." https://github.com/Yuxia-Sun/WasmMal

[4] Sun et al. "WasmGuard: Enhancing Web Security through Robust Raw-Binary Detection of WebAssembly Malware." WWW, 2025. https://doi.org/10.1145/3696410.3714696

[5] Kim, T., Oh, S., Lee, K., Wang, W., Kwon, Y., Hong, S., and Kim, H. "When Does Wasm Malware Detection Fail? A Systematic Analysis of Their Robustness to Evasion." ASE, 2025. https://doi.org/10.1109/ASE63991.2025.00243

[6] Naseem et al. "MINOS: A Lightweight Real-Time Cryptojacking Detection System." NDSS, 2021. https://www.ndss-symposium.org/wp-content/uploads/ndss2021_4C-4_24444_paper.pdf

[7] "A Method for Detecting Anomalies in WebAssembly Using Categorical Data." SN Computer Science, 2026. https://link.springer.com/article/10.1007/s42979-025-04599-6

[8] "wasm-binary-database." https://github.com/h31nr1ch/wasm-binary-database
