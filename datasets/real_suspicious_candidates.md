# Real suspicious/malicious candidates (metadata-only, step 3)

This document defines candidate real suspicious/malicious WASM sources for the v1 feasibility study. It is metadata and provenance only. No sample was downloaded, executed, or contacted. No live C2, exfiltration, mining pool/wallet, persistence, credential theft, or uncontrolled host access is allowed.

## Selection rules (must hold before any sample enters the manifest as collected)

- Record source URL, license/terms, collection date, source label, normalized label, label confidence, and SHA-256 before use.
- Assign `lineage_id` before splitting or evaluation. All mutated/derived variants of the same original stay in the same fold.
- Do not count mutated files as independent malicious samples.
- Prefer samples with documented provenance and behavior class. Treat scanner-only or repository-only labels as low/medium confidence unless corroborated.
- Dynamic execution only in the mocked/sinkholed harness (no network, no real filesystem side effects, fuel + wall-clock timeout, Docker `--network none`).

## Candidate sources

### 1. WasmMal-15K (WasmGuard, WWW 2025)

- Source: https://github.com/Yuxia-Sun/WasmMal
- Paper: Sun et al., "WasmGuard: Enhancing Web Security through Robust Raw-Binary Detection of WebAssembly Malware", WWW 2025, DOI 10.1145/3696410.3714696.
- License: Apache-2.0 (repository license, per GitHub API on 2026-12-19).
- Reported composition (per paper/repo description and prior project notes): 7512 benign + 7512 malicious files; malicious class built from 62 original malicious samples plus 7450 functionality-preserving variants generated with `wasm-mutate`.
- Candidate use: select only from the 62 original malicious lineages for real suspicious evaluation; keep any variant only as robustness/lineage-linked data, never as an independent sample.
- Normalized label: `suspicious_real` (source label malicious; confidence depends on per-sample provenance).
- Status: candidate pool only. No file selected, no hash recorded, no download performed.
- Required manifest fields before inclusion: original sample hash, original lineage_id, source path/commit, behavior tag, label confidence reason, host wrapper availability.

### 2. SWAMPED malicious set (ASE 2025)

- Paper: Kim, Oh, Lee, Wang, Kwon, Hong, Kim, "When Does Wasm Malware Detection Fail? A Systematic Analysis of Their Robustness to Evasion", ASE 2025, DOI 10.1109/ASE63991.2025.00243.
- Reported composition (project notes / paper summary): 74 unique malicious binaries total: 43 Wasm-Cryptojacker samples and 31 WasmBench-Malware samples extracted by hash from WasmGuard's evaluation set.
- Candidate use: prefer as a small real malicious/suspicious evaluation set because it is smaller and lineage can be tracked by original hash/source.
- Normalized label: `suspicious_real`.
- Behavior tags: cryptojacking (cryptojacker subset), suspicious/malicious-wasm (WasmBench-Malware subset) with per-sample confirmation.
- Status: candidate pool only. No file selected, no hash recorded, no download performed.
- Required manifest fields before inclusion: original hash, lineage_id, source subset (cryptojacker or WasmBench-Malware), per-sample terms/provenance, host wrapper availability.

### 3. Wasm-binary-database / WASI anomaly traces (h31nr1ch)

- Source: https://github.com/h31nr1ch/wasm-binary-database
- License: not declared by GitHub API (checked 2026-12-19); terms must be inspected before use.
- Content (README): merged dataset including SAC 2022 Dataset, webassembly-benchmarks, WASI tests, wasi-test-suite; includes binaries and WASI call traces.
- Candidate use: only as WASI trace/reference candidates after manual label review. The merged sources include tests/benchmarks, so entries are not assumed malicious.
- Normalized label: pending review (`suspicious_real` only if a specific sample has defensible malicious/anomaly provenance; otherwise exclude or label as control).
- Status: candidate source only. Not added as malicious samples.

## Candidate manifest rows

`datasets/candidates.csv` records the metadata-only candidate pools (`analysis_status=pending`, `sha256` empty, `host_wrapper_available=no`) for the two defensible malicious/suspicious pools above. They are placeholders for selection, not collected samples. The six selected SWAMPED originals are documented in `datasets/suspicious_real/README.md` and are present in `datasets/manifest.csv`; the rest of the pools remain candidates only.
