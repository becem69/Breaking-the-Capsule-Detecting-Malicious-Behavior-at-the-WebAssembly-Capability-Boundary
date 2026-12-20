# Real suspicious subset (frozen dataset static only)

This directory holds a small, lineage-clean subset of real suspicious WASM binaries selected from SWAMPED. All six files are original samples from the published 74-sample set. No perturbed variants were selected. `datasets/manifest.csv` is the authoritative record for hashes, labels, lineage IDs, and confidence.

## Source and selection

- Source repository: `https://github.com/SKKU-SecLab/SWAMPED`
- Pinned commit: `04e2bcc03be443bf24dbcfd729d4f54da8133ac5` (initial commit, pushed 2025-10-02)
- Paper: Kim et al., "When Does Wasm Malware Detection Fail? A Systematic Analysis of Their Robustness to Evasion", ASE 2025, DOI `10.1109/ASE63991.2025.00243`
- License: MIT (`LICENSE` in the pinned repository)
- Selection rule: first three lexicographically named filenames from each of `experimental_data/Cryptojackers_43` and `experimental_data/Malware_31`, using the directory listings at the pinned commit.
- Selection date: 2026-12-19.

The SWAMPED paper reports 43 cryptojacker binaries and 31 WasmBench-Malware binaries. The three `CJ` samples come from the cryptojacker set. The three `GM` samples come from the WasmBench-Malware set, which was hash-matched to original sources in the paper. The filenames in `Malware_31` are WasmGuard/WasmMal source IDs, not content SHA-256 values. All three GM files here were confirmed byte-identical to the corresponding `Yuxia-Sun/WasmMal` `malware/<source-id>.wasm` files. The `Cryptojackers_43` filenames are eight-hex prefixes of the computed SHA-256 values.

## Sample records

| sample_id | source path at pinned commit | SHA-256 | behavior tag | confidence |
|---|---|---|---|---|
| MAL-SWAMPED-CJ-001 | `experimental_data/Cryptojackers_43/046dc081.wasm` | `046dc081076d9cea6831967619b862cc80fa8c2381346406ec639c899cda640f` | cryptojacking | high |
| MAL-SWAMPED-CJ-002 | `experimental_data/Cryptojackers_43/1040bab3.wasm` | `1040bab3e481385fa4194bc41110f40ae6880b797b653218cdcd2320c3250604` | cryptojacking | high |
| MAL-SWAMPED-CJ-003 | `experimental_data/Cryptojackers_43/14bc804f.wasm` | `14bc804f3437d251dcfae6328e60d42fb21e7e1bc98795aa7b237efb67281c71` | cryptojacking | high |
| MAL-SWAMPED-GM-001 | `experimental_data/Malware_31/00e3e6e8bd9f4d9ad0ff0569fc84687900ae09deabce0569a9aaf545ace06dd5.wasm` | `0279ceb9f464fbc04f5122dd5b557ab0f17a5c422b3e6a30aec3934389c3b643` | wasm_malware_unspecified | medium |
| MAL-SWAMPED-GM-002 | `experimental_data/Malware_31/03d1b473fc9c87fc115fc21075019b488fe07140f3c603406bfb0af95c8ac4e6.wasm` | `47d299593572faf8941351f3ef8e46bc18eb684f679d87f9194bb635dd8aabc0` | wasm_malware_unspecified | medium |
| MAL-SWAMPED-GM-003 | `experimental_data/Malware_31/0be1b3caa68a9fe6d1f218bf93e684fae2caca8e91b2d684650e2dd95afaf03a.wasm` | `fb15929fb454d62f2dbabb306d9b73b3b1fe4526e6b4a76a7a23519273c6c519` | wasm_malware_unspecified | medium |

## Processing performed

Every file was downloaded over HTTPS from the pinned commit, stored locally with mode `0600`, hashed with SHA-256, validated with `wasm-tools validate`, and summarized with `spike/real-benign/static_summary.py`. All six validated. The JSON summaries are `MAL-SWAMPED-*.static.json` in this directory.

All six declare `env` imports in an Emscripten-style browser runtime. None declares a WASI preview1 import. No dynamic run was attempted in the extraction step. A mocked host would need to supply Emscripten allocators, memory, table, time, lock, syscall, and callback stubs. These samples remain `dynamic_available=no` in `datasets/features.csv` because that field describes the frozen evaluation, not later separate spikes.

## Safety boundary

No sample in this directory was executed during extraction. No live command and control, network endpoint, mining pool, wallet, credential operation, persistence mechanism, real file write, or process spawn was contacted or enabled. Static tools read the bytes and emit local JSON only. A later separate spike executed the six modules only inside the sinkholed host in `spike/real-emscripten/`, with fuel and wall-clock limits and no payload capture. That spike is documented independently and did not change `datasets/features.csv` or the frozen evaluation.

Real suspicious results are reported separately from real benign results, controls, and inert synthetic samples. The `group` column in `datasets/features.csv` is `suspicious_real` for these six rows.
