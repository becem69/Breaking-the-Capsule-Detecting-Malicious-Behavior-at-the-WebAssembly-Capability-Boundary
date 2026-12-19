# Real benign samples (provenance-clean)

This directory holds small real benign WASM binaries copied from locally installed, versioned, MIT-licensed packages for the v1 feasibility dataset. Each sample is recorded in `../manifest.csv` with source path, package version, hash, and terms.

Current samples (static extraction done; no dynamic execution yet):

- `BEN-WTS-001.web-tree-sitter.wasm` - web-tree-sitter 0.20.8 (tree-sitter/tree-sitter, MIT). Imports env + WASI fd_write/fd_close/fd_seek.
- `BEN-ONIG-001.onig.wasm` - vscode-oniguruma 1.7.0 (microsoft/vscode-oniguruma, MIT). Imports env + WASI fd_write.
- `BEN-TSPY-001.tree-sitter-python.wasm` - @vscode/tree-sitter-wasm 0.1.4 (Microsoft/vscode-tree-sitter-wasm, MIT). Tree-sitter grammar side module; no WASI/network/clock/file imports.

These are benign-sensitive/benign-real controls for capability-surface extraction. Dynamic tracing requires Emscripten/tree-sitter host wiring and is not performed yet.
