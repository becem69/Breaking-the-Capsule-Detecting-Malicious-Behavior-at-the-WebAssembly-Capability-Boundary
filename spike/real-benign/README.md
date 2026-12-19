# Real Benign WASM Tooling Spike

This spike closes the README task that asks for a tooling run on one real benign WASM module and one test module. The `lab/` directory already supplies inert synthetic test modules. This directory adds a real, versioned WASI binary from an upstream repository and exercises the static and dynamic halves of the capability-boundary pipeline on it.

## Sample provenance

| Field | Value |
|---|---|
| sample_id | BEN-WABT-001 |
| source | WebAssembly/wabt, tag 1.0.42 |
| source path | `wasm2c/benchmarks/dhrystone/dhrystone.wasm` |
| pinned commit | ff0ef7e0009402740c805a9744c09b05be063e48 |
| collection date | 2026-12-18 |
| size | 33,999 bytes |
| SHA-256 | `bd2c1d020feb80203218b323124497fbac7317b73edd97e70d629a382f180b5b` |
| license terms | WABT 1.0.42 `LICENSE` is Apache-2.0; upstream Dhrystone source is credited to Netlib and Reinhold P. Weicker |
| normalized label | `benign_real` |
| runtime | WASI preview1 |

The binary was downloaded from the pinned tag and its hash was checked against the value above. The exact source is:

`https://raw.githubusercontent.com/WebAssembly/wabt/1.0.42/wasm2c/benchmarks/dhrystone/dhrystone.wasm`

This is a CPU benchmark, not a security sample. It is used because it is small, real, reproducible, and has a narrow WASI surface.

## What the spike checks

1. Validation with `wasm-tools validate`.
2. Static extraction of imports, exports, memory, functions, data segments, and type signatures with `wasm-objdump -x`.
3. Dynamic tracing through an instrumented Wasmtime host that implements WASI preview1 with mocked callbacks.
4. Capability mapping from observed imports to the schema in `notes/03-tools.md`.
5. Safety under bounded fuel, a wall-clock timeout, and no real host side effects.

## Safety properties

The analyzed binary is not modified. The host logs every WASI callback to `trace.json` before returning a synthetic result. The callbacks do not open files, create sockets, start processes, or emit real stdout. The synthetic clock advances by a fixed step so the benchmark terminates quickly and deterministically. Benchmark timings produced by this harness are therefore not performance measurements; they are only a means to drive and observe boundary calls.

Payload logging is capped at 512 bytes per event. The trace records argument pointers and lengths, not arbitrary unbounded host memory.

## Files

- `dhrystone.wasm`: pinned upstream binary.
- `manifest.csv`: provenance and label record.
- `static_summary.py`: static feature extractor.
- `wasi_spike_host.py`: mocked WASI preview1 tracing host.
- `run_spike.sh`: end-to-end runner.
- `static_features.json`: generated static summary.
- `trace.json`: generated boundary trace.
- `spike_report.md`: findings and verdict.

## How to run

From the repository root:

```bash
./spike/real-benign/run_spike.sh
```

Requirements are the same verified toolchain used by the lab: `wasm-tools`, `wasm-objdump`, Python 3, and the Python `wasmtime` package.

## Verified result

The pinned binary validates. Static extraction finds 8 WASI imports, 2 exports (`memory` and `_start`), 1 memory with 2 initial pages, 64 defined functions, and 2 data segments. The dynamic run completes with status `ok`, 26 boundary events, 5 distinct observed imports, and 1,621,513,816 fuel units remaining from a 10,000,000,000 unit limit. Observed categories are `process_environment`, `clock`, `descriptor_metadata`, and `stdout_write`.

No network import, path operation, random getter, process spawn, or file write capability is declared or exercised. This is a benign-sensitive profile, not a suspicious one, because clock and descriptor writes occur in a bounded benchmark with no transfer capability.

See `spike_report.md` for interpretation and limits.

## Verdict

The tooling spike supports a conditional GO for the scoped feasibility study. Static extraction and mocked dynamic tracing both work on a real WASI binary without modifying it. The README and `notes/06-go-no-go.md` record the decision as conditional because full GO still depends on access to a lineage-aware malicious sample set.
