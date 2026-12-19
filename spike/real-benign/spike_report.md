# Real Benign WASM Tooling Spike Report

Date: 2026-12-18

## 1. Question

The tooling spike had one practical question: can the capability-boundary pipeline handle a real benign WASI binary, not only inert synthetic modules? The required evidence was a validated binary, extracted imports, exports, and memory, plus a structured trace of host or WASI calls without altering the sample.

## 2. Sample and method

The sample is `BEN-WABT-001`, the Dhrystone benchmark binary pinned at WABT 1.0.42. It is 33,999 bytes with SHA-256 `bd2c1d020feb80203218b323124497fbac7317b73edd97e70d629a382f180b5b`. The source repository is Apache-2.0, and the upstream benchmark source is credited to Netlib and Reinhold P. Weicker.

The method had three stages:

1. `wasm-tools validate` and `wasm-objdump -x` for static structure.
2. `static_summary.py` for a versioned JSON record of sections, imports, exports, memory, and type signatures.
3. `wasi_spike_host.py`, a Wasmtime embedder with mocked WASI preview1 callbacks, for dynamic boundary tracing.

The WASM file is read only. All host implementations are local stubs. No real file, socket, process, or stdout operation is performed by the harness.

## 3. Static result

| Property | Result |
|---|---:|
| validation | passed |
| defined functions | 64 |
| imports | 8 |
| exports | 2 |
| memories | 1 |
| initial memory pages | 2 |
| data segments | 2 |
| type signatures | 16 |

Declared imports:

| Import | Signature | Capability category |
|---|---|---|
| `args_get` | `(i32, i32) -> i32` | process environment |
| `args_sizes_get` | `(i32, i32) -> i32` | process environment |
| `clock_time_get` | `(i32, i64, i32) -> i32` | clock |
| `fd_close` | `(i32) -> i32` | descriptor management |
| `fd_fdstat_get` | `(i32, i32) -> i32` | descriptor metadata |
| `fd_seek` | `(i32, i64, i32, i32) -> i32` | descriptor management |
| `fd_write` | `(i32, i32, i32, i32) -> i32` | stdout write |
| `proc_exit` | `(i32) -> nil` | process control |

Exports are `memory` and `_start`. There is no socket import, path operation, random getter, process spawn, or file write path in the import set. This is a benign-sensitive capability profile because clock and descriptor calls are present, but no transfer or path capability is declared.

## 4. Dynamic result

The successful run used 10,000,000,000 fuel units, a 10-second wall-clock limit, and a synthetic clock step of 1,000,000,000 ns per call. The run completed with status `ok`, 26 boundary events, and 1,621,513,816 fuel units remaining. Wall-clock timing was observed during calibration but is intentionally omitted from the committed trace so repeated runs are byte-identical.

| Observed import | Calls | Category |
|---|---:|---|
| `args_sizes_get` | 1 | process environment |
| `args_get` | 1 | process environment |
| `fd_fdstat_get` | 1 | descriptor metadata |
| `clock_time_get` | 20 | clock |
| `fd_write` | 3 | stdout write |

Five of the eight declared imports were exercised. The three unused imports were `fd_close`, `fd_seek`, and `proc_exit`. This is expected: a static capability surface is an upper bound, and the dynamic trace is the subset actually used on this run. The gap between declared and observed capabilities is useful evidence for a hybrid method. Static-only analysis would overstate the active surface, while dynamic-only analysis would miss capabilities that other inputs or paths could trigger.

The `fd_write` payloads contain the benchmark header and result strings. They are logged to the local trace with a 512-byte cap. They are not written to real stdout by the harness.

## 5. Problems found and fixed

1. **Static parser indentation bug.** The first `static_summary.py` version stripped each line and then matched patterns that expected a leading space. Section counts were correct, but import, export, and memory detail lists were empty. The patterns now accept a dash followed by whitespace after stripping.

2. **Fuel calibration.** The lab harness uses 200,000 fuel units, which is enough for tiny synthetic modules. That value is meaningless for a real benchmark. Runs with 50 million, 2 billion, 5 billion, and 10 billion fuel units failed when the synthetic clock advanced too slowly. A 1-second clock step plus 10 billion fuel units completed with headroom. This confirms that runtime limits must be calibrated per sample class and recorded in every trace.

3. **Clock semantics.** A fast synthetic clock drives the benchmark through many timing rounds before termination. A fixed 1-second step keeps the run short and deterministic. The reported benchmark seconds are artifacts of the mock clock and must never be interpreted as performance data.

## 6. Limits

This spike uses one benign real-world binary from a trusted tool repository. It does not estimate detector accuracy, false positive rate, or coverage over the wider WasmBench corpus. The WASI callbacks are mocks, so the trace records boundary calls and data lengths, not real host semantics such as real descriptor state. The Dhrystone benchmark is also unusual in its heavy clock use, so it is a good benign-sensitive control but not a representative benign workload by itself.

The lab detector rules are tuned to the synthetic `lab.*` imports and were not applied to this real WASI sample. Applying them would be a category error. Real samples require the versioned capability schema and the evaluation protocol in `notes/05-evaluation.md`.

## 7. Verdict

The pipeline works on a real benign WASI binary. Validation, static extraction, structured dynamic tracing, and capability mapping all succeeded without modifying the sample or allowing real host effects. The strongest methodological result is the observed gap between eight declared imports and five exercised imports, which supports the hybrid design.

This is a conditional GO for a scoped feasibility study. The remaining conditions are a lineage-aware malicious sample set, a larger benign sample pool with per-sample provenance, and completion of the literature review. The README records this as a conditional GO; a full GO without those inputs is not claimed.
