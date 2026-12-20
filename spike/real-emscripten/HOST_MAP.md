# Mocked import map

This file documents the host-side policy in `host_harness.py`. The mapping is
analysis instrumentation, not a claim about the original Emscripten runtime.

## Memory, table, and globals

- Imported memory keeps the module's declared minimum and maximum pages. Growth
  beyond the declared maximum is unavailable. The spike does not call
  `memory.grow` from the host.
- Imported tables are bounded to the declared minimum and initialized with null
  funcrefs. The module's element segments initialize table entries during
  instantiation.
- Imported i32 or i64 globals are host-owned. Names containing `table_base` or
  `tableBase` get 0. Names containing `stack_pointer` or `STACKTOP` get the top
  of linear memory minus one page. Names containing `heap_base` or `memory_base`
  get 8192. `DYNAMICTOP_PTR` gets 16. Other globals get 0.
- A four-byte little-endian initial dynamic top of 8192 is written at offset 16
  when an imported memory exists.

## Category policy

| Import or name pattern | Category |
|---|---|
| `abort`, `_abort`, `abortOnCannotGrowMemory`, `___assert_fail`, `_exit`, `__exit`, `exit` | process_control |
| `_ftime`, `_gmtime`, `emscripten_get_now`, `_emscripten_get_now`, `_emscripten_get_now_is_monotonic` | clock |
| `getTotalMemory`, `enlargeMemory`, both memcpy-big names, `emscripten_resize_heap`, allocator and string helpers | compute |
| `___lock`, `___unlock` | unknown |
| `___syscall6` | descriptor_management |
| `___syscall20` | process_environment |
| `___syscall54` | descriptor_metadata |
| `___syscall140` | file_probe |
| `___syscall146` | stdout_write |
| `wasi_snapshot_preview1.fd_write` | stdout_write |
| `wasi_snapshot_preview1.fd_close` | descriptor_management |
| `wasi_snapshot_preview1.fd_seek` | file_probe |
| `___setErrNo`, `_share_found`, `_oaes_get_seed`, `_get_blob`, asm-const callbacks, tree-sitter callbacks | unknown |
| Anything else | unknown |

The four numbered syscall labels are a heuristic based on common musl syscall
numbers. They are host-side labels for analysis, not ground truth from the
sample author.

## Return-value policy

- Void imports return `None`.
- Abort-style imports record an event and then raise a local `MockAbort`, which
  stops the run. No process exit, signal, or host abort occurs.
- `getTotalMemory` returns the bounded byte size of imported memory.
- `enlargeMemory`, `abortOnCannotGrowMemory`, and `emscripten_resize_heap`
  return 0. The host never grows memory.
- `memcpy`-style helpers return the first argument, which is treated as a
  destination pointer. No bytes are copied by the host.
- `malloc`, `calloc`, `realloc`, `omalloc`, `_malloc`, and `stackAlloc` return
  8192. No host allocation occurs.
- Numbered syscalls and WASI preview1 imports return -1.
- Other numeric results return 0. Floating-point results return 0.0.

## Call selection

`choose_probe_exports` parses `wasm-objdump -x` and `-d` output, builds a static
call graph, and selects up to four exports whose call graph reaches a non-abort
import within 20 hops. Setup exports such as `__wasm_call_ctors` and
`runPostSets` are tried first. A single cryptonight hash or mining entry point
is tried when present. Final cleanup exports are tried last when there is room
under the eight-call limit.

This static selection is intentionally deterministic. It does not solve the
problem of supplying semantically valid pointers to tree-sitter parsers or Onig
scanners. Zero events in a benign trace therefore means "not reached by this
call plan", not "no capability use".
