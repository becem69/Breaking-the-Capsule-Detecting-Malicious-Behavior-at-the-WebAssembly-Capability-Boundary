#!/usr/bin/env python3
"""Instrumented mocked host for real Emscripten-style WASM modules.

Safety contract:
  * Every import is satisfied locally by a bounded Memory, Table, Global, or
    mocked function defined in this file. No WASI host is enabled.
  * No import opens a socket, starts a process, reads or writes a real file,
    contacts a service, or exposes the host filesystem.
  * Callbacks record numeric arguments and a coarse category only. They never
    copy payload bytes out of WASM linear memory into a trace.
  * Fuel, table size, memory size, wall-clock time, call count, and argument
    count are bounded.
  * Output is a local JSON trace. No elapsed wall-clock value is stored in it.

This is analysis instrumentation, not an Emscripten runtime. Return values are
deliberately conservative mocks and are not a claim that the module executed
its intended application behavior.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
import threading
from collections import deque
from pathlib import Path

import wasmtime

MAX_ARGS = 16
MEMORY_GROW_SLACK_PAGES = 0
DYNAMIC_TOP_PTR = 16
INITIAL_DYNAMIC_TOP = 8192
CALL_LIMIT = 8

ABORT_NAMES = {
    "abort", "_abort", "abortOnCannotGrowMemory", "___assert_fail",
    "_exit", "__exit", "exit",
}
CLOCK_NAMES = {
    "_ftime", "_gmtime", "emscripten_get_now", "_emscripten_get_now",
    "_emscripten_get_now_is_monotonic",
}
COMPUTE_NAMES = {
    "getTotalMemory", "enlargeMemory", "_emscripten_memcpy_big",
    "emscripten_memcpy_big", "emscripten_resize_heap", "malloc", "free",
    "calloc", "realloc", "memcpy", "memmove", "memset", "memcmp",
    "omalloc", "ofree", "stackAlloc", "stackSave", "stackRestore",
    "_malloc", "_free", "_sbrk", "___errno_location",
    "__errno_location", "setThrew", "getTempRet0", "setTempRet0",
    "_emscripten_get_global_libc", "dynCall_ii", "dynCall_iiii",
    "dynCall_viii", "dynCall_jiji",
}
LOCK_NAMES = {"___lock", "___unlock"}
SYSCALL_CATEGORY = {
    "___syscall6": "descriptor_management",
    "___syscall20": "process_environment",
    "___syscall54": "descriptor_metadata",
    "___syscall140": "file_probe",
    "___syscall146": "stdout_write",
}
WASI_CATEGORY = {
    "fd_write": "stdout_write",
    "fd_close": "descriptor_management",
    "fd_seek": "file_probe",
}
EXPLICIT_CATEGORY = {
    "___setErrNo": "unknown",
    "_share_found": "unknown",
    "_oaes_get_seed": "unknown",
    "_get_blob": "unknown",
    "_emscripten_asm_const_ii": "unknown",
    "_emscripten_asm_const_v": "unknown",
    "tree_sitter_parse_callback": "unknown",
    "tree_sitter_log_callback": "unknown",
}
HASH_PRIORITY = [
    "_cryptonight_hash_variant_0",
    "_cryptonight_hash_variant_1",
    "_cryptonight_hash_variant_2",
    "_cryptonight_hash",
    "_mine",
    "_work",
    "_processOneNonce",
    "_aesb_single_round",
]
SETUP_PRIORITY = [
    "__wasm_call_ctors",
    "__wasm_apply_data_relocs",
    "runPostSets",
    "_cryptonight_create",
]
FINAL_PRIORITY = [
    "_cryptonight_destroy",
    "_stop",
    "ts_parser_delete",
    "freeOnigScanner",
]


class MockAbort(RuntimeError):
    """Raised by a mocked abort-style import to stop execution safely."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def category_for(module: str, name: str) -> str:
    if name in ABORT_NAMES:
        return "process_control"
    if name in CLOCK_NAMES:
        return "clock"
    if name in COMPUTE_NAMES:
        return "compute"
    if name in LOCK_NAMES:
        return "unknown"
    if name in SYSCALL_CATEGORY:
        return SYSCALL_CATEGORY[name]
    if module == "wasi_snapshot_preview1":
        return WASI_CATEGORY.get(name, "unknown")
    return EXPLICIT_CATEGORY.get(name, "unknown")


def default_return(result_type) -> int | float | None:
    if result_type is None:
        return None
    kind = str(result_type)
    if kind in {"f32", "f64"}:
        return 0.0
    return 0


def return_for(module: str, name: str, args: list, total_bytes: int,
               result_type):
    if result_type is None:
        return None
    if name == "getTotalMemory":
        return total_bytes
    if name in {"enlargeMemory", "abortOnCannotGrowMemory",
                "emscripten_resize_heap"}:
        return 0
    if name in {"_emscripten_memcpy_big", "emscripten_memcpy_big",
                "memcpy", "memmove", "memset"}:
        return args[0] if args else 0
    if name in {"malloc", "calloc", "realloc", "omalloc", "_malloc",
                "stackAlloc", "emscripten_get_now"}:
        return 8192
    if name in {"_oaes_get_seed", "_get_blob", "_ftime", "_gmtime"}:
        return 0
    if name in SYSCALL_CATEGORY or module == "wasi_snapshot_preview1":
        return -1
    return default_return(result_type)


def bounded_limits(original, memory: bool):
    minimum = int(original.min)
    if memory:
        page_size = 65536
        maximum = original.max
        if maximum is None:
            bounded_max = minimum
        else:
            bounded_max = min(int(maximum), minimum + MEMORY_GROW_SLACK_PAGES)
        return wasmtime.Limits(minimum, max(minimum, bounded_max)), minimum * page_size
    maximum = original.max
    if maximum is None:
        bounded_max = minimum
    else:
        bounded_max = min(int(maximum), minimum)
    return wasmtime.Limits(minimum, max(minimum, bounded_max)), None


def global_value(name: str, total_bytes: int) -> int:
    lowered = name.lower()
    if "table_base" in lowered or "tablebase" in lowered:
        return 0
    if "stack_pointer" in lowered or "stacktop" in lowered:
        return max(0, total_bytes - 65536)
    if "heap_base" in lowered or "memory_base" in lowered:
        return 8192
    if lowered == "dynamictop_ptr":
        return DYNAMIC_TOP_PTR
    return 0


def make_args(name: str, count: int, total_bytes: int, context: int) -> list:
    if count <= 0:
        return []
    if count > MAX_ARGS:
        raise ValueError(f"too many parameters for {name}: {count}")
    out = max(0, total_bytes - 8192)
    if name in {"_malloc", "malloc", "omalloc", "stackAlloc"}:
        return [64] + [0] * (count - 1)
    if name == "calloc":
        return [64, 1] + [0] * (count - 2)
    if name == "realloc":
        return [8192, 64] + [0] * (count - 2)
    if name in {"_cryptonight_destroy", "freeOnigScanner", "ts_parser_delete"}:
        return [context] + [0] * (count - 1)
    if name == "_setWork":
        return [1024] + [0] * (count - 1)
    if name.startswith("_cryptonight_hash"):
        base = [1024, 64, out, 0]
        return (base + [0] * count)[:count]
    if name == "_mine":
        return [0, 64] + [0] * (count - 2)
    if name == "_work":
        return [1024, 64, 0] + [0] * (count - 3)
    if name == "_processOneNonce":
        return [0] + [0] * (count - 1)
    if name == "_aesb_single_round":
        return [1024, 1024, out] + [0] * (count - 3)
    if name == "createOnigScanner":
        return [0, 0] + [0] * (count - 2)
    if name in {"findNextOnigScannerMatch", "findNextOnigScannerMatchDbg"}:
        return [context, 1024, 64, 0] + [0] * (count - 4)
    return [0] * count


def objdump_text(path: Path, flag: str) -> str:
    try:
        result = subprocess.run(
            ["wasm-objdump", flag, str(path)],
            capture_output=True, text=True, timeout=30,
        )
    except Exception:
        return ""
    return result.stdout if result.returncode == 0 else ""


def choose_probe_exports(path: Path, module, max_probes: int = 4) -> list[tuple[str, str]]:
    """Pick exports whose static call graph reaches a non-abort import.

    This is static analysis of the module bytes only. It is used to avoid an
    asymmetric trace where benign modules are called but their boundary imports
    are never reached.
    """
    header_re = re.compile(r'^\s*[0-9a-f]+\s+func\[(\d+)\]')
    call_re = re.compile(r'\|\s+call\s+(\d+)')
    export_re = re.compile(r'^\s*-\s+func\[(\d+)\](?: <[^>]*>)? -> "([^"]+)"$')

    exports: dict[str, int] = {}
    for line in objdump_text(path, "-x").splitlines():
        match = export_re.match(line)
        if match:
            exports[match.group(2)] = int(match.group(1))

    graph: dict[int, set[int]] = {}
    current = None
    for line in objdump_text(path, "-d").splitlines():
        match = header_re.match(line)
        if match:
            current = int(match.group(1))
            graph.setdefault(current, set())
            continue
        match = call_re.search(line)
        if match and current is not None:
            graph.setdefault(current, set()).add(int(match.group(1)))

    imported_funcs: list[tuple[int, str, str]] = []
    index = 0
    for imp in module.imports:
        if isinstance(imp.type, wasmtime.FuncType):
            imported_funcs.append((index, imp.module, imp.name))
            index += 1
    targets = {
        idx for idx, _module, name in imported_funcs if name not in ABORT_NAMES
    }

    candidates: list[tuple[int, str, str]] = []
    for name, start in exports.items():
        queue = deque([(start, 0)])
        seen = {start}
        found: list[tuple[int, int]] = []
        while queue:
            node, depth = queue.popleft()
            if node in targets:
                found.append((depth, node))
            if depth >= 20:
                continue
            for nxt in sorted(graph.get(node, ())):
                if nxt not in seen:
                    seen.add(nxt)
                    queue.append((nxt, depth + 1))
        if found:
            depth, node = min(found)
            import_name = next(
                (f"{m}.{n}" for i, m, n in imported_funcs if i == node), ""
            )
            candidates.append((depth, name, import_name))

    candidates.sort(key=lambda item: (item[0], item[1]))
    selected: list[tuple[str, str]] = []
    used_imports: set[str] = set()
    for _depth, name, import_name in candidates:
        if any(name == existing for existing, _ in selected):
            continue
        if import_name in used_imports and len(selected) >= 2:
            continue
        selected.append((name, import_name))
        used_imports.add(import_name)
        if len(selected) >= max_probes:
            break
    return selected


def build_call_plan(exports, total_bytes: int, probes: list[tuple[str, str]] | None = None) -> list[dict]:
    available = {e.name: e for e in exports if isinstance(e.type, wasmtime.FuncType)}
    plan: list[dict] = []
    context = 0

    def add(name: str, dynamic_context: bool = False,
            target: str | None = None) -> None:
        nonlocal context
        if name not in available or len(plan) >= CALL_LIMIT:
            return
        count = len(available[name].type.params)
        args = make_args(name, count, total_bytes, context)
        plan.append({
            "name": name,
            "args": args,
            "nparams": count,
            "probe_target": target,
        })
        if dynamic_context and count == 0:
            context = 0

    for name in SETUP_PRIORITY:
        add(name, dynamic_context=name.startswith("_cryptonight_create"))
    for name, target in (probes or []):
        add(name, target=target)
    for name in ("malloc", "omalloc", "_malloc"):
        add(name)
    for name in HASH_PRIORITY:
        if name in available:
            add(name)
            break
    for name in (
        "tree_sitter_python", "ts_init", "ts_parser_new_wasm",
        "ts_language_symbol_count", "createOnigScanner",
    ):
        add(name)
    for name in FINAL_PRIORITY:
        add(name)
    return plan


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--module", required=True, type=Path)
    parser.add_argument("--sample-id", required=True)
    parser.add_argument("--trace", required=True, type=Path)
    parser.add_argument("--fuel", type=int, default=2_000_000)
    parser.add_argument("--timeout", type=float, default=3.0,
                        help="wall-clock limit in seconds; 0 disables it")
    args = parser.parse_args()

    if args.fuel <= 0 or args.fuel > 100_000_000:
        raise SystemExit("--fuel must be between 1 and 100000000")
    if args.timeout < 0 or args.timeout > 30:
        raise SystemExit("--timeout must be between 0 and 30 seconds")

    config = wasmtime.Config()
    config.consume_fuel = True
    config.epoch_interruption = True
    engine = wasmtime.Engine(config)
    module = wasmtime.Module.from_file(engine, str(args.module))
    imports = module.imports

    store = wasmtime.Store(engine)
    store.set_fuel(args.fuel)
    store.set_epoch_deadline(1)
    linker = wasmtime.Linker(engine)
    events: list[dict] = []
    defined_memory = None
    total_bytes = 0
    memory_pages = 0
    table_entries = 0
    globals_defined: dict[str, int] = {}

    memory_imports = [i for i in imports if isinstance(i.type, wasmtime.MemoryType)]
    if len(memory_imports) > 1:
        raise SystemExit("more than one imported memory is unsupported")
    for imp in memory_imports:
        limits, total_bytes = bounded_limits(imp.type.limits, memory=True)
        memory_pages = limits.min
        defined_memory = wasmtime.Memory(store, wasmtime.MemoryType(limits))
        linker.define(store, imp.module, imp.name, defined_memory)

    for imp in imports:
        ty = imp.type
        if isinstance(ty, wasmtime.MemoryType):
            continue
        if isinstance(ty, wasmtime.TableType):
            limits, _ = bounded_limits(ty.limits, memory=False)
            table_entries = max(table_entries, limits.min)
            table = wasmtime.Table(
                store, wasmtime.TableType(ty.element, limits), None
            )
            linker.define(store, imp.module, imp.name, table)
        elif isinstance(ty, wasmtime.GlobalType):
            if str(ty.content) not in {"i32", "i64"}:
                raise SystemExit(f"unsupported global import: {imp.module}.{imp.name}")
            value = global_value(imp.name, total_bytes)
            key = f"{imp.module}.{imp.name}"
            globals_defined[key] = value
            linker.define(
                store, imp.module, imp.name,
                wasmtime.Global(store, wasmtime.GlobalType(ty.content, ty.mutable), value),
            )
        elif isinstance(ty, wasmtime.FuncType):
            params = list(ty.params)
            results = list(ty.results)
            if len(params) > MAX_ARGS or len(results) > 1:
                raise SystemExit(f"unsupported function import: {imp.module}.{imp.name}")
            if any(str(p) not in {"i32", "i64", "f32", "f64"}
                   for p in params + results):
                raise SystemExit(f"unsupported parameter type: {imp.module}.{imp.name}")
            module_name, func_name, result_type = imp.module, imp.name, (
                results[0] if results else None
            )

            def mock(*values, _module=module_name, _name=func_name,
                     _result_type=result_type):
                arguments = list(values)[:MAX_ARGS]
                events.append({
                    "seq": len(events) + 1,
                    "import": f"{_module}.{_name}",
                    "category": category_for(_module, _name),
                    "args": arguments,
                    "payload": None,
                    "return": return_for(
                        _module, _name, arguments, total_bytes, _result_type
                    ),
                })
                if _name in ABORT_NAMES:
                    raise MockAbort(f"mocked abort import {_module}.{_name}")
                return return_for(
                    _module, _name, arguments, total_bytes, _result_type
                )

            linker.define_func(
                module_name, func_name,
                wasmtime.FuncType(params, results),
                mock,
            )
        else:
            raise SystemExit(f"unsupported import kind: {imp.module}.{imp.name}")

    probes = choose_probe_exports(args.module, module)
    call_plan = build_call_plan(module.exports, total_bytes, probes)
    trace = {
        "sample_id": args.sample_id,
        "module": str(args.module),
        "sha256": sha256_file(args.module),
        "kind": "mocked_emscripten_env",
        "fuel_limit": args.fuel,
        "timeout_seconds": args.timeout,
        "memory_pages": memory_pages,
        "table_entries": table_entries,
        "globals": globals_defined,
        "static_probe_targets": [
            {"export": name, "import": target} for name, target in probes
        ],
        "call_plan": call_plan,
        "status": "ok",
        "error": None,
        "calls": [],
        "events": events,
    }

    watchdog = None
    if args.timeout > 0:
        watchdog = threading.Timer(args.timeout, engine.increment_epoch)
        watchdog.daemon = True
        watchdog.start()
    try:
        instance = linker.instantiate(store, module)
        if defined_memory is not None and DYNAMIC_TOP_PTR + 4 <= total_bytes:
            defined_memory.write(
                store, struct.pack("<I", INITIAL_DYNAMIC_TOP), DYNAMIC_TOP_PTR
            )
        exports = instance.exports(store)
        context = 0
        for step in call_plan:
            name = step["name"]
            function = exports[name]
            arguments = step["args"]
            if name in {"_cryptonight_destroy", "freeOnigScanner",
                        "ts_parser_delete", "findNextOnigScannerMatch",
                        "findNextOnigScannerMatchDbg"}:
                arguments = make_args(
                    name, step["nparams"], total_bytes, context
                )
            returned = function(store, *arguments)
            trace["calls"].append({
                "name": name,
                "args": arguments,
                "return": returned if isinstance(returned, (int, float)) else None,
            })
            if name in {"_cryptonight_create", "createOnigScanner",
                        "ts_parser_new_wasm"} and isinstance(returned, int):
                context = returned
        trace["status"] = "ok"
    except Exception as exc:
        text = str(exc).lower()
        trace["status"] = "timeout" if "epoch" in text else "trap"
        trace["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        if watchdog is not None:
            watchdog.cancel()
        trace["fuel_remaining"] = store.get_fuel()

    args.trace.parent.mkdir(parents=True, exist_ok=True)
    args.trace.write_text(json.dumps(trace, indent=2) + "\n", encoding="utf-8")
    print(
        f"{args.sample_id}: status={trace['status']} "
        f"calls={len(trace['calls'])}/{len(call_plan)} "
        f"events={len(events)} fuel_remaining={trace['fuel_remaining']}"
    )
    if trace["error"]:
        print(f"  {trace['error'].splitlines()[0]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
