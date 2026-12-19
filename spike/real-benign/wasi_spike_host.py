#!/usr/bin/env python3
"""Instrumented WASI preview1 host for the real benign spike sample.

All callbacks are mocks. The host logs boundary events to a local JSON trace
and never opens a file, starts a process, or contacts the network.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import signal
import struct
import time
from pathlib import Path

import wasmtime

MAX_IOVEC_BYTES = 4096
MAX_PAYLOAD = 512


class ProcExit(Exception):
    def __init__(self, code: int) -> None:
        super().__init__(f"proc_exit({code})")
        self.code = code


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--module", required=True, type=Path)
    parser.add_argument("--sample-id", required=True)
    parser.add_argument("--trace", required=True, type=Path)
    parser.add_argument("--fuel", type=int, default=10_000_000_000)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--clock-step-ns", type=int, default=1_000_000_000)
    args = parser.parse_args()

    events: list[dict] = []
    fake_clock_ns = 1_700_000_000_000_000_000

    config = wasmtime.Config()
    config.consume_fuel = True
    engine = wasmtime.Engine(config)
    module = wasmtime.Module.from_file(engine, str(args.module))
    store = wasmtime.Store(engine)
    store.set_fuel(args.fuel)
    linker = wasmtime.Linker(engine)

    def on_timeout(signum, frame):
        raise TimeoutError(f"wall-clock timeout exceeded ({args.timeout} seconds)")

    def get_memory(caller):
        memory = caller.get("memory")
        if memory is None:
            raise RuntimeError("module has no exported memory")
        return memory

    def read_memory(caller, ptr: int, length: int) -> bytes:
        memory = get_memory(caller)
        return bytes(memory.read(store, ptr, ptr + length))

    def write_memory(caller, ptr: int, data: bytes) -> None:
        get_memory(caller).write(store, data, ptr)

    def write_u32(caller, ptr: int, value: int) -> None:
        write_memory(caller, ptr, struct.pack("<I", value & 0xFFFFFFFF))

    def write_u64(caller, ptr: int, value: int) -> None:
        write_memory(caller, ptr, struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF))

    def record(name: str, category: str, arguments: dict, payload: str | None = None) -> None:
        events.append({
            "seq": len(events) + 1,
            "import": f"wasi_snapshot_preview1.{name}",
            "category": category,
            "args": arguments,
            "payload": payload,
        })

    def args_sizes_get(caller, argc_ptr: int, size_ptr: int) -> int:
        write_u32(caller, argc_ptr, 0)
        write_u32(caller, size_ptr, 0)
        record("args_sizes_get", "process_environment", {
            "argc_ptr": argc_ptr, "size_ptr": size_ptr,
        })
        return 0

    def args_get(caller, argv_ptr: int, argv_buf_ptr: int) -> int:
        record("args_get", "process_environment", {
            "argv_ptr": argv_ptr, "argv_buf_ptr": argv_buf_ptr,
        })
        return 0

    def clock_time_get(caller, clock_id: int, precision: int, time_ptr: int) -> int:
        nonlocal fake_clock_ns
        fake_clock_ns += args.clock_step_ns
        write_u64(caller, time_ptr, fake_clock_ns)
        record("clock_time_get", "clock", {
            "clock_id": clock_id,
            "precision": precision,
            "time_ptr": time_ptr,
            "synthetic_time_ns": fake_clock_ns,
        })
        return 0

    def fd_close(caller, fd: int) -> int:
        record("fd_close", "descriptor_management", {"fd": fd})
        return 0

    def fd_fdstat_get(caller, fd: int, stat_ptr: int) -> int:
        write_memory(caller, stat_ptr, b"\x00" * 24)
        record("fd_fdstat_get", "descriptor_metadata", {
            "fd": fd, "stat_ptr": stat_ptr,
        })
        return 0

    def fd_seek(caller, fd: int, offset: int, whence: int, new_offset_ptr: int) -> int:
        write_u64(caller, new_offset_ptr, 0)
        record("fd_seek", "descriptor_management", {
            "fd": fd, "offset": offset, "whence": whence,
        })
        return 0

    def fd_write(caller, fd: int, iovs: int, iovs_len: int, nwritten_ptr: int) -> int:
        chunks: list[bytes] = []
        captured = 0
        total = 0
        for index in range(iovs_len):
            iovec = read_memory(caller, iovs + index * 8, 8)
            ptr, length = struct.unpack("<II", iovec)
            total += length
            if captured < MAX_PAYLOAD:
                chunk = read_memory(caller, ptr, min(length, MAX_IOVEC_BYTES))
                take = min(len(chunk), MAX_PAYLOAD - captured)
                chunks.append(chunk[:take])
                captured += take
        write_u32(caller, nwritten_ptr, total)
        payload = b"".join(chunks).decode("utf-8", errors="replace")
        record("fd_write", "stdout_write", {
            "fd": fd, "iovs": iovs, "iovs_len": iovs_len,
            "bytes_reported": total,
        }, payload)
        return 0

    def proc_exit(caller, code: int) -> None:
        record("proc_exit", "process_control", {"code": code})
        raise ProcExit(code)

    i32 = wasmtime.ValType.i32()
    i64 = wasmtime.ValType.i64()
    linker.define_func(
        "wasi_snapshot_preview1", "args_sizes_get",
        wasmtime.FuncType([i32, i32], [i32]), args_sizes_get, access_caller=True,
    )
    linker.define_func(
        "wasi_snapshot_preview1", "args_get",
        wasmtime.FuncType([i32, i32], [i32]), args_get, access_caller=True,
    )
    linker.define_func(
        "wasi_snapshot_preview1", "clock_time_get",
        wasmtime.FuncType([i32, i64, i32], [i32]), clock_time_get, access_caller=True,
    )
    linker.define_func(
        "wasi_snapshot_preview1", "fd_close",
        wasmtime.FuncType([i32], [i32]), fd_close, access_caller=True,
    )
    linker.define_func(
        "wasi_snapshot_preview1", "fd_fdstat_get",
        wasmtime.FuncType([i32, i32], [i32]), fd_fdstat_get, access_caller=True,
    )
    linker.define_func(
        "wasi_snapshot_preview1", "fd_seek",
        wasmtime.FuncType([i32, i64, i32, i32], [i32]), fd_seek, access_caller=True,
    )
    linker.define_func(
        "wasi_snapshot_preview1", "fd_write",
        wasmtime.FuncType([i32, i32, i32, i32], [i32]), fd_write, access_caller=True,
    )
    linker.define_func(
        "wasi_snapshot_preview1", "proc_exit",
        wasmtime.FuncType([i32], []), proc_exit, access_caller=True,
    )

    trace = {
        "sample_id": args.sample_id,
        "module": args.module.name,
        "sha256": sha256_file(args.module),
        "module_modified": False,
        "host_type": "mocked_wasi_preview1",
        "fuel_limit": args.fuel,
        "timeout_seconds": args.timeout,
        "clock_step_ns": args.clock_step_ns,
        "status": "ok",
        "exit_code": None,
        "error": None,
        "events": events,
    }

    started = time.monotonic()
    previous_handler = signal.getsignal(signal.SIGALRM)
    signal.signal(signal.SIGALRM, on_timeout)
    try:
        if args.timeout > 0:
            signal.setitimer(signal.ITIMER_REAL, args.timeout)
        instance = linker.instantiate(store, module)
        start = instance.exports(store)["_start"]
        trace["return_value"] = start(store)
    except ProcExit as exc:
        trace["status"] = "exited"
        trace["exit_code"] = exc.code
    except Exception as exc:
        if events and events[-1]["import"].endswith("proc_exit"):
            trace["status"] = "exited"
            trace["exit_code"] = events[-1]["args"]["code"]
        else:
            trace["status"] = "trap"
            trace["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_handler)
        trace["elapsed_ms"] = round((time.monotonic() - started) * 1000, 3)
        trace["fuel_remaining"] = store.get_fuel()

    args.trace.parent.mkdir(parents=True, exist_ok=True)
    args.trace.write_text(json.dumps(trace, indent=2) + "\n", encoding="utf-8")
    print(
        f"{args.sample_id}: status={trace['status']} "
        f"events={len(events)} fuel_remaining={trace['fuel_remaining']}"
    )
    return 0 if trace["status"] in {"ok", "exited"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
