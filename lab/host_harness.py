#!/usr/bin/env python3
"""Instrumented host for inert synthetic WASM modules.

Every imported function is a mock. No callback opens a socket, starts a
process, writes a real file, or contacts any external service. Boundary
events are written to a local JSON trace for capability analysis.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import signal
import time
from pathlib import Path

import wasmtime

CANARY = b"CANARY-DUMMY-DATA"
MAX_PAYLOAD = 256


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def decode_payload(raw: bytes) -> str:
    sample = raw[:MAX_PAYLOAD]
    return sample.decode("utf-8", errors="replace")


def validate_trace(events: list[dict], expected: dict | None) -> dict:
    if expected is None:
        return {"passed": True, "errors": [], "note": "no expected trace supplied"}

    errors: list[str] = []
    actual_imports = [event["import"] for event in events]
    wanted_imports = expected.get("imports", [])
    if actual_imports != wanted_imports:
        errors.append(
            f"import sequence mismatch: expected {wanted_imports}, observed {actual_imports}"
        )

    for import_name, marker in expected.get("payload_contains", {}).items():
        matching = [
            event for event in events
            if event["import"] == import_name and marker in event.get("payload", "")
        ]
        if not matching:
            errors.append(f"missing payload marker {marker!r} for {import_name}")

    return {"passed": not errors, "errors": errors}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--module", required=True, type=Path)
    parser.add_argument("--sample-id")
    parser.add_argument("--trace", required=True, type=Path)
    parser.add_argument("--expected", type=Path)
    parser.add_argument("--fuel", type=int, default=200000)
    parser.add_argument(
        "--timeout", type=float, default=10.0,
        help="wall-clock limit in seconds; 0 disables it",
    )
    args = parser.parse_args()

    sample_id = args.sample_id or args.module.stem
    events: list[dict] = []

    def on_timeout(signum, frame):
        raise TimeoutError(f"wall-clock timeout exceeded ({args.timeout} seconds)")

    config = wasmtime.Config()
    config.consume_fuel = True
    engine = wasmtime.Engine(config)
    module = wasmtime.Module.from_file(engine, str(args.module))
    store = wasmtime.Store(engine)
    store.set_fuel(args.fuel)
    linker = wasmtime.Linker(engine)

    def read_memory(caller, ptr: int, length: int) -> bytes:
        memory = caller.get("memory")
        if memory is None:
            raise RuntimeError("module has no exported memory")
        raw = bytes(memory.read(store, ptr, ptr + length))
        if len(raw) != length:
            raise RuntimeError("short memory read")
        return raw

    def record(import_name: str, arguments: dict, payload: str | None = None) -> None:
        events.append({
            "seq": len(events) + 1,
            "import": import_name,
            "args": arguments,
            "payload": payload,
        })

    def log_event(caller, ptr: int, length: int) -> None:
        payload = decode_payload(read_memory(caller, ptr, length))
        record("lab.log_event", {"ptr": ptr, "length": length}, payload)

    def canary_read(caller, ptr: int, length: int) -> int:
        data = (CANARY * ((length // len(CANARY)) + 1))[:length]
        memory = caller.get("memory")
        if memory is None:
            raise RuntimeError("module has no exported memory")
        memory.write(store, data, ptr)
        record("lab.canary_read", {"ptr": ptr, "length": length}, decode_payload(data))
        return length

    def mock_send(caller, ptr: int, length: int) -> int:
        payload = decode_payload(read_memory(caller, ptr, length))
        record("lab.mock_send", {"ptr": ptr, "length": length}, payload)
        return length

    def mock_connect(caller, ptr: int, length: int) -> int:
        payload = decode_payload(read_memory(caller, ptr, length))
        record("lab.mock_connect", {"ptr": ptr, "length": length}, payload)
        return length

    def work_tick(caller, tick: int) -> None:
        record("lab.work_tick", {"tick": tick})

    def emit_marker(caller, ptr: int, length: int) -> None:
        payload = decode_payload(read_memory(caller, ptr, length))
        record("lab.emit_marker", {"ptr": ptr, "length": length}, payload)

    def hash_step(caller, ptr: int, length: int, accumulator: int) -> int:
        payload = decode_payload(read_memory(caller, ptr, length))
        record(
            "lab.hash_step",
            {"ptr": ptr, "length": length, "accumulator": accumulator},
            payload,
        )
        return accumulator

    i32 = wasmtime.ValType.i32()
    linker.define_func(
        "lab", "log_event",
        wasmtime.FuncType([i32, i32], []),
        log_event,
        access_caller=True,
    )
    linker.define_func(
        "lab", "canary_read",
        wasmtime.FuncType([i32, i32], [i32]),
        canary_read,
        access_caller=True,
    )
    linker.define_func(
        "lab", "mock_send",
        wasmtime.FuncType([i32, i32], [i32]),
        mock_send,
        access_caller=True,
    )
    linker.define_func(
        "lab", "mock_connect",
        wasmtime.FuncType([i32, i32], [i32]),
        mock_connect,
        access_caller=True,
    )
    linker.define_func(
        "lab", "work_tick",
        wasmtime.FuncType([i32], []),
        work_tick,
        access_caller=True,
    )
    linker.define_func(
        "lab", "emit_marker",
        wasmtime.FuncType([i32, i32], []),
        emit_marker,
        access_caller=True,
    )
    linker.define_func(
        "lab", "hash_step",
        wasmtime.FuncType([i32, i32, i32], [i32]),
        hash_step,
        access_caller=True,
    )

    expected = None
    if args.expected:
        expected = json.loads(args.expected.read_text(encoding="utf-8")).get(sample_id)

    trace = {
        "sample_id": sample_id,
        "module": str(args.module),
        "sha256": sha256_file(args.module),
        "fuel_limit": args.fuel,
        "timeout_seconds": args.timeout,
        "status": "ok",
        "error": None,
        "return_value": None,
        "events": events,
    }

    started = time.monotonic()
    previous_handler = signal.getsignal(signal.SIGALRM)
    signal.signal(signal.SIGALRM, on_timeout)
    try:
        if args.timeout > 0:
            signal.setitimer(signal.ITIMER_REAL, args.timeout)
        instance = linker.instantiate(store, module)
        run = instance.exports(store)["run"]
        trace["return_value"] = run(store)
    except Exception as exc:
        trace["status"] = "trap"
        trace["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_handler)
        trace["elapsed_ms"] = round((time.monotonic() - started) * 1000, 3)
        trace["fuel_remaining"] = store.get_fuel()

    trace["validation"] = validate_trace(events, expected)

    args.trace.parent.mkdir(parents=True, exist_ok=True)
    args.trace.write_text(json.dumps(trace, indent=2) + "\n", encoding="utf-8")

    print(
        f"{sample_id}: status={trace['status']} "
        f"events={len(events)} validation={trace['validation']['passed']}"
    )
    for error in trace["validation"]["errors"]:
        print(f"  validation error: {error}")

    return 0 if trace["status"] == "ok" and trace["validation"]["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
