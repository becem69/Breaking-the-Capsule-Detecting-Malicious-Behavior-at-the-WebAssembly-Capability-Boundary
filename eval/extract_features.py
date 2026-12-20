#!/usr/bin/env python3
"""Extract frozen B0 to B4 feature vectors from the dataset artifacts.

The script is deliberately deterministic. It reads only local files that are
already in the repository. No module is executed and no network or host effect
is available.
"""
from __future__ import annotations

import csv
import hashlib
import json
import math
import re
import statistics
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVAL = ROOT / "eval"

SECTION_LINE = re.compile(
    r"^\s*([A-Za-z]+)\s+start=0x[0-9a-f]+\s+end=0x[0-9a-f]+\s+"
    r"\(size=0x([0-9a-f]+)\)\s+count:\s*(\d+)"
)
IMPORT_LINE = re.compile(
    r"^\s*-\s+(func|memory|table|global)\[\d+\].*<-\s+(\S+)\.(\S+)\s*$"
)
EXPORT_LINE = re.compile(
    r'^\s*-\s+(func|memory|global|table)\[\d+\](?: <[^>]*>)? -> "([^"]+)"$'
)
MEMORY_LINE = re.compile(r"^\s*-\s+memory\[\d+\] pages: initial=(\d+)")
DISASM_LINE = re.compile(r"^\s*[0-9a-f]+:\s+(?:[0-9a-f]{2}\s+)+\|\s+(.+)$")
CALL_LINE = re.compile(r"\|\s+call\s+\d+\s+<([^>]+)>")
STRING_RUN = re.compile(rb"[ -~]{4,}")

SECTION_NAMES = [
    "Type", "Import", "Function", "Table", "Memory", "Global",
    "Export", "Start", "Elem", "Code", "Data", "Custom",
]
OPCODES = [
    "unreachable", "nop", "block", "loop", "if", "else", "end", "br",
    "br_if", "return", "drop", "select", "call", "call_indirect",
    "local.get", "local.set", "local.tee", "global.get", "global.set",
    "i32.load", "i64.load", "f32.load", "f64.load", "i32.store",
    "i64.store", "f32.store", "f64.store", "memory.size", "memory.grow",
    "i32.const", "i64.const", "f32.const", "f64.const", "i32.eqz",
    "i32.eq", "i32.ne", "i32.lt_s", "i32.gt_s", "i32.and", "i32.or",
    "i32.xor", "i32.shl", "i32.shr_u", "i32.shr_s", "i32.add",
    "i32.sub", "i32.mul", "i64.eqz", "i64.and", "i64.or", "i64.xor",
    "i64.shl", "i64.shr_u", "i64.add", "i64.sub", "i64.mul",
    "f32.add", "f32.sub", "f32.mul", "f64.add", "f64.sub", "f64.mul",
]
SIGNATURE_TOKENS = [
    "coin", "miner", "mining", "pool", "stratum", "crypto", "hash",
    "nonce", "worker", "websocket", "fetch", "xmlhttprequest",
    "sharedarraybuffer", "exec", "spawn", "system", "connect", "socket",
    "send", "recv", "keylog", "password", "credential", "wallet",
]
CAPABILITY_TOKENS = [
    "clock", "time", "fd", "descriptor", "args", "proc", "exit", "random",
    "crypto", "hash", "socket", "connect", "send", "recv", "path",
    "file", "read", "write", "memory", "table", "callback", "syscall",
    "lock", "abort", "network", "worker", "thread",
]
DYNAMIC_EVENTS = [
    "lab.canary_read", "lab.log_event", "lab.mock_send", "lab.work_tick",
    "lab.emit_marker", "lab.hash_step", "lab.mock_connect",
    "wasi_snapshot_preview1.args_get",
    "wasi_snapshot_preview1.args_sizes_get",
    "wasi_snapshot_preview1.clock_time_get",
    "wasi_snapshot_preview1.fd_close",
    "wasi_snapshot_preview1.fd_fdstat_get",
    "wasi_snapshot_preview1.fd_seek",
    "wasi_snapshot_preview1.fd_write",
    "wasi_snapshot_preview1.proc_exit",
]
DYNAMIC_CATEGORIES = [
    "process_environment", "clock", "descriptor_management",
    "descriptor_metadata", "stdout_write", "process_control",
    "file_probe", "sink_send", "sink_connect", "marker", "compute",
    "hash", "log", "unknown",
]
DYNAMIC_BIGRAMS = [
    ("lab.canary_read", "lab.log_event"),
    ("lab.mock_send", "lab.log_event"),
    ("lab.work_tick", "lab.work_tick"),
    ("lab.canary_read", "lab.mock_send"),
]
RESOURCE_MARKERS = [
    "CANARY-DUMMY", "INERT_PAYLOAD", "STAGE_OK", "HASH_OK",
    "192.0.2.44", "192.168.0.0",
]


def run(argv: list[str]) -> str:
    result = subprocess.run(argv, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"command failed: {' '.join(argv)}: {result.stderr.strip()}")
    return result.stdout


def entropy(data: bytes) -> float:
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    if total == 0:
        return 0.0
    return -sum((n / total) * math.log2(n / total) for n in counts if n)


def parse_sections(text: str) -> dict[str, dict]:
    sections: dict[str, dict] = {}
    for line in text.splitlines():
        match = SECTION_LINE.match(line)
        if not match:
            continue
        name, size_hex, count = match.groups()
        sections[name] = {"size": int(size_hex, 16), "count": int(count)}
    return sections


def parse_examine(text: str) -> dict:
    imports: list[dict] = []
    exports: list[dict] = []
    memory_pages: list[int] = []
    for line in text.splitlines():
        imp = IMPORT_LINE.match(line)
        if imp:
            kind, module, name = imp.groups()
            imports.append({"kind": kind, "module": module, "name": name})
            continue
        exp = EXPORT_LINE.match(line)
        if exp:
            exports.append({"kind": exp.group(1), "name": exp.group(2)})
            continue
        mem = MEMORY_LINE.match(line)
        if mem:
            memory_pages.append(int(mem.group(1)))
    return {"imports": imports, "exports": exports, "memory_pages": memory_pages}


def parse_disassembly(text: str) -> dict:
    opcodes: dict[str, int] = {name: 0 for name in OPCODES}
    imported_calls: dict[str, int] = {}
    internal_calls = 0
    indirect_calls = 0
    total = 0
    for line in text.splitlines():
        match = DISASM_LINE.match(line)
        if not match:
            continue
        instruction = match.group(1).strip()
        mnemonic = instruction.split()[0] if instruction else ""
        if mnemonic in opcodes:
            opcodes[mnemonic] += 1
            total += 1
        call = CALL_LINE.search(line)
        if call:
            target = call.group(1)
            if "." in target:
                imported_calls[target] = imported_calls.get(target, 0) + 1
            else:
                internal_calls += 1
        if "call_indirect" in instruction:
            indirect_calls += 1
    return {
        "opcodes": opcodes,
        "opcode_total": total,
        "imported_calls": imported_calls,
        "internal_calls": internal_calls,
        "indirect_calls": indirect_calls,
    }


def static_features(path: Path) -> dict:
    data = path.read_bytes()
    header = run(["wasm-objdump", "-h", str(path)])
    examine = run(["wasm-objdump", "-x", str(path)])
    disasm = run(["wasm-objdump", "-d", str(path)])

    sections = parse_sections(header)
    details = parse_examine(examine)
    calls = parse_disassembly(disasm)
    size = len(data)
    strings = [m.decode("ascii", errors="ignore").lower() for m in STRING_RUN.findall(data)]

    b0: dict[str, float] = {}
    searchable = [i["module"].lower() + "." + i["name"].lower() for i in details["imports"]]
    searchable += [e["name"].lower() for e in details["exports"]]
    for token in SIGNATURE_TOKENS:
        count = sum(s.count(token) for s in searchable)
        count += sum(s.count(token) for s in strings)
        b0[f"sig_{token}"] = float(count)

    b1: dict[str, float] = {
        "file_size": float(size),
        "byte_entropy": entropy(data),
        "section_count": float(len(sections)),
    }
    for name in SECTION_NAMES:
        info = sections.get(name, {"size": 0, "count": 0})
        b1[f"section_{name.lower()}_size_ratio"] = info["size"] / size if size else 0.0
        b1[f"section_{name.lower()}_count"] = float(info["count"])
    for opcode, count in calls["opcodes"].items():
        b1[f"opcode_{opcode.replace('.', '_')}"] = (
            count / calls["opcode_total"] * 1000 if calls["opcode_total"] else 0.0
        )

    imports = details["imports"]
    b2: dict[str, float] = {
        "import_count": float(len(imports)),
        "export_count": float(len(details["exports"])),
        "memory_count": float(sections.get("Memory", {"count": 0})["count"]),
        "memory_pages": float(sum(details["memory_pages"])),
        "function_count": float(sections.get("Function", {"count": 0})["count"]),
        "data_count": float(sections.get("Data", {"count": 0})["count"]),
        "global_count": float(sections.get("Global", {"count": 0})["count"]),
        "element_count": float(sections.get("Elem", {"count": 0})["count"]),
        "table_count": float(sections.get("Table", {"count": 0})["count"]),
        "imported_call_count": float(sum(calls["imported_calls"].values())),
        "distinct_imports_called": float(len(calls["imported_calls"])),
        "internal_call_count": float(calls["internal_calls"]),
        "indirect_call_count": float(calls["indirect_calls"]),
    }
    for kind in ("func", "memory", "table", "global"):
        b2[f"import_kind_{kind}"] = float(sum(i["kind"] == kind for i in imports))
    for kind in ("func", "memory", "global", "table"):
        b2[f"export_kind_{kind}"] = float(sum(e["kind"] == kind for e in details["exports"]))
    for module in ("env", "wasi_snapshot_preview1", "wasi_unstable"):
        b2[f"import_module_{module}"] = float(sum(i["module"] == module for i in imports))
    b2["import_module_other"] = float(
        sum(i["module"] not in {"env", "wasi_snapshot_preview1", "wasi_unstable"} for i in imports)
    )
    import_names = " ".join(i["name"].lower() for i in imports)
    for token in CAPABILITY_TOKENS:
        b2[f"capability_{token}"] = float(import_names.count(token))
    return {"b0": b0, "b1": b1, "b2": b2}


def dynamic_features(events: list[dict]) -> dict:
    result: dict[str, float] = {"event_count": float(len(events))}
    for name in DYNAMIC_EVENTS:
        result[f"event_{name.replace('.', '_')}"] = float(
            sum(e.get("import") == name for e in events)
        )
    for category in DYNAMIC_CATEGORIES:
        result[f"category_{category}"] = float(
            sum(e.get("category") == category for e in events)
        )
    result["distinct_events"] = float(len({e.get("import") for e in events}))

    names = [e.get("import", "") for e in events]
    if names:
        result[f"first_event_{names[0].replace('.', '_')}"] = 1.0
        result[f"last_event_{names[-1].replace('.', '_')}"] = 1.0
    pairs = list(zip(names, names[1:]))
    for first, second in DYNAMIC_BIGRAMS:
        result[f"seq_{first.replace('.', '_')}__{second.replace('.', '_')}"] = float(
            pairs.count((first, second))
        )

    payloads = [str(e.get("payload") or "") for e in events]
    result["payload_count"] = float(sum(bool(p) for p in payloads))
    result["payload_max_length"] = float(max((len(p) for p in payloads), default=0))
    for marker in RESOURCE_MARKERS:
        result[f"marker_{re.sub(r'[^A-Za-z0-9]+', '_', marker)}"] = float(
            sum(marker in p for p in payloads)
        )
    return {"b3": result}


def main() -> int:
    manifest = list(csv.DictReader(
        (ROOT / "datasets/manifest.csv").open(newline="", encoding="utf-8")
    ))
    feature_rows = list(csv.DictReader(
        (ROOT / "datasets/features.csv").open(newline="", encoding="utf-8")
    ))
    by_id = {r["sample_id"]: r for r in feature_rows}

    records = []
    timings = []
    for sample in manifest:
        sid = sample["sample_id"]
        if sid not in by_id:
            continue
        path = ROOT / by_id[sid]["module_path"]
        started = time.perf_counter()
        features = static_features(path)
        static_seconds = time.perf_counter() - started
        data = {
            "sample_id": sid,
            "group": by_id[sid]["group"],
            "label": sample["label"],
            "source_label": sample["source_label"],
            "lineage_id": sample["lineage_id"],
            "sha256": sample["sha256"],
            "actual_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            **features,
        }
        dynamic_seconds = 0.0
        if by_id[sid]["dynamic_available"] == "yes":
            trace_path = None
            if sid.startswith("SYN-"):
                trace_path = ROOT / "lab/traces" / f"{sid}.json"
            elif sid == "BEN-WABT-001":
                trace_path = ROOT / "spike/real-benign/trace.json"
            if trace_path:
                started = time.perf_counter()
                trace = json.loads(trace_path.read_text())
                data.update(dynamic_features(trace.get("events", [])))
                dynamic_seconds = time.perf_counter() - started
        records.append(data)
        timings.append({
            "sample_id": sid,
            "group": by_id[sid]["group"],
            "static_seconds": static_seconds,
            "dynamic_seconds": dynamic_seconds,
            "total_seconds": static_seconds + dynamic_seconds,
        })

    output = EVAL / "extracted_features.json"
    output.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")

    static_values = [t["static_seconds"] for t in timings]
    total_values = [t["total_seconds"] for t in timings]
    timing_output = {
        "note": "Wall-clock measurements of local extraction only. Values vary between runs and are kept out of the deterministic feature file.",
        "units": "seconds",
        "samples": timings,
        "summary": {
            "static_median": statistics.median(static_values),
            "static_min": min(static_values),
            "static_max": max(static_values),
            "total_median": statistics.median(total_values),
            "total_min": min(total_values),
            "total_max": max(total_values),
        },
    }
    (EVAL / "timing.json").write_text(
        json.dumps(timing_output, indent=2) + "\n", encoding="utf-8"
    )
    print(f"Wrote {len(records)} feature records to {output.relative_to(ROOT)}")
    print(f"Wrote timing summary to {(EVAL / 'timing.json').relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
