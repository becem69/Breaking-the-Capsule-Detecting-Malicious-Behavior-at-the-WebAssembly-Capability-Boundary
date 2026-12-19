#!/usr/bin/env python3
"""Build a static capability summary for the pinned real WASI sample."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

SECTION_HEADER = re.compile(r"^(Import|Function|Memory|Export|Data)\[(\d+)\]:")
TYPE_HEADER = re.compile(r"^Type\[(\d+)\]:")
TYPE_LINE = re.compile(r"^-\s+type\[(\d+)\] (.+)$")
IMPORT_LINE = re.compile(
    r"^-\s+func\[\d+\] sig=(\d+) <[^>]*> <- (\S+)\.(\S+)\s*$"
)
EXPORT_LINE = re.compile(
    r'^-\s+(?:func|memory|global|table)\[\d+\](?: <[^>]*>)? -> "([^"]+)"$'
)
MEMORY_LINE = re.compile(r"^-\s+memory\[\d+\] pages: initial=(\d+)")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_command(argv: list[str]) -> tuple[int, str, str]:
    result = subprocess.run(argv, capture_output=True, text=True)
    return result.returncode, result.stdout, result.stderr


def parse_objdump(text: str) -> dict:
    counts = {"import": 0, "function": 0, "memory": 0, "export": 0, "data": 0}
    types: dict[str, str] = {}
    imports: list[dict] = []
    exports: list[str] = []
    memory_pages: list[int] = []
    in_types = False

    for line in text.splitlines():
        stripped = line.strip()
        header = SECTION_HEADER.match(stripped)
        if header:
            counts[header.group(1).lower()] = int(header.group(2))
            in_types = False
            continue

        if TYPE_HEADER.match(stripped):
            in_types = True
            continue

        type_match = TYPE_LINE.match(stripped)
        if in_types and type_match:
            types[type_match.group(1)] = type_match.group(2)
            continue

        import_match = IMPORT_LINE.match(stripped)
        if import_match:
            sig, module_name, function_name = import_match.groups()
            imports.append({
                "module": module_name,
                "name": function_name,
                "signature_index": int(sig),
                "signature": types.get(sig, ""),
            })
            continue

        export_match = EXPORT_LINE.match(stripped)
        if export_match:
            exports.append(export_match.group(1))
            continue

        memory_match = MEMORY_LINE.match(stripped)
        if memory_match:
            memory_pages.append(int(memory_match.group(1)))

    return {
        "sections": counts,
        "types": types,
        "imports": imports,
        "exports": exports,
        "memory_initial_pages": memory_pages,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--module", required=True, type=Path)
    parser.add_argument("--sample-id", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    code, stdout, stderr = run_command(["wasm-tools", "validate", str(args.module)])
    validation = {
        "passed": code == 0,
        "stdout": stdout.strip(),
        "stderr": stderr.strip(),
    }

    code, stdout, stderr = run_command(["wasm-objdump", "-x", str(args.module)])
    if code != 0:
        raise RuntimeError(f"wasm-objdump failed: {stderr.strip()}")

    summary = {
        "sample_id": args.sample_id,
        "module": args.module.name,
        "sha256": sha256_file(args.module),
        "size_bytes": args.module.stat().st_size,
        "validation": validation,
        **parse_objdump(stdout),
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(
        f"{args.sample_id}: validation={validation['passed']} "
        f"imports={summary['sections']['import']} "
        f"exports={summary['sections']['export']} "
        f"memory={summary['sections']['memory']}"
    )
    return 0 if validation["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
