#!/usr/bin/env python3
"""Recover fake documentation-range IP indicators from WAT data segments.

This is a static reverse-engineering exercise for inert lab modules. It reads
data segments, tries single-byte XOR keys, and reports only IPv4 strings in
documentation or RFC 1918 private ranges used by the lab. It never connects to
any address.
"""
from __future__ import annotations

import re
from pathlib import Path

root = Path(__file__).resolve().parent

DATA_LINE = re.compile(r'\(data\s+\(i32\.const\s+(\d+)\)\s+"([^"]*)"\)')
IPV4 = re.compile(r"(?<!\d)((?:\d{1,3}\.){3}\d{1,3})(?!\d)")


def decode_wat_string(text: str) -> bytes:
    output = bytearray()
    index = 0
    while index < len(text):
        if text[index] == "\\" and index + 2 < len(text):
            output.append(int(text[index + 1:index + 3], 16))
            index += 3
        else:
            output.append(ord(text[index]))
            index += 1
    return bytes(output)


def lab_range_ip(candidate: str) -> bool:
    parts = candidate.split(".")
    if len(parts) != 4 or not all(part.isdigit() for part in parts):
        return False
    documentation = (
        candidate.startswith("192.0.2.")
        or candidate.startswith("198.51.100.")
        or candidate.startswith("203.0.113.")
    )
    first, second = int(parts[0]), int(parts[1])
    private = first == 10 or (first == 172 and 16 <= second <= 31) or (
        first == 192 and second == 168
    )
    return documentation or private


def main() -> int:
    findings = []

    def add_finding(name, line_number, offset, candidate, key, transform) -> None:
        marker = (name, candidate, transform)
        existing = {
            (item["name"], item["candidate"], item["transform"])
            for item in findings
        }
        if lab_range_ip(candidate) and marker not in existing:
            findings.append({
                "name": name,
                "line": line_number,
                "offset": offset,
                "candidate": candidate,
                "key": key,
                "transform": transform,
            })

    for source in sorted((root / "src").glob("*.wat")):
        segments = []
        for line_number, line in enumerate(
            source.read_text(encoding="utf-8").splitlines(), 1
        ):
            match = DATA_LINE.search(line)
            if match:
                segments.append({
                    "line": line_number,
                    "offset": int(match.group(1)),
                    "raw": decode_wat_string(match.group(2)),
                })

        for segment in segments:
            for key in range(1, 256):
                decoded = bytes(byte ^ key for byte in segment["raw"])
                for candidate in IPV4.findall(decoded.decode("ascii", errors="replace")):
                    add_finding(
                        source.name, segment["line"], segment["offset"],
                        candidate, key, "XOR",
                    )

        for first, second in zip(segments, segments[1:]):
            if first["offset"] + len(first["raw"]) != second["offset"]:
                continue
            combined = first["raw"] + second["raw"]
            for key in range(1, 256):
                decoded = bytes(byte ^ key for byte in combined[::-1])
                for candidate in IPV4.findall(decoded.decode("ascii", errors="replace")):
                    add_finding(
                        source.name, first["line"], first["offset"],
                        candidate, key, "reverse+XOR",
                    )

    if not findings:
        print("No documentation-range IP-like indicators found.")
        return 0

    print("Recovered fake endpoint indicators:")
    for item in findings:
        print(
            f"  {item['name']}:{item['line']} data offset {item['offset']} "
            f"{item['transform']} 0x{item['key']:02x} -> {item['candidate']}"
        )
    print("Addresses are lab-only examples and no connection is attempted.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
