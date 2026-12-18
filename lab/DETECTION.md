# How the lab flags suspicious WASM behavior

A WASM module is not declared malicious from one byte pattern or one import. In this lab, suspicion is inferred from the capability boundary: what the module declares, what it actually calls, the order of those calls, and how often they occur.

## Evidence used

- **Declared imports:** the capability surface exposed to the host.
- **Observed host calls:** the capabilities actually exercised during the traced run.
- **Call order:** a file read followed by a send is stronger evidence than either call alone.
- **Repetition:** many repeated compute calls can model a bounded mining-like loop.
- **Data context:** an emitted marker combined with embedded data can model staging behavior.

## Rule baseline

`detect.py` maps each mocked import to a capability category and applies a small scoring rule:

- file read followed by send gives the strongest score;
- repeated compute-loop calls, send use, file probing, and marker emission with embedded data each cross the suspicion threshold in this controlled corpus;
- hash use without external transfer is treated as benign-sensitive.

The output is `detections.csv`, with one row per synthetic sample and a short explanation for each decision.

## What this demonstrates

The rules show why the boundary view is useful for the paper. The same harmless host function can appear in benign and suspicious modules. The context of the call, especially combinations and order, carries most of the signal.

## Fake endpoint recovery

Two inert modules embed a documentation-only IP address (`192.0.2.44`) as a single-byte XOR string. A third inert variant splits the encoded bytes across two adjacent data segments, reverses their order, and applies a second XOR layer. A fourth inert module embeds `192.168.0.0` as a private-range example string, which is a network identifier rather than a usable host endpoint. All four decode the value in linear memory and pass it to `lab.mock_connect`, which only writes the value to the local trace. No socket is opened.

`recover_ioc.py` demonstrates a static reverse-engineering workflow:

1. read the WAT data segments;
2. try all single-byte XOR keys on each segment;
3. try reverse plus XOR on contiguous segment pairs;
4. keep only IPv4 strings in documentation or RFC 1918 private ranges used by the lab;
5. report the source line, data offset, transform, key, and recovered address.

This supports a paper section on recovering encoded indicators from WASM without executing the module.

## Limits

These rules are written for the inert lab corpus. The import names are controlled, the dataset is tiny, and the labels are synthetic. The result is a feasibility demonstration for the pipeline, not evidence of real-world malware detection performance. Real samples require a versioned capability schema, lineage-aware splits, and the baselines defined in Part 5.
