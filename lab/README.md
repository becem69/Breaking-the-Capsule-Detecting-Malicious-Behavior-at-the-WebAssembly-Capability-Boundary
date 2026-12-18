# Inert Synthetic WASM Lab

This directory contains the practical component for the capability-boundary paper. Every module is an inert proof of concept. None of the modules contains operational malware, real command and control, real exfiltration, real mining, credential theft, persistence, or uncontrolled filesystem or network access.

The modules model suspicious capability patterns through mocked imports in a custom `lab` namespace. This models a WASI-style boundary without exposing real WASI resources. Docker is used for reproducibility and containment, not to make the samples harmful.

## Layout

- `src/`: WAT sources for the synthetic modules.
- `out/`: generated WASM binaries and hashes.
- `traces/`: observed boundary-event traces.
- `host_harness.py`: instrumented host that logs every mocked import call.
- `extract_features.py`: builds a static and dynamic capability feature table.
- `features.csv`: generated capability-boundary features for baseline experiments.
- `detect.py`: small rule-based detector demo over the feature table.
- `detections.csv`: generated decisions and explanations.
- `recover_ioc.py`: static IOC-recovery exercise for fake encoded endpoints.
- `DETECTION.md`: short explanation of the lab detection logic and its limits.
- `expected_traces.json`: expected import sequences and payload markers.
- `build.sh`: builds WAT into WASM and records SHA-256 hashes.
- `run_all.sh`: builds, runs every module, and validates observed traces.
- `manifest.csv`: metadata using the Part 5 label vocabulary.
- `Dockerfile`: minimal runtime image for reproducible execution.
- `intro_demo.sh` and `INTRO.md`: a five-step beginner walkthrough using one module.

## Commands

Build and validate locally:

```bash
cd /home/becem69/research/lab
./run_all.sh
```

Run inside Docker with no network access. From the repository root:

```bash
docker build -t wasm-cap-boundary-lab ./lab
docker run --rm --network none \
  --memory 512m --cpus 1 \
  -v "$PWD/lab":/work -w /work \
  wasm-cap-boundary-lab ./run_all.sh
```

## Safety notes

- `canary_read` returns fixed dummy bytes from the host. It never opens a file.
- `mock_send` writes the payload only to the local trace JSON. It never opens a socket.
- `work_tick` records a bounded loop step. It never connects to a mining pool or wallet.
- `mock_connect` logs a lab-only endpoint string to the trace JSON. It never opens a socket.
- `emit_marker` and `log_event` write only to the local trace JSON.
- `SYN-OBFIOC-001` is an inert obfuscated variant using split data segments and layered encoding.
- Fuel limits and a harness wall-clock timeout bound every run.

Generated binaries and traces are ignored by git. The WAT sources and metadata are kept for reproducibility.
