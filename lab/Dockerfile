FROM python:3.13-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends wabt \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir wasmtime==48.0.0

WORKDIR /work

COPY . /work

ENTRYPOINT ["/bin/bash"]
