FROM python:3.13-slim

RUN pip install --no-cache-dir wasmtime

WORKDIR /work

COPY . /work

ENTRYPOINT ["/bin/bash"]
