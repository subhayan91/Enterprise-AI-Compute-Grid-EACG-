# Endpoint app plus engine in one container, for always-on private-cloud nodes.
# NVIDIA: build with --build-arg ENGINE=ghcr.io/ggml-org/llama.cpp:server-cuda-b13741
ARG ENGINE=ghcr.io/ggml-org/llama.cpp:server-b13741
FROM ${ENGINE}
USER root
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv \
 && rm -rf /var/lib/apt/lists/*
COPY pyproject.toml README.md /src/
COPY eacg /src/eacg
RUN python3 -m venv /opt/eacg && /opt/eacg/bin/pip install --no-cache-dir /src && rm -rf /src \
 && useradd --uid 10001 --no-create-home eacg \
 && install -d -o eacg -g eacg -m 700 /data
USER eacg
ENV EACG_HOME=/data EACG_ENGINE=native EACG_DEDICATED=1 PYTHONUNBUFFERED=1 \
    EACG_LLAMA_SERVER=/app/llama-server
VOLUME /data
HEALTHCHECK NONE
ENTRYPOINT ["/opt/eacg/bin/eacg-agent"]
CMD ["run"]
