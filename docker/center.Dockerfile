# Command Center
FROM python:3.13-slim
WORKDIR /src
COPY pyproject.toml README.md ./
COPY eacg ./eacg
RUN pip install --no-cache-dir . && rm -rf /src \
 && useradd --uid 10001 --no-create-home eacg \
 && install -d -o eacg -g eacg -m 700 /data
WORKDIR /data
USER eacg
ENV EACG_SERVER_DIR=/data PYTHONUNBUFFERED=1
VOLUME /data
HEALTHCHECK --interval=30s --timeout=8s --start-period=15s CMD ["eacg-center", "health"]
ENTRYPOINT ["eacg-center"]
CMD ["serve"]
