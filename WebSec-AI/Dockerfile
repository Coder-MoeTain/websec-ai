# Keep the CPU console last so plain `docker build .` builds it by default.
FROM python:3.12-slim-bookworm AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    WEBSEC_HOME=/app \
    WEBSEC_PASSIVE_DB=/var/lib/websec/passive/assessments.sqlite3 \
    PIP_NO_CACHE_DIR=1

# Docker copies this owned subdirectory into a new volume mounted at its parent.
RUN useradd --create-home --uid 10001 --user-group websec \
    && install -d -m 0700 -o websec -g websec /var/lib/websec/passive

WORKDIR /app

FROM base AS passive-worker
# The offline import and correlation worker only uses the standard library.
COPY src/ ./src/
RUN python -m src.pilot.passive_cli --help > /dev/null
USER websec
CMD ["python", "-m", "src.pilot.passive_cli", "worker"]

FROM base AS console
RUN install -d -o websec -g websec /app/data/splits /app/data/raw \
    /app/data/external /app/models /app/reports /app/logs \
    /app/datasets/raw /app/datasets/processed /app/datasets/normalized \
    /app/datasets/annotations /app/datasets/training /app/datasets/validation \
    /app/datasets/testing /app/datasets/metadata /app/datasets/reports \
    && chown websec:websec /app/data /app/datasets

# Only fetch the CPU wheel from the PyTorch index. Resolve its dependencies
# with the console requirements on the normal package index.
RUN python -m pip install --no-deps 'torch>=2.5.1' --index-url https://download.pytorch.org/whl/cpu
COPY requirements.txt ./
RUN python -m pip install -r requirements.txt \
    && python -m pip check

COPY config/ ./config/
COPY configs/ ./configs/
COPY src/ ./src/
COPY research/ ./research/
RUN chown -R websec:websec /app/logs /app/reports /app/src /app/research /app/config /app/configs

USER websec
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/health/ready')"

CMD ["python", "-m", "src.web", "--host", "127.0.0.1", "--port", "8765"]
