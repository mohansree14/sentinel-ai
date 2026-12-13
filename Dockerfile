# Multi-stage build: deps resolved with uv, slim runtime, non-root user.
FROM python:3.13-slim AS builder
COPY --from=ghcr.io/astral-sh/uv:0.7.3 /uv /bin/uv
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
COPY knowledge ./knowledge
RUN uv sync --frozen --no-dev
# Bake a reproducible (seeded) model into the image; prints held-out metrics in build logs.
RUN .venv/bin/python -m sentinel.detector --train
# Bake the embedding model too, so containers start offline and fast.
RUN .venv/bin/python -c "from sentinel.rag import embeddings; embeddings()"

FROM python:3.13-slim
RUN useradd --create-home app
WORKDIR /app
COPY --from=builder --chown=app:app /app /app
ENV PATH="/app/.venv/bin:$PATH"
USER app
EXPOSE 8000
HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')"
CMD ["uvicorn", "sentinel.api:app", "--host", "0.0.0.0", "--port", "8000"]
