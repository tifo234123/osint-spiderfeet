# syntax=docker/dockerfile:1
# Build context: the repository root (docker build -f apps/worker/Dockerfile .)

FROM ghcr.io/astral-sh/uv:0.13.5 AS uv

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH="/opt/venv/bin:${PATH}"

COPY --from=uv /uv /usr/local/bin/uv

RUN groupadd --system --gid 10001 appuser \
    && useradd --system --uid 10001 --gid appuser --no-create-home --shell /usr/sbin/nologin appuser

WORKDIR /app

COPY packages/shared /app/packages/shared
COPY apps/worker/pyproject.toml apps/worker/uv.lock /app/apps/worker/
RUN cd /app/apps/worker && uv sync --frozen --no-install-project

COPY apps/worker /app/apps/worker
RUN cd /app/apps/worker && uv sync --frozen \
    && rm /usr/local/bin/uv

WORKDIR /app/apps/worker
USER appuser

CMD ["celery", "-A", "sentinelforge_worker.celery_app", "worker", "--loglevel=INFO"]
