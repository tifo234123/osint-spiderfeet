# syntax=docker/dockerfile:1
# Build context: the repository root (docker build -f apps/api/Dockerfile .)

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

# Dependencies first, so a source-only change reuses this layer.
COPY packages/shared /app/packages/shared
COPY apps/api/pyproject.toml apps/api/uv.lock /app/apps/api/
RUN cd /app/apps/api && uv sync --frozen --no-install-project

COPY apps/api /app/apps/api
RUN cd /app/apps/api && uv sync --frozen \
    && rm /usr/local/bin/uv

WORKDIR /app/apps/api
USER appuser

EXPOSE 8000

CMD ["uvicorn", "sentinelforge_api.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
