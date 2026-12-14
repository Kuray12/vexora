# syntax=docker/dockerfile:1
FROM ghcr.io/astral-sh/uv:0.12.15 AS uv

FROM python:3.13-slim AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
# Dependencies first for layer caching.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY vexora ./vexora
COPY migrations ./migrations
COPY alembic.ini ./
RUN uv sync --frozen --no-dev

FROM python:3.13-slim AS runtime
# Release version: set by the release build. Empty for builds from source (Quick Install),
# which then report the repository VERSION file (copied from the "repo" context).
ARG VEXORA_VERSION=
LABEL org.opencontainers.image.title="vexora-api"       org.opencontainers.image.vendor="Clarus-IT"       org.opencontainers.image.version="${VEXORA_VERSION}"
ENV VEXORA_VERSION=${VEXORA_VERSION} VEXORA_IMAGE=1 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/app/.venv/bin:$PATH"
RUN groupadd --system --gid 10001 vexora \
    && useradd --system --uid 10001 --gid vexora --home-dir /app --shell /usr/sbin/nologin vexora \
    && install -d -o vexora -g vexora -m 0700 /sandbox
WORKDIR /app
COPY --from=build --chown=vexora:vexora /app /app
COPY --from=repo VERSION /app/VERSION
USER vexora
EXPOSE 8000
# X-Forwarded-For is resolved by the application against VEXORA_TRUSTED_PROXIES;
# uvicorn's own proxy-header handling is disabled so it cannot be spoofed.
CMD ["uvicorn", "vexora.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", \
     "--no-proxy-headers", "--no-server-header"]
