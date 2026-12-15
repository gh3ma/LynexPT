# syntax=docker/dockerfile:1
#
# LynexPT container image: web UI, REST API, importers, deduplication and
# reporting. External scanners (nmap, subfinder, httpx, nuclei, ffuf) are NOT
# bundled; pipeline stages whose tool is missing are skipped and logged as such.
# See docs/installation.md for how to provide them.

ARG PYTHON_VERSION=3.12
ARG UV_VERSION=0.12.19

FROM ghcr.io/astral-sh/uv:${UV_VERSION} AS uv

FROM python:${PYTHON_VERSION}-slim AS runtime

LABEL org.opencontainers.image.title="LynexPT" \
      org.opencontainers.image.description="AI-assisted security assessment framework for authorized testing" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/gh3ma/LynexPT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/app/.venv \
    PATH="/app/.venv/bin:${PATH}"

WORKDIR /app

COPY --from=uv /uv /usr/local/bin/uv

# Dependencies first (cached layer), resolved strictly from the lockfile.
COPY pyproject.toml uv.lock README.md LICENSE NOTICE ./
RUN uv sync --frozen --no-dev --no-install-project

# Application code.
COPY lynexpt/ ./lynexpt/
COPY alembic/ ./alembic/
COPY alembic.ini ./
RUN uv sync --frozen --no-dev

# Unprivileged runtime user; data and reports are the only writable paths.
RUN groupadd --system --gid 10001 lynexpt \
 && useradd --system --uid 10001 --gid lynexpt --home-dir /app --shell /usr/sbin/nologin lynexpt \
 && mkdir -p /app/data /app/reports \
 && chown -R lynexpt:lynexpt /app/data /app/reports

USER lynexpt

# Inside the container the server must listen on all container interfaces so
# the published port works. Keep the port published on 127.0.0.1 only (see
# docker-compose.yml); LynexPT has no authentication.
ENV HOST=0.0.0.0 \
    PORT=8000 \
    ALLOWED_HOSTS=127.0.0.1,localhost

EXPOSE 8000
VOLUME ["/app/data", "/app/reports"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).status == 200 else 1)"]

CMD ["lynexpt", "web", "--host", "0.0.0.0", "--port", "8000"]
