# Backend runtime image — FastAPI (uvicorn) and arq worker share this image.
# Base pinned by digest for reproducibility; tag recorded in comment (ADR-010: Python 3.13).

FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3 AS base
# tag: python:3.13-slim-bookworm (resolved 2026-11-30)

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/app/.venv \
    PATH="/app/.venv/bin:/usr/local/bin:${PATH}"

# uv pinned by digest (tag: ghcr.io/astral-sh/uv:0.13.10) — matches the lockfile's producer.
COPY --from=ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f /uv /usr/local/bin/uv

WORKDIR /app

# Dependencies first for layer caching; frozen lockfile, runtime deps only (dev group excluded).
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-project

# Application code last so dependency layers stay cached across app edits.
COPY app ./app

# Migration + ops-script assets: `make migrate` runs alembic INSIDE this image and
# seed-demo runs scripts/seed_demo.py here. Both were broken until P7-04 clean-clone —
# pinned by tests/test_seed_demo.py::test_dockerfile_ships_migration_and_script_assets.
COPY alembic.ini ./alembic.ini
COPY migrations ./migrations
COPY scripts ./scripts
# KI-001: uvicorn's own loggers (incl. ASGI tracebacks) must use the JSON formatter —
# pinned by tests/test_logging.py::test_api_image_ships_and_uses_uvicorn_log_config.
COPY uvicorn_log_config.json ./uvicorn_log_config.json

# Non-root runtime user (least privilege; nothing in the container needs to write).
# P9-07: /ingest-status is pre-created + runtime-user-owned BEFORE the USER switch so the
# ingest-status named volume (mounted there on the worker service) inherits a WRITABLE
# mount point on first use — an empty named volume takes the image directory's ownership.
RUN mkdir -p /ingest-status && chown 10001:10001 /ingest-status
RUN groupadd --gid 10001 cti && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin cti
USER 10001:10001

EXPOSE 8000

# API default; the worker service overrides with `arq app.workers.settings.WorkerSettings`.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--log-config", "uvicorn_log_config.json"]
