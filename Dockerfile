# Multi-stage uv build; slim runtime as non-root numeric UID 10001.
# Builder and runtime are pinned to the SAME Debian suite (trixie). python:3.12-slim follows
# Debian stable and moves; naming the suite on both sides
# is what stops an upstream flip from copying a venv across a glibc boundary.
FROM ghcr.io/astral-sh/uv:python3.12-trixie-slim AS builder
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=0
WORKDIR /app
# Deps only -- this layer changes only when pyproject.toml or uv.lock change.
# Needs BuildKit for --mount.
RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    uv sync --locked --no-install-project --no-dev

FROM python:3.12-slim-trixie

# Links the ghcr package to the repo (auto-link on push + permission inheritance).
LABEL org.opencontainers.image.source=https://github.com/jrmatherly/Lockkeep

WORKDIR /app

# Minimal deps: only what's needed to run the app (the venv is built in the builder stage, so
# no pip runs here). Security updates for the base image's OS packages are applied here too --
# without this, an image scanner flags known CVEs in packages that ship with the base image
# itself, not just the ones we explicitly install. curl is for the HEALTHCHECK below.
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH"

# Run as a non-root user -- this container never needs elevated privileges.
# Numeric UID (DL3066) so k8s runAsNonRoot verification can resolve it.
# Ownership is set by COPY --chown, NOT a trailing `chown -R /app`: that would rewrite every
# venv inode into a second layer and roughly double the venv's contribution to pull size. The
# app writes nothing under /app anyway, so a read-only root filesystem works.
RUN useradd --uid 10001 --create-home --shell /bin/false appuser
COPY --from=builder --chown=10001:10001 /app/.venv /app/.venv
COPY LICENSE NOTICE ./
COPY licenses/ ./licenses/
COPY --chown=10001:10001 app/ ./app/
# For SECRETS_DIR. The gateway runs as group 1000, and the setgid bit gives that group to each new
# file. A new named volume takes the owner and the mode from here.
RUN install -d -o 10001 -g 1000 -m 2750 /secrets
USER 10001:10001

EXPOSE 8080

# JSON form (DL3025); sh -c keeps the || exit 1 normalization of curl's exit codes.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/bin/sh", "-c", "curl -f http://localhost:8080/healthz || exit 1"]

CMD ["python", "-m", "app.main"]
