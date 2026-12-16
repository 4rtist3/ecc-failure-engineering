# Python lab toolchain image (ecclab/lab). Bakes interpreter + locked dependencies ONLY.
# Source is bind-mounted at run time (see Makefile `test-py-c`), so code edits never trigger a rebuild.
# Build context: repo root.   docker build -f deploy/docker/lab.Dockerfile -t ecclab/lab .
FROM python:3.12-slim-bookworm

# build-essential: Track F compiles a C timing collector; the headers cover cysignals/fpylll if no wheel exists.
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential pkg-config libgmp-dev libmpfr-dev libpq-dev git ca-certificates procps \
 && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:0.8 /uv /usr/local/bin/uv

ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=0 \
    PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/w \
    MPLCONFIGDIR=/tmp/mpl

WORKDIR /w
# Lockfile only (not the project) => this layer is cached until dependencies change.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-install-project && chmod -R a+rX /opt/venv

# Lab tests write under runs/ and tmp dirs; run as an unprivileged user (override with --user to match the host uid).
# ECCLAB_IMAGE lets tests tell "inside the lab image" (the environment committed artifacts are produced in)
# from a developer host with a different toolchain.
RUN useradd -m -u 1000 lab
ENV ECCLAB_IMAGE=lab
USER lab
CMD ["pytest", "-q"]
