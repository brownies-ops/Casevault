# syntax=docker/dockerfile:1
# Base image is pinned by tag. For a production build, pin by digest as well:
#   docker buildx imagetools inspect python:3.12-slim-bookworm
ARG PYTHON_IMAGE=python:3.12-slim-bookworm

# ---------- build stage: dependencies only (never ships) ----------
FROM ${PYTHON_IMAGE} AS builder
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
WORKDIR /build
COPY requirements.lock .
# --require-hashes: every package, including transitive ones, must match a recorded SHA-256.
RUN pip install --require-hashes -r requirements.lock

# ---------- runtime stage ----------
FROM ${PYTHON_IMAGE} AS runtime
ARG GIT_SHA=unknown
LABEL org.opencontainers.image.title="CaseVault" \
      org.opencontainers.image.revision="${GIT_SHA}"
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    EVIDENCE_ROOT=/data/evidence
# Apply Debian security fixes released since the base image was built (e.g. CVE-2025-6020 in libpam).
# Trade-off: builds are not bit-for-bit reproducible over time; the Trivy scan in CI is the check.
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*


# Unprivileged system user with no login shell. Only /data is writable by it.
RUN groupadd --system --gid 10001 casevault \
 && useradd --system --uid 10001 --gid casevault --no-create-home --shell /usr/sbin/nologin casevault \
 && mkdir -p /data/evidence \
 && chown -R casevault:casevault /data

COPY --from=builder /opt/venv /opt/venv
WORKDIR /app
# Explicit copies (no "COPY . ."): secrets, tests, docs and git history can never end up in the image.
# Code is owned by root, so the application cannot modify its own source at runtime.
COPY manage.py ./
COPY config ./config
COPY accounts ./accounts
COPY audit ./audit
COPY cases ./cases
COPY templates ./templates

USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz/', timeout=3).status == 200 else 1)"
CMD ["gunicorn", "config.wsgi:application", "--bind", "0.0.0.0:8000", "--workers", "3", \
     "--worker-tmp-dir", "/dev/shm", "--access-logfile", "-", "--error-logfile", "-"]
