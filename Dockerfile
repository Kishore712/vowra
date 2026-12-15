# syntax=docker/dockerfile:1.7
# Vowra image: one wheel, two roles. The default command runs a node; run
# `vowra-relay` for the relay. A wheel in a virtualenv on a slim base, as an
# unprivileged user. Build with:
#   docker build -t vowra:dev .

ARG PYTHON_VERSION=3.12

# ---------------------------------------------------------------- build
FROM python:${PYTHON_VERSION}-slim-bookworm AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
WORKDIR /src
RUN python -m venv /opt/venv && /opt/venv/bin/pip install --upgrade pip build
COPY pyproject.toml README.md ./
COPY src ./src
RUN /opt/venv/bin/python -m build --wheel --outdir /dist \
 && /opt/venv/bin/pip uninstall -y build \
 && /opt/venv/bin/pip install /dist/*.whl \
 && /opt/venv/bin/python -m pip uninstall -y pip setuptools \
 && find /opt/venv -name '__pycache__' -prune -exec rm -rf {} +

# -------------------------------------------------------------- runtime
FROM python:${PYTHON_VERSION}-slim-bookworm AS runtime
LABEL org.opencontainers.image.title="vowra" \
      org.opencontainers.image.description="Vowra: end-to-end encrypted contacts and inboxes for AI agents" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/Kishore712/vowra"

# Debian security updates, then no package tooling at runtime: Vowra needs
# neither pip nor setuptools, and removing them removes their CVEs too.
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/* \
 && python -m pip uninstall -y pip setuptools wheel \
 && rm -rf /root/.cache

RUN groupadd --system --gid 10001 vowra \
 && useradd --system --uid 10001 --gid vowra --home-dir /nonexistent --shell /usr/sbin/nologin vowra \
 && mkdir -p /data && chown vowra:vowra /data && chmod 0700 /data

COPY --from=build /opt/venv /opt/venv

ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VOWRA_BIND=0.0.0.0 \
    VOWRA_PORT=8791 \
    VOWRA_DATA_DIR=/data \
    VOWRA_RELAY_DB=/data/relay.db

USER 10001:10001
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8790 8791

# The health check calls from inside the container, so a node's
# VOWRA_ALLOWED_HOSTS must include 127.0.0.1:PORT (the deployments set it).
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import os,urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ['VOWRA_PORT'], timeout=2).status == 200 else 1)"]

CMD ["vowra-node"]
