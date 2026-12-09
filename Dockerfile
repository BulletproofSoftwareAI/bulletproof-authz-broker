# Agent Authorization Broker (PDP). Non-root; dependencies hash-pinned; base pinned by digest.
# python:3.12-slim-trixie (multi-arch index digest, 2026-12-09)
ARG BASE=python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

FROM ${BASE} AS deps
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
COPY requirements.txt /tmp/requirements.txt
RUN python -m venv /opt/aab \
 && /opt/aab/bin/pip install --require-hashes --only-binary=:all: -r /tmp/requirements.txt

FROM ${BASE}
# Pick up any Debian security fixes published since the base image was built.
# Base-OS HIGHs with no upstream fix are listed in docs/SECURITY-ACCEPTED-RISK.md.
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10001 --home-dir /var/lib/aab --create-home --shell /usr/sbin/nologin aab
COPY --from=deps /opt/aab /opt/aab
COPY src /app/src
ENV PATH=/opt/aab/bin:$PATH \
    PYTHONPATH=/app/src \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AAB_LEDGER_PATH=/var/lib/aab/ledger.db
USER aab
WORKDIR /var/lib/aab
VOLUME ["/var/lib/aab"]
EXPOSE 8440
HEALTHCHECK --interval=30s --timeout=3s CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8440/health', timeout=2).status == 200 else 1)"]
# Mount the key, policy and tokens read-only, e.g. at /etc/aab, and set
# AAB_SIGNING_KEY, AAB_POLICY and AAB_TOKENS_FILE.
ENTRYPOINT ["python", "-m", "aab"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8440"]
