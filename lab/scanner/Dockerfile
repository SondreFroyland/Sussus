# Scanner image for the lab and for CI integration tests. Build context: repo root.
# libatomic1: Playwright's node driver needs it (also to run its own install).
FROM python:3.12-slim-bookworm

RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap libatomic1 \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir uv

WORKDIR /app
# The "browser" extra (Playwright) and its Chromium, for the web stage's DOM checks.
# The browser runs in an empty network namespace: the compose file gives this
# container a seccomp profile that allows unshare (scanner/seccomp.json).
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/playwright
# Dependencies and Chromium before the source: a change in src/ keeps this layer.
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --extra browser --no-install-project \
    && /app/.venv/bin/playwright install --with-deps --no-shell chromium \
    && rm -rf /var/lib/apt/lists/*
COPY README.md ./
COPY src ./src
RUN uv sync --locked --no-dev --extra browser

# Unprivileged by default, like a normal install: connect scans, no raw sockets.
# Audit logs and scan data go to the user's home inside the container. /work is a
# read-only bind mount for input files: its owner on the host is not this user.
RUN useradd --create-home sussus
USER sussus
WORKDIR /home/sussus
ENV PATH="/app/.venv/bin:$PATH"
CMD ["sleep", "infinity"]
