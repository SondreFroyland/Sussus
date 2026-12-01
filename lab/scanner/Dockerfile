# Scanner image for the lab and for CI integration tests. Build context: repo root.
FROM python:3.12-slim-bookworm

RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir uv

WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN uv sync --locked --no-dev

# Unprivileged by default, like a normal install: connect scans, no raw sockets.
RUN useradd --create-home sussus && mkdir /work && chown sussus /work
USER sussus
WORKDIR /work
ENV PATH="/app/.venv/bin:$PATH"
CMD ["sleep", "infinity"]
