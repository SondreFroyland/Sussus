# Throwaway: the netsvc-rdp-nla image plus tracing tools, for the CI-only failure
# "failed to open display: :0" (PR #10). Not for merging.
FROM debian:12.13-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends freerdp2-shadow-x11 xvfb strace x11-utils procps \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home rdp \
    && mkdir -m 1777 /tmp/.X11-unix
COPY start-debug.sh /usr/local/bin/start-debug.sh
USER rdp
ENV DISPLAY=:0
CMD ["sh", "/usr/local/bin/start-debug.sh"]
