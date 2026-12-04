# Hardened twin for the RDP check: FreeRDP's shadow server restricted to NLA
# (CredSSP). It shares an empty virtual X display (Xvfb); no accounts exist,
# so nobody can log in. Only the security negotiation is ever exercised.
FROM debian:12.13-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends freerdp2-shadow-x11 xvfb \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home rdp \
    && mkdir -m 1777 /tmp/.X11-unix
COPY start-shadow.sh /usr/local/bin/start-shadow.sh
USER rdp
ENV DISPLAY=:0
# start-shadow.sh starts Xvfb and waits until it accepts clients (-displayfd).
CMD ["sh", "/usr/local/bin/start-shadow.sh"]
