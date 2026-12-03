# Hardened twin for the RDP check: FreeRDP's shadow server restricted to NLA
# (CredSSP). It shares an empty virtual X display (Xvfb); no accounts exist,
# so nobody can log in. Only the security negotiation is ever exercised.
FROM debian:12.13-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends freerdp2-shadow-x11 xvfb \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home rdp \
    && mkdir -m 1777 /tmp/.X11-unix
USER rdp
ENV DISPLAY=:0
# A stopped container (WSL shuts the distro down) keeps its X lock: remove it.
# Wait up to 30 s for the X socket: on slow CI runners, or when WSL restarts
# every lab container at once, Xvfb takes seconds, and the
# shadow server exits 255 without a display.
CMD ["sh", "-c", "rm -f /tmp/.X0-lock /tmp/.X11-unix/X0; Xvfb :0 -screen 0 800x600x24 -nolisten tcp & i=0; while [ ! -S /tmp/.X11-unix/X0 ] && [ $i -lt 300 ]; do sleep 0.1; i=$((i+1)); done; exec freerdp-shadow-cli /port:3389 /sec:nla"]
