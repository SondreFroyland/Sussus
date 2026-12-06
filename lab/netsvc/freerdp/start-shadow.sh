#!/bin/sh
# FreeRDP's shadow server exits 255 when it cannot open the X display, so start
# it only once Xvfb says it accepts clients. With -displayfd, Xvfb writes the
# display number to that descriptor when it is ready, not when the socket file
# appears. Waits up to 120 s: on a CI runner every lab container starts at once.
# -noreset: by default Xvfb resets itself when its last client disconnects, and
# FreeRDP opens the display, closes it and opens it again within milliseconds; on a
# busy runner the second open landed in the reset and failed ("failed to open
# display: :0", PR #10; decision log "Xvfb reset race").
set -eu
# A stopped container (WSL shuts the distro down) keeps its X lock: remove it.
rm -f /tmp/.X0-lock /tmp/.X11-unix/X0
ready=/tmp/xvfb-ready
rm -f "$ready"
Xvfb :0 -screen 0 800x600x24 -nolisten tcp -noreset -displayfd 3 3>"$ready" &
i=0
while [ ! -s "$ready" ]; do
    if [ "$i" -ge 1200 ] || ! kill -0 $! 2>/dev/null; then
        echo "Xvfb did not become ready" >&2
        exit 1
    fi
    sleep 0.1
    i=$((i + 1))
done
echo "Xvfb ready after $i polls of 0.1 s"
exec freerdp-shadow-cli /port:3389 /sec:nla
