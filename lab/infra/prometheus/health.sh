#!/bin/sh
# Healthy only when the planted configuration is loaded, the self-scrape has run (it works on
# the open and auth twins), on the auth twin an anonymous request is refused with 401, and
# on the prefix variant (.170) the root API path answers 404 and GET / redirects to the
# prefix (what the check discovers).
. /lab/lib.sh
if [ "$LAB_MODE" = auth ]; then
    wget -S -O /dev/null http://127.0.0.1:9090/-/ready 2>&1 | grep -q ' 401 ' || exit 1
fi
if [ "$LAB_MODE" = prefix ]; then
    wget -S -O /dev/null http://127.0.0.1:9090/api/v1/status/buildinfo 2>&1 \
        | grep -q ' 404 ' || exit 1
    wget -S -O /dev/null http://127.0.0.1:9090/ 2>&1 | grep -qi '^ *location: /prom$' || exit 1
fi
wget -q -O /dev/null "$BASE/-/ready" || exit 1
wget -q -O - "$BASE/api/v1/status/config" | grep -q 'job_name: node' || exit 1
TARGETS=$(wget -q -O - "$BASE/api/v1/targets?state=active") || exit 1
if [ "$LAB_MODE" = prefix ]; then
    # The self-scrape asks for /metrics, which moved to /prom/metrics with the prefix: every
    # target is down. Healthy once each has been scraped once (none "unknown").
    echo "$TARGETS" | grep -q '"health":"down"' || exit 1
    echo "$TARGETS" | grep -q '"health":"unknown"' && exit 1
else
    echo "$TARGETS" | grep -q '"health":"up"' || exit 1
fi
exit 0
