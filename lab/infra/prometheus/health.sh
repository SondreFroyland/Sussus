#!/bin/sh
# Healthy only when the planted configuration is loaded, the self-scrape works and, on the
# auth twin, an anonymous request is refused with 401.
. /lab/lib.sh
if [ "$LAB_MODE" = auth ]; then
    wget -S -O /dev/null http://127.0.0.1:9090/-/ready 2>&1 | grep -q ' 401 ' || exit 1
fi
wget -q -O /dev/null "$BASE/-/ready" || exit 1
wget -q -O - "$BASE/api/v1/status/config" | grep -q 'job_name: node' || exit 1
wget -q -O - "$BASE/api/v1/targets?state=active" | grep -q '"health":"up"' || exit 1
exit 0
