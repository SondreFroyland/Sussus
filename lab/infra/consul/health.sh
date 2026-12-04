#!/bin/sh
# Healthy only when every planted KV key exists and the service is in the catalog
# (read as the lab admin; GETs only).
. /lab/lib.sh
keys=$(call '/v1/kv/?keys' | jq -r 'sort | join(" ")') || exit 1
[ "$keys" = "$KEYS" ] || exit 1
call /v1/catalog/services | jq -e 'has("billing-db") and has("consul")' >/dev/null
