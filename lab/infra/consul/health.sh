#!/bin/sh
# Healthy only when every planted KV key exists and the service is in the catalog
# (read as the lab admin; GETs only) and, on the acl twin, an anonymous request sees
# none of it: 403 on /v1/agent/self, no KV keys and an empty catalog. With ACLs off
# the admin token is ignored, so the admin reads alone would also pass there.
. /lab/lib.sh
keys=$(call '/v1/kv/?keys' | jq -r 'sort | join(" ")') || exit 1
[ "$keys" = "$KEYS" ] || exit 1
call /v1/catalog/services | jq -e 'has("billing-db") and has("consul")' >/dev/null || exit 1
if [ "$LAB_MODE" = acl ]; then
    anon() { curl -sS "$@"; }
    [ "$(anon -o /dev/null -w '%{http_code}' http://127.0.0.1:8500/v1/agent/self)" = 403 ] || exit 1
    anon 'http://127.0.0.1:8500/v1/kv/?keys' | jq -e '. == []' >/dev/null || exit 1
    anon http://127.0.0.1:8500/v1/catalog/services | jq -e '. == {}' >/dev/null || exit 1
fi
