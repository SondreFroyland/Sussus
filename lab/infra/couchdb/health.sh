#!/bin/bash
# Healthy only when every planted database holds its document and an anonymous
# client sees exactly the state LAB_MODE promises (so a half-run plant.sh, for
# example before the _security PUT, is never healthy).
# Sourced with --functions by plant.sh and state.sh for call/code.
set -u
call() {  # curl as the lab admin (no credentials in admin party)
    if [ -n "${COUCHDB_USER:-}" ]; then
        curl -sS -u "$COUCHDB_USER:$COUCHDB_PASSWORD" "${@:1:$#-1}" "http://127.0.0.1:5984${!#}"
    else
        curl -sS "${@:1:$#-1}" "http://127.0.0.1:5984${!#}"
    fi
}
code() { call -o /dev/null -w '%{http_code}' "$1"; }
anon() { curl -sS -o /dev/null -w '%{http_code}' -H 'Accept: application/json' "http://127.0.0.1:5984$1"; }
[ "${1:-}" = --functions ] && return 0

dbs=(labdb)
[ "$LAB_MODE" = open ] && dbs+=(public 'shared%2Fcatalog')
for db in "${dbs[@]}"; do
    call "/$db" | grep -q '"doc_count":[1-9]' || exit 1
done
case "$LAB_MODE" in
party)
    curl -sS http://127.0.0.1:5984/_session | grep -q '"name":null,"roles":\["_admin"\]' || exit 1
    ;;
hard)
    [ "$(anon /_all_dbs)" = 401 ] && [ "$(anon /labdb)" = 401 ] || exit 1
    ;;
open)
    [ "$(anon /_all_dbs)" = 200 ] && [ "$(anon /labdb)" = 401 ] || exit 1
    [ "$(anon /public)" = 200 ] && [ "$(anon '/shared%2Fcatalog')" = 200 ] || exit 1
    ;;
*) exit 1 ;;
esac
