#!/bin/sh
# Lab setup, not the check: once the server has elected itself leader, create the
# KV keys. "-cas -modify-index=0" only creates a missing key, so a restart of the
# container (the data directory is kept) changes nothing.
. /lab/lib.sh
i=0
until call /v1/status/leader 2>/dev/null | grep -q ':8300'; do
    i=$((i + 1))
    [ "$i" -gt 120 ] && { echo "plant: no leader" >&2; exit 1; }
    sleep 1
done
for key in $KEYS; do
    case "$key" in
        config/app/feature_x) value=on ;;
        config/app/greeting) value="hello from the sussus lab" ;;
        *) value=sussus-lab-canary ;;
    esac
    j=0
    until consul kv get "$key" >/dev/null 2>&1 \
        || consul kv put -cas -modify-index=0 "$key" "$value" >/dev/null 2>&1; do
        j=$((j + 1))
        [ "$j" -gt 60 ] && { echo "plant: cannot write $key" >&2; exit 1; }
        sleep 1
    done
done
