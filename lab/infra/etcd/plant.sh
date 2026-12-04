#!/bin/sh
# Plant three keys once; in rbac mode then create root and turn v3 RBAC on.
set -eu
. /lab/lib.sh
[ -f "$PLANTED" ] && exit 0
i=0
until anon endpoint health >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -gt 240 ] && exit 1
    sleep 0.5
done
anon put /lab/canary "$CANARY" >/dev/null
anon put /lab/app/config '{"replicas": 2}' >/dev/null
anon put /lab/app/feature-flags 'beta=off' >/dev/null
if [ "$LAB_MODE" = rbac ]; then
    anon role add root >/dev/null
    anon user add root --new-user-password="$ROOT_PASSWORD" >/dev/null
    anon user grant-role root root >/dev/null
    anon auth enable >/dev/null
fi
touch "$PLANTED"
