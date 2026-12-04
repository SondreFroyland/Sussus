#!/bin/sh
# Healthy only when the planted keys are in place (and, in rbac mode, RBAC is on).
. /lab/lib.sh
[ -f "$PLANTED" ] || exit 1
[ "$(admin get /lab/canary --print-value-only)" = "$CANARY" ] || exit 1
[ "$(admin get /lab/ --prefix --keys-only | grep -c '^/lab/')" = 3 ] || exit 1
if [ "$LAB_MODE" = rbac ]; then
    # An anonymous read must be refused ("user name is empty").
    if anon get /lab/canary >/dev/null 2>&1; then exit 1; fi
fi
exit 0
