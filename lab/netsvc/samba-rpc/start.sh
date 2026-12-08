#!/bin/sh
# smbd in the foreground; samba-dcerpcd beside it when RPCDS names helpers.
# `disable spoolss = yes` does not keep samba-dcerpcd --libexec-rpcds from
# registering MS-RPRN (checked 2026-12-08), so the helpers are named one by one.
set -e
if [ -n "$RPCDS" ]; then
    helpers=""
    for name in $RPCDS; do helpers="$helpers /usr/libexec/samba/$name"; done
    # shellcheck disable=SC2086
    /usr/libexec/samba/samba-dcerpcd --foreground --no-process-group --debug-stdout $helpers &
fi
exec smbd --foreground --no-process-group --debug-stdout
