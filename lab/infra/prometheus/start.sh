#!/bin/sh
# Starts Prometheus with the flags of the lab mode (see Dockerfile).
set -e
case "$LAB_MODE" in
    open) set -- --web.enable-admin-api --web.enable-lifecycle ;;
    auth) set -- --web.config.file=/lab/web.yml ;;
    *) echo "LAB_MODE must be open or auth" >&2; exit 1 ;;
esac
exec /bin/prometheus --config.file=/lab/prometheus.yml --storage.tsdb.path=/prometheus "$@"
