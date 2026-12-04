#!/bin/sh
# Read-only state for lab_state(): the configuration (on disk and as served), when the
# configuration was last reloaded (/-/reload moves it), when the process started (/-/quit
# and a restart move it), the flags that matter, the TSDB snapshots (the admin API's
# snapshot endpoint adds one) and every non-zero request counter of the routes that change
# or query state. Prometheus registers prometheus_http_requests_total for each route at
# start and counts every call whatever its status, so a delete_series or clean_tombstones
# (which leave no file) or a refused /-/quit shows up here. Only these handlers: the
# healthcheck moves the counters of /-/ready, config and targets. GET requests only.
. /lab/lib.sh
sha256sum /lab/prometheus.yml
wget -q -O - "$BASE/api/v1/status/config" | sha256sum
wget -q -O - "$BASE/metrics" \
    | grep -E '^(process_start_time_seconds|prometheus_config_last_reload_success_timestamp_seconds|prometheus_config_last_reload_successful) '
wget -q -O - "$BASE/api/v1/status/flags" | grep -o '"web.enable-[a-z-]*":"[a-z]*"'
echo "snapshots: $(ls /prometheus/snapshots 2>/dev/null | wc -l)"
wget -q -O - "$BASE/metrics" | grep '^prometheus_http_requests_total' \
    | grep -E 'handler="(/api/v1/admin/|/-/quit|/-/reload|/debug/|/api/v1/write|/api/v1/otlp/|/api/v1/query|/federate)' \
    | grep -v ' 0$'
echo "state-changing or query requests: end"
