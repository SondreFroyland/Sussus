#!/bin/sh
# Shared by plant.sh, health.sh and state.sh (sourced). The acl twin's management
# token is a lab-only UUID (acl.hcl); the open twin needs none.
if [ "$LAB_MODE" = acl ]; then
    CONSUL_HTTP_TOKEN=c0ffee00-1ab0-4000-8000-000000000156
    export CONSUL_HTTP_TOKEN
fi
# GET from the local agent as the lab admin.
call() {
    if [ -n "${CONSUL_HTTP_TOKEN:-}" ]; then
        curl -sS -H "X-Consul-Token: $CONSUL_HTTP_TOKEN" "http://127.0.0.1:8500$1"
    else
        curl -sS "http://127.0.0.1:8500$1"
    fi
}
# The planted KV keys: three keys under two top-level prefixes.
KEYS="config/app/feature_x config/app/greeting lab/canary"
