#!/bin/sh
# Read-only snapshot for lab_state() (GETs as the lab admin): every KV key with its
# ModifyIndex and value, the catalog's service names, the agent's registered
# services and checks, and in the acl twin the tokens and the anonymous token's
# policies. A write or a check registration by a scan changes it.
. /lab/lib.sh
call '/v1/kv/?recurse' | jq -r '.[] | "kv \(.Key) \(.ModifyIndex) \(.Value | @base64d)"'
call /v1/catalog/services | jq -r '"catalog \(keys)"'
call /v1/agent/services | jq -r '"agent services \(keys)"'
call /v1/agent/checks | jq -r '"agent checks \(keys)"'
if [ "$LAB_MODE" = acl ]; then
    call /v1/acl/tokens | jq -r '"acl tokens \([.[].AccessorID] | sort)"'
    call /v1/acl/token/00000000-0000-0000-0000-000000000002 \
        | jq -r '"anonymous policies \([(.Policies // [])[].Name])"'
fi
