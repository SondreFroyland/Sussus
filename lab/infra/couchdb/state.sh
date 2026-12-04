#!/bin/bash
# Read-only snapshot for lab_state(): the database list and, per planted database,
# its document count, update sequence and _security object (all GETs as the admin).
# Any write by a scan (anonymous writes are possible in party and open) changes it.
set -u
. /lab/health.sh --functions
call /_all_dbs; echo
for db in labdb public 'shared%2Fcatalog'; do
    [ "$(code "/$db")" = 200 ] || continue
    echo "$db $(call "/$db" | grep -o '"doc_count":[0-9]*\|"update_seq":"[^"]*"\|"update_seq":[0-9]*' | tr '\n' ' ')"
    echo "$db _security $(call "/$db/_security")"
done
