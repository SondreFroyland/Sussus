#!/bin/bash
# Read-only snapshot for lab_state(): the database list and, per planted database,
# its document count, update sequence and _security object, and a hash of the node's
# configuration (all GETs as the admin). A document write by a scan (anonymous writes
# are possible in party and open) moves a count or sequence; a configuration write
# (for example creating an admin, which ends admin party) changes the hash. In party
# `call` sends no credentials, so once an admin exists the answer becomes 401 and the
# hash changes as well.
set -u
. /lab/health.sh --functions
call /_all_dbs; echo
for db in labdb public 'shared%2Fcatalog'; do
    [ "$(code "/$db")" = 200 ] || continue
    echo "$db $(call "/$db" | grep -o '"doc_count":[0-9]*\|"update_seq":"[^"]*"\|"update_seq":[0-9]*' | tr '\n' ' ')"
    echo "$db _security $(call "/$db/_security")"
done
echo "_config $(call /_node/_local/_config | sha256sum)"
