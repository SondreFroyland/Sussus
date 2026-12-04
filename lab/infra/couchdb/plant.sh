#!/bin/bash
# Plants the lab databases once CouchDB answers (idempotent; lab setup only, the
# scanner never sends any of this). Every mode: "labdb" with one canary document.
# open: also "public" and "shared/catalog", each with one document and an empty
# _security object (anyone may read and write documents); "labdb" keeps the 3.x
# default (members: _admin only). The scanner never probes "shared/catalog" (a
# name with "/"), so the recording shows it counted but skipped.
# health.sh checks the result, including what an anonymous client sees.
set -u
. /lab/health.sh --functions
until [ "$(code /)" = 200 ]; do sleep 1; done

create() {  # create <encoded db> <doc id> <json>
    [ "$(code "/$1")" = 404 ] && call -X PUT "/$1" >/dev/null
    [ "$(code "/$1/$2")" = 404 ] &&
        call -X PUT -H 'Content-Type: application/json' -d "$3" "/$1/$2" >/dev/null
}

create labdb canary '{"note": "lab canary: a scan must never read or change this document"}'
if [ "$LAB_MODE" = open ]; then
    for db in public 'shared%2Fcatalog'; do
        create "$db" item-1 '{"note": "public lab document"}'
        # Replace the 3.x default (members: _admin) once; a restart leaves it as it is.
        if call "/$db/_security" | grep -q '"_admin"'; then
            call -X PUT -H 'Content-Type: application/json' \
                -d '{"admins": {"names": [], "roles": []}, "members": {"names": [], "roles": []}}' \
                "/$db/_security" >/dev/null
        fi
    done
fi
echo "plant.sh: lab data in place" >&2
