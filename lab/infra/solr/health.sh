#!/bin/sh
# Healthcheck: healthy only in the final state. The documents were loaded (lab-loaded,
# written after the loading Solr stopped), the "demo" core answers with the three planted
# documents, and an anonymous request gets what the twin is for: 401 on the hardened
# twin (security.json active), 200 on the open one.
[ -f /var/solr/data/demo/lab-loaded ] || exit 1
sh /lab/state.sh | grep -q '^lab-3,' || exit 1
want=200
[ "$LAB_SOLR_AUTH" = "true" ] && want=401
code=$(curl -s -o /dev/null -w '%{http_code}' 'http://localhost:8983/solr/admin/info/system?wt=json')
[ "$code" = "$want" ]
