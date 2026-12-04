#!/bin/sh
# Read-only state for lab_state(): the cores, the planted documents, security.json and
# the files directly in the demo core's conf/ directory. A document write shows in the
# documents; a Config API, request-parameter, Schema API or managed-resource write
# changes or adds a file in conf/ (configoverlay.json, params.json, managed-schema.xml,
# _schema_analysis_*.json).
# Uses the Ref Guide's example credential on the hardened twin (lab only).
auth=""
[ "$LAB_SOLR_AUTH" = "true" ] && auth="-u solr:SolrRocks"
curl -fsS $auth 'http://localhost:8983/solr/admin/cores?action=STATUS&indexInfo=false&wt=json' \
    | grep -o '"name":"[^"]*"'
curl -fsS $auth 'http://localhost:8983/solr/demo/select?q=*:*&fl=id,title_s&sort=id%20asc&wt=csv'
sha256sum /var/solr/data/security.json 2>/dev/null || echo "no security.json"
find /var/solr/data/demo/conf -maxdepth 1 -type f -exec sha256sum {} + | sort -k2
