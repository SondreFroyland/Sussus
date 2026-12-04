#!/bin/bash
# Lab Solr: create the "demo" core, load the planted documents once with a Solr that
# listens on 127.0.0.1 only, then put security.json in place (when LAB_SOLR_AUTH=true)
# and run Solr in the foreground. docker-entrypoint.sh has run init-var-solr already.
set -euo pipefail

precreate-core demo
if [[ ! -f /var/solr/data/demo/lab-loaded ]]; then
    rm -f /var/solr/data/security.json
    # The image sets SOLR_JETTY_HOST=0.0.0.0, which wins over start-local-solr's
    # -Djetty.host=localhost on Solr 9: without this the hardened twin would be an open
    # Solr on the lab network while the documents load.
    SOLR_JETTY_HOST=127.0.0.1 start-local-solr
    # The core may still be loading (503): curl retries that.
    curl -fsS --retry 30 --retry-delay 2 -H 'Content-Type: application/json' --data-binary @/lab/docs.json \
        'http://localhost:8983/solr/demo/update?commit=true'
    stop-local-solr
fi
if [[ "${LAB_SOLR_AUTH}" == "true" ]]; then
    cp /lab/security.json /var/solr/data/security.json
fi
# Marked only now, with Solr stopped and security.json in place: health.sh requires it.
touch /var/solr/data/demo/lab-loaded
exec solr-fg
