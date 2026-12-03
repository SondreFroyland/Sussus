#!/usr/bin/env bash
# State snapshot of the services family's lab targets, for the
# state-unchanged test: run it before and after a scan and diff the output.
# Run from lab/ with the services up. Reads only; it never writes to a target.
#
# Covers: start time and restart count of every container (a crash or restart
# shows here), MongoDB databases, collections and document counts (.31 open,
# .81 with auth), Elasticsearch indices and document counts (.83 open, .84
# secured), Memcached item counters (.32), and digests of the files served by
# FTP (.21) and rsync (.87, .88). Memcached .82 (-Y) is not snapshotted:
# reading it needs an authentication step that is itself a "set" command, so
# only its restart count is checked. The docker stubs, VNC and Telnet hold no
# data. Elasticsearch .83/.84 run a healthcheck that creates the index
# lab-planted only if it is missing, so the index list must still be equal.
set -euo pipefail
dc() { docker compose -f docker-compose.yml -f compose.d/services.yml "$@"; }

SERVICES="ftp mongo memcached svc-ftp-noanon svc-mongo-auth svc-memcached-auth svc-es-open
svc-es-secured svc-docker-open svc-docker-denied svc-rsync-open svc-rsync-closed svc-vnc-open
svc-vnc-password svc-telnet svc-port23-http"

echo "## containers"
for s in $SERVICES; do
    docker inspect -f "$s {{.State.StartedAt}} restarts={{.RestartCount}} {{.State.Status}}" \
        "$(dc ps -q "$s")"
done

MONGO_JS='db.getMongo().getDBNames().sort().forEach(function (n) {
  var d = db.getSiblingDB(n);
  d.getCollectionNames().sort().forEach(function (c) {
    if (n === "config" && c === "system.sessions") return;  // expires on its own
    print(n + "." + c + " " + d.getCollection(c).countDocuments({}));
  });
});'
echo "## mongo .31"
dc exec -T mongo mongo --quiet --eval "$MONGO_JS"
echo "## mongo .81"
dc exec -T svc-mongo-auth mongo --quiet -u labadmin -p lab-only-not-a-secret \
    --authenticationDatabase admin --eval "$MONGO_JS"

echo "## elasticsearch .83"
dc exec -T svc-es-open curl -fsS 'localhost:9200/_cat/indices?h=index,uuid,docs.count&s=index'
echo "## elasticsearch .84"
dc exec -T svc-es-secured curl -fsS -u elastic:lab-only-not-a-secret \
    'localhost:9200/_cat/indices?h=index,uuid,docs.count&s=index'

echo "## memcached .32 (item counters only; connection counters change with every client)"
dc exec -T memcached bash -c 'exec 3<>/dev/tcp/127.0.0.1/11211; printf "stats\r\nquit\r\n" >&3;
    tr -d "\r" <&3 | grep -E "^STAT (curr_items|total_items|evictions) "'

echo "## ftp .21 files"
dc exec -T ftp sh -c 'find /srv/ftp -type f -exec sha256sum {} + | sort'
echo "## rsync .87 files"
dc exec -T svc-rsync-open sh -c 'find /srv -type f -exec sha256sum {} + | sort'
echo "## rsync .88 files"
dc exec -T svc-rsync-closed sh -c 'find /srv -type f -exec sha256sum {} + | sort'
