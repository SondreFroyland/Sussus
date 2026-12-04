# CouchDB for the infra check family (lab/compose.d/infra.yml).
#   COUCHDB_VERSION  exact tag of the official image (2.3.1 or 3.5.1)
#   LAB_MODE         party: no admin (admin party, 2.x only)
#                    hard:  an admin and the stock settings
#                    open:  an admin, admin_only_all_dbs = false, two databases opened
ARG COUCHDB_VERSION=3.5.1
FROM couchdb:${COUCHDB_VERSION}
ARG LAB_MODE
ENV LAB_MODE=${LAB_MODE}
# Sorts before the entrypoint's docker.ini, so CouchDB keeps writing runtime changes
# (the hashed admin password) to docker.ini as the image intends.
COPY ini/${LAB_MODE}.ini /opt/couchdb/etc/local.d/10-lab.ini
COPY lab-entrypoint.sh plant.sh health.sh state.sh /lab/
RUN chmod 0755 /lab/*.sh
ENTRYPOINT ["tini", "--", "/lab/lab-entrypoint.sh"]
CMD ["/opt/couchdb/bin/couchdb"]
