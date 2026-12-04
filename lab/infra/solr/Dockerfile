# Apache Solr 9.11.0 standalone with one core ("demo") and three planted documents.
# LAB_SOLR_AUTH=false: the Docker default, no security.json (no authentication at all).
# LAB_SOLR_AUTH=true:  the Ref Guide's example security.json (BasicAuthPlugin,
#                      blockUnknown true) in SOLR_HOME before Solr starts.
# The documents are loaded once, before security.json is put in place, by a Solr bound to
# 127.0.0.1 (start.sh). health.sh passes only in the final state.
FROM solr:9.11.0
COPY security.json docs.json start.sh state.sh health.sh /lab/
ENV SOLR_HEAP=256m \
    LAB_SOLR_AUTH=false
CMD ["bash", "/lab/start.sh"]
