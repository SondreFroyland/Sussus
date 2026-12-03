# TLS check family lab image. One image, three services (see compose.d/tls.yml).
# Certificates and keys are generated here at build time, never committed.
FROM nginx:1.27.5

COPY openssl-ca.cnf make-certs.sh /build/
RUN sh /build/make-certs.sh

COPY openssl-legacy.cnf openssl-seclevel0.cnf weak.conf hardened.conf notyet.conf plain.conf \
     /etc/nginx/tls/
