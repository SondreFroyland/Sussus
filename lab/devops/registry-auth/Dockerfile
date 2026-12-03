# Registry 3 with htpasswd basic auth (bcrypt, the only format it accepts) behind
# TLS, as distribution.github.io/distribution/about/deploying/ describes.
# Lab-only credentials and a throwaway self-signed certificate made at build time.
FROM alpine:3.20 AS secrets
RUN apk add --no-cache openssl apache2-utils \
 && mkdir /out \
 && htpasswd -Bbn labadmin lab-only-not-a-secret > /out/htpasswd \
 && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=172.28.0.121" \
      -keyout /out/registry.key -out /out/registry.crt

FROM registry:3.1.2
COPY --from=secrets /out/ /auth/
ENV REGISTRY_AUTH=htpasswd \
    REGISTRY_AUTH_HTPASSWD_REALM="Lab Registry" \
    REGISTRY_AUTH_HTPASSWD_PATH=/auth/htpasswd \
    REGISTRY_HTTP_TLS_CERTIFICATE=/auth/registry.crt \
    REGISTRY_HTTP_TLS_KEY=/auth/registry.key
