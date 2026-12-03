# xrdp for the RDP check. xrdp has no server-side CredSSP (NLA), so both
# variants are planted weaknesses:
#   SECURITY_LAYER=rdp  standard RDP security only (RC4, no server authentication)
#   SECURITY_LAYER=tls  TLS without NLA
# Only the listener is used: no session manager, no desktop, no accounts.
FROM debian:12.13-slim
ARG SECURITY_LAYER=rdp
RUN apt-get update \
    && apt-get install -y --no-install-recommends xrdp \
    && rm -rf /var/lib/apt/lists/* \
    && sed -i -e "s/^security_layer=.*/security_layer=${SECURITY_LAYER}/" \
              -e "s/^crypt_level=.*/crypt_level=low/" /etc/xrdp/xrdp.ini \
    && grep -E "^(security_layer|crypt_level)=" /etc/xrdp/xrdp.ini
CMD ["xrdp", "--nodaemon"]
