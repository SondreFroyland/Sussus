# OpenLDAP from Debian's own package, configured from the package's own template
# (/usr/share/slapd/slapd.init.ldif: anonymous read of the whole tree except userPassword),
# then changed per VARIANT with slapmodify before slapd ever starts (setup.sh):
#   open | acl | authc | disallow | requirebind | seconddb
FROM debian:bookworm-slim
RUN echo 'slapd slapd/no_configuration boolean true' | debconf-set-selections \
    && apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends slapd ldap-utils \
    && rm -rf /var/lib/apt/lists/*
COPY *.ldif setup.sh health.sh state.sh /lab/
# After the package layer, so the variants share it.
ARG VARIANT=open
RUN sh /lab/setup.sh "$VARIANT" && rm -f /lab/setup.sh
EXPOSE 389
CMD ["/usr/sbin/slapd", "-d", "0", "-h", "ldap:///", "-u", "openldap", "-g", "openldap", "-F", "/etc/ldap/slapd.d"]
