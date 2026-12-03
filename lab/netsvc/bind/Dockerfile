# BIND 9 for the DNS checks. Each service mounts its own named.conf and zone
# files read-only under /etc/bind/lab (see lab/compose.d/netsvc.yml).
# bind9-dnsutils provides dig, used only to snapshot zone state from inside.
FROM debian:12.13-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends bind9 bind9-dnsutils \
    && rm -rf /var/lib/apt/lists/*
CMD ["named", "-g", "-u", "bind", "-c", "/etc/bind/lab/named.conf"]
