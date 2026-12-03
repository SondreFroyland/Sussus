# Samba file server for the SMB checks. The configuration (weak or hardened)
# is mounted read-only at /etc/samba/smb.conf by lab/compose.d/netsvc.yml.
FROM debian:12.13-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends samba \
    && rm -rf /var/lib/apt/lists/*
CMD ["smbd", "--foreground", "--no-process-group", "--debug-stdout"]
