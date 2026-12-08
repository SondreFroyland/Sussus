# Samba 4.19 with samba-dcerpcd, for the Windows checks (docs/lab-windows.md):
# anonymous IPC$ (smb-ms17-010's patched answer) and the DCE/RPC endpoint mapper
# on 135 with or without the Print Spooler's interfaces (print-spooler-running).
# The configuration is mounted at /etc/samba/smb.conf by lab/compose.d/netsvc.yml;
# RPCDS names the samba-dcerpcd helpers to start (empty: smbd only).
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
RUN apt-get update \
    && apt-get install -y --no-install-recommends samba \
    && rm -rf /var/lib/apt/lists/*
COPY start.sh /start.sh
CMD ["sh", "/start.sh"]
