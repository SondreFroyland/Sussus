# Samba 4.19 Active Directory domain controller (realm LAB.TEST), provisioned at
# build time and run without privileges: its NT ACLs go to a tdb (xattr_tdb)
# because an unprivileged container cannot write security.* xattrs. It offers
# Kerberos (88) and LDAP (389, 636, 3268, 3269) and registers no Print Spooler:
# a real DC for the negative side of print-spooler-running's DC rating.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
RUN apt-get update \
    && apt-get install -y --no-install-recommends samba samba-ad-dc samba-ad-provision \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/samba/smb.conf \
    && samba-tool domain provision --realm=LAB.TEST --domain=LAB --server-role=dc \
         --dns-backend=SAMBA_INTERNAL --host-name=dc1 --adminpass='Lab-DC-admin-1' \
         --option='vfs objects = dfs_samba4 acl_xattr xattr_tdb' \
         --option='xattr_tdb:file = /var/lib/samba/xattr.tdb' \
         --option='interfaces = eth0' --option='bind interfaces only = yes' \
         > /var/log/provision.log 2>&1
CMD ["samba", "--foreground", "--no-process-group", "--debug-stdout"]
