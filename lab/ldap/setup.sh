#!/bin/sh
# Build-time configuration of the lab directory. Paths overridable for a dry run outside Docker.
set -eu
VARIANT=$1
CONF=${CONF_DIR:-/etc/ldap/slapd.d}
DB=${DB_DIR:-/var/lib/ldap}
DB2=${DB2_DIR:-/var/lib/ldap-open}
RUN=${RUN_DIR:-/var/run/slapd}
LAB=${LAB_DIR:-/lab}
SUFFIX=dc=lab,dc=example
rm -rf "$CONF" "$DB" "$DB2"; mkdir -p "$CONF" "$DB" "$RUN"
# Lab-only root password; never used by the scanner.
PW=$(slappasswd -s lab-admin-secret)
sed -e "s#@SUFFIX@#$SUFFIX#" -e "s#@PASSWORD@#$PW#" \
    -e "s#/var/run/slapd#$RUN#g" -e "s#olcDbDirectory: /var/lib/ldap#olcDbDirectory: $DB#" \
    /usr/share/slapd/slapd.init.ldif > "$LAB/init.ldif"
if [ "$VARIANT" = seconddb ]; then
  # A second database after the first, so the root DSE lists dc=lab first and
  # dc=open second. slapadd -n0 cannot add a database to a loaded cn=config.
  mkdir -p "$DB2"
  printf '\n' >> "$LAB/init.ldif"
  sed -e "s#olcDbDirectory: /var/lib/ldap-open#olcDbDirectory: $DB2#" "$LAB/second-db.ldif" >> "$LAB/init.ldif"
fi
slapadd -n0 -F "$CONF" -l "$LAB/init.ldif"
# Not with -q: that makes data.mdb as large as olcDbMaxSize, 1 GB on disk. slapd opening it
# copied all of it into the container, and was OOM-killed or late on GitHub's runner.
slapadd -n1 -F "$CONF" -l "$LAB/tree.ldif"
case $VARIANT in
  open) ;;
  acl|authc|disallow|requirebind) slapmodify -n0 -F "$CONF" -l "$LAB/variant-$VARIANT.ldif" ;;
  seconddb)
    slapadd -n2 -F "$CONF" -l "$LAB/second-tree.ldif"
    slapmodify -n0 -F "$CONF" -l "$LAB/variant-acl.ldif" ;;
  *) echo "unknown VARIANT $VARIANT" >&2; exit 1 ;;
esac
rm -f "$LAB/init.ldif"
if id openldap >/dev/null 2>&1; then chown -R openldap:openldap "$CONF" "$DB" "$RUN"; fi
if [ -d "$DB2" ] && id openldap >/dev/null 2>&1; then chown -R openldap:openldap "$DB2"; fi
