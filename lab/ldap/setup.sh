#!/bin/sh
# Build-time configuration of the lab directory. Paths overridable for a dry run outside Docker.
set -eu
VARIANT=$1
CONF=${CONF_DIR:-/etc/ldap/slapd.d}
DB=${DB_DIR:-/var/lib/ldap}
RUN=${RUN_DIR:-/var/run/slapd}
LAB=${LAB_DIR:-/lab}
SUFFIX=dc=lab,dc=example
rm -rf "$CONF" "$DB"; mkdir -p "$CONF" "$DB" "$RUN"
# Lab-only root password; never used by the scanner.
PW=$(slappasswd -s lab-admin-secret)
sed -e "s#@SUFFIX@#$SUFFIX#" -e "s#@PASSWORD@#$PW#" \
    -e "s#/var/run/slapd#$RUN#g" -e "s#olcDbDirectory: /var/lib/ldap#olcDbDirectory: $DB#" \
    /usr/share/slapd/slapd.init.ldif > "$LAB/init.ldif"
slapadd -n0 -F "$CONF" -l "$LAB/init.ldif"
slapadd -n1 -F "$CONF" -q -l "$LAB/tree.ldif"
case $VARIANT in
  open) ;;
  acl|authc|disallow|requirebind) slapmodify -n0 -F "$CONF" -l "$LAB/variant-$VARIANT.ldif" ;;
  *) echo "unknown VARIANT $VARIANT" >&2; exit 1 ;;
esac
rm -f "$LAB/init.ldif"
if id openldap >/dev/null 2>&1; then chown -R openldap:openldap "$CONF" "$DB" "$RUN"; fi
