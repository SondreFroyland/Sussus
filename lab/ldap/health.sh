#!/bin/sh
# Healthy once the planted tree is served and an anonymous client sees the promised state.
#   health.sh <variant>   open | refused | disallow | requirebind | seconddb
set -u
H=${LDAP_URI:-ldap://127.0.0.1:389}
B=dc=lab,dc=example
# positive control: the lab account sees all 8 entries
n=$(ldapsearch -x -LLL -H $H -D uid=scan,ou=people,$B -w lab-health-only -b $B '(objectClass=*)' 1.1 | grep -c '^dn:')
[ "$n" = 8 ] || exit 1
# ldapsearch -x always sends the anonymous simple bind first and stops if it is refused,
# so the disallow variant (bind refused, searches answered) is only half checked here;
# the lab test checks the other half.
m=$(ldapsearch -x -LLL -H $H -b $B '(objectClass=*)' 1.1 2>/dev/null | grep -c '^dn:')
case $1 in
  open) [ "$m" = 8 ] ;;
  refused) [ "$m" = 0 ] ;;
  disallow)
    ldapsearch -x -H $H -b '' -s base 1.1 >/dev/null 2>&1
    [ $? = 48 ] ;;  # inappropriateAuthentication: the anonymous bind is refused
  requirebind)
    [ "$m" = 8 ] && slapcat -n 0 -F /etc/ldap/slapd.d 2>/dev/null | grep -qx 'olcRequires: bind' ;;
  seconddb)
    o=$(ldapsearch -x -LLL -H $H -b dc=open,dc=example '(objectClass=*)' 1.1 2>/dev/null | grep -c '^dn:')
    [ "$m" = 0 ] && [ "$o" = 3 ] ;;
  *) exit 1 ;;
esac
