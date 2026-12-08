#!/bin/sh
# Healthy once the planted tree is served and an anonymous client sees the promised state.
#   health.sh <expect>   expect: open | refused | control-only (disallow: ldapsearch cannot skip the Bind)
set -u
H=${LDAP_URI:-ldap://127.0.0.1:389}
B=dc=lab,dc=example
# positive control: the lab account sees all 8 entries
n=$(ldapsearch -x -LLL -H $H -D uid=scan,ou=people,$B -w lab-health-only -b $B '(objectClass=*)' 1.1 | grep -c '^dn:')
[ "$n" = 8 ] || exit 1
# anonymous without a Bind is not possible with ldapsearch (-x always binds), so use the
# anonymous simple Bind; the disallow variant is checked by the lab test instead.
m=$(ldapsearch -x -LLL -H $H -b $B '(objectClass=*)' 1.1 2>/dev/null | grep -c '^dn:')
case $1 in
  open) [ "$m" = 8 ] ;;
  refused) [ "$m" = 0 ] ;;
  control-only) true ;;
esac
