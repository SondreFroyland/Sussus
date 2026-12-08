#!/bin/sh
# The directory's content for the lab's state snapshot: every entry and attribute of the
# data databases (the second only in variant seconddb), without the operational
# attributes slapd changes on its own.
for n in 1 2; do slapcat -F /etc/ldap/slapd.d -n $n -o ldif-wrap=no 2>/dev/null; done \
  | grep -v -E '^(entryCSN|modifyTimestamp|contextCSN):' | sha256sum
