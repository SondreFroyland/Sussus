#!/bin/sh
# The directory's content for the lab's state snapshot: every entry and attribute,
# without the operational attributes slapd changes on its own.
slapcat -F /etc/ldap/slapd.d -n 1 -o ldif-wrap=no 2>/dev/null \
  | grep -v -E '^(entryCSN|modifyTimestamp|contextCSN):' | sha256sum
