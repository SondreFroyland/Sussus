#!/bin/sh
# For the lab test's state snapshot: the error-log entries (XmlFileErrorLog, one
# file per error) for the planted errors (/Throw.aspx) and for paths under /elmah
# (elmah.axd, Elmah.MVC's route), except 404s, plus any TestException. ELMAH logs
# every 404 any scanner causes, and other checks' requests elsewhere on the host
# (on Mono: Nmap's POST /sdk, 405; GET /trace.axd with tracing off, 500); these are
# documented in the check and the decision log. An entry for /elmah* means the
# ELMAH check wrote one. Reads only.
cd /srv/app/App_Data
for f in error-*.xml; do
  [ -e "$f" ] || continue
  grep -q 'statusCode="404"' "$f" && continue
  url=$(tr -d '\n' < "$f" | sed -n 's/.*<item name="URL"> *<value string="\([^"]*\)".*/\1/p' | tr 'A-Z' 'a-z')
  case "$url" in
    /elmah* | /throw.aspx) echo "$f $url" ;;
    *) if grep -q 'TestException' "$f"; then echo "$f $url"; fi ;;
  esac
done
