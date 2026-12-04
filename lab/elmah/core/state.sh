#!/bin/bash
# For the lab test's state snapshot: ElmahCore's error-log entries (id, status,
# type, path) for the planted errors (/boom) and for paths under /elmah, except
# 404s, read from the app's loopback-only /lab-count with bash's /dev/tcp (the
# aspnet image has no curl). ElmahCore logs every empty 404 any scanner causes
# and other checks' requests elsewhere on the host (documented in the check and
# the decision log); an entry for /elmah* means the ELMAH check wrote one. Reads only.
exec 3<>/dev/tcp/127.0.0.1/8080
printf 'GET /lab-count HTTP/1.0\r\nHost: localhost\r\n\r\n' >&3
sed '1,/^\r$/d' <&3 | awk '$2 != "404" && (tolower($4) ~ /^\/elmah/ || $4 == "/boom")'
