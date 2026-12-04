#!/bin/sh
# ELMAH_MODE picks config/web.<mode>.config: classic-open, classic-denied (ELMAH's
# default: remote access denied), mvc-open, mvc-default (Elmah.MVC as installed),
# mvc-auth (Elmah.MVC requiresAuthentication). The mvc-* modes add Elmah.Mvc.dll.
# Then PLANT errors (default 3) are written by local requests to Throw.aspx, once
# per container, and /tmp/planted tells the healthcheck they exist.
set -e
mode=${ELMAH_MODE:-classic-open}
cp "/srv/config/web.$mode.config" /srv/app/web.config
case $mode in mvc-*) cp /srv/mvc/Elmah.Mvc.dll /srv/app/bin/ ;; esac
fastcgi-mono-server4 /applications=/:/srv/app/ /socket=tcp:127.0.0.1:9000 &
nginx -c /etc/nginx/lab-elmah.conf -g 'daemon off;' &
if [ ! -e /tmp/planted ]; then
  # nginx answers 502 until Mono is up: -f, or the first plants are lost.
  until curl -sf -o /dev/null http://127.0.0.1:8080/health.txt; do sleep 1; done
  i=1
  while [ "$i" -le "${PLANT:-3}" ]; do
    curl -s -o /dev/null -b 'ASP.NET_SessionId=CANARY-ELMAH-COOKIE' \
      "http://127.0.0.1:8080/Throw.aspx?q=CANARY-ELMAH-QUERY-$i"
    i=$((i + 1))
  done
  touch /tmp/planted
fi
wait
