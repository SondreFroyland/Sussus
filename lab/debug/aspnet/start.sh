#!/bin/sh
# Mono FastCGI server in the background, nginx in the foreground.
fastcgi-mono-server4 /applications=/:/srv/app/ /socket=tcp:127.0.0.1:9000 &
exec nginx -c /etc/nginx/lab-aspnet.conf -g 'daemon off;'
