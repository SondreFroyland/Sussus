#!/bin/sh
# State of the Vaultwarden twin (see compose.d/products.yml).
#   a: everything is passed on to product-vaultwarden
#   b: /api/version answers 403: the program is recognised, its version is not
set -eu
case "${1:-}" in
a) blocked="" ;;
b) blocked="location /api/version { return 403; }" ;;
*)
    echo "usage: state a|b" >&2
    exit 2
    ;;
esac
cat >/etc/nginx/conf.d/default.conf <<CONF
server {
    listen 80;
    access_log /tmp/access.log;
    $blocked
    location / { proxy_pass http://172.28.0.202:80; }
}
CONF
# At the container's start nginx is not running yet and reads the file itself.
if [ -s /run/nginx.pid ]; then nginx -s reload; fi
