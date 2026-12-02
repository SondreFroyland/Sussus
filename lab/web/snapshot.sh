#!/bin/sh
# State of the web family's planted services, for the state-unchanged check:
# run it before and after a scan (from lab/) and compare the two outputs.
# Content and configuration hashes (logs and Tomcat's work/ excluded), plus
# each container's start time and restart count.
set -eu
dc() { docker compose -f docker-compose.yml -f compose.d/web.yml "$@"; }

hashes() { # service, directories...
    service=$1
    shift
    echo "== $service"
    dc exec -T "$service" sh -c 'find "$@" -type f -exec sha256sum {} + | sort -k2' sh "$@"
    cid=$(dc ps -q "$service")
    docker inspect -f '{{.State.StartedAt}} restarts={{.RestartCount}}' "$cid"
}

hashes web-weak-apache /var/www/html /etc/apache2
hashes web-hard-apache /var/www/html /etc/apache2
hashes web-weak-nginx /usr/share/nginx/html /etc/nginx
hashes web-hard-nginx /usr/share/nginx/html /etc/nginx
hashes web-tomcat /usr/local/tomcat/webapps /usr/local/tomcat/conf
hashes web-tomcat-open /usr/local/tomcat/webapps /usr/local/tomcat/conf
hashes web-stock-httpd /usr/local/apache2/htdocs /usr/local/apache2/conf
