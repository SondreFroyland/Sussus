#!/bin/sh
# Health check of the lab's Gitea (compose.d/products.yml): it answers, and it has a user.
# The first round after the start makes the user; the later ones only see that it was made.
set -eu
wget -qO /dev/null http://127.0.0.1:3000/api/healthz
[ -e /tmp/lab-user ] && exit 0
su-exec git gitea --config /data/gitea/conf/app.ini admin user create --admin \
    --username labadmin --password lab-only-not-a-secret --email labadmin@lab.test \
    --must-change-password=false >/tmp/lab-user.log 2>&1 ||
    grep -q "already exists" /tmp/lab-user.log
touch /tmp/lab-user
