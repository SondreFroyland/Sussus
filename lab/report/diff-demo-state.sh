#!/bin/sh
# Lab target state for the diff demo (see compose.d/report.yml).
#   a: /.git/HEAD is served (http-exposed-git)
#   b: /.git is gone (closed), /.env is served (http-exposed-env, new)
set -eu
root=/usr/share/nginx/html
case "${1:-}" in
a)
    rm -f "$root/.env"
    mkdir -p "$root/.git"
    printf 'ref: refs/heads/main\n' >"$root/.git/HEAD"
    ;;
b)
    rm -rf "$root/.git"
    printf 'APP_ENV=lab\nAPP_DEBUG=true\nAPP_KEY=lab-only-not-a-secret\n' >"$root/.env"
    ;;
*)
    echo "usage: state a|b" >&2
    exit 2
    ;;
esac
