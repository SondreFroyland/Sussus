# Shared by the lab scripts (sourced). Lab-only values: nothing here is a real secret.
ENDPOINT=http://127.0.0.1:2379
PLANTED=/var/lib/etcd/.lab-planted
CANARY=sussus-lab-etcd-canary
ROOT_PASSWORD=lab-root

# etcdctl as an anonymous client.
anon() { etcdctl --endpoints="$ENDPOINT" "$@"; }

# etcdctl as root once RBAC is on, anonymous before.
admin() {
    if [ "$LAB_MODE" = rbac ] && [ -f "$PLANTED" ]; then
        etcdctl --endpoints="$ENDPOINT" --user="root:$ROOT_PASSWORD" "$@"
    else
        anon "$@"
    fi
}
