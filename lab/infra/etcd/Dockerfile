# etcd for the infra check family (lab/compose.d/infra.yml).
#   LAB_MODE  open: plain HTTP client port, no client certificates, v3 RBAC never set up
#             rbac: the same with a root user and "etcdctl auth enable" (RBAC on)
# Both plant the same three keys under /lab/.
# The official image is distroless (no sh); the static etcd and etcdctl binaries are
# copied onto Alpine so the lab scripts and "docker compose exec ... sh -c" work.
FROM gcr.io/etcd-development/etcd:v3.6.17 AS etcd

FROM alpine:3.20.3
COPY --from=etcd /usr/local/bin/etcd /usr/local/bin/etcdctl /usr/local/bin/
ARG LAB_MODE
ENV LAB_MODE=${LAB_MODE}
COPY lab-entrypoint.sh plant.sh lib.sh health.sh state.sh /lab/
RUN test "$LAB_MODE" = open -o "$LAB_MODE" = rbac && chmod 0755 /lab/*.sh
CMD ["/lab/lab-entrypoint.sh"]
