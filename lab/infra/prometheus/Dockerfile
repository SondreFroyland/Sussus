# Prometheus for the infra check family (lab/compose.d/infra.yml).
#   LAB_MODE  open: no authentication, --web.enable-admin-api --web.enable-lifecycle
#             auth: the same configuration without those flags, basic auth via
#                   --web.config.file (lab user labadmin, password lab-prom-pass)
#             prefix: no authentication, admin/lifecycle off, --web.route-prefix=/prom
#                   (the API moves under /prom, GET / answers 302 Location: /prom)
# All load the same planted configuration (prometheus.yml) and scrape themselves.
# The image has BusyBox (sh, wget) for the lab scripts.
FROM prom/prometheus:v3.16.0
ARG LAB_MODE
ENV LAB_MODE=${LAB_MODE}
USER root
COPY start.sh health.sh state.sh lib.sh prometheus.yml web.yml /lab/
RUN test "$LAB_MODE" = open -o "$LAB_MODE" = auth -o "$LAB_MODE" = prefix \
    && chmod 0755 /lab/*.sh && chmod 0644 /lab/*.yml
USER nobody
ENTRYPOINT ["/lab/start.sh"]
CMD []
