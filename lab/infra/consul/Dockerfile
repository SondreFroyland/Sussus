# Consul for the infra check family (lab/compose.d/infra.yml).
#   LAB_MODE  open: server, no ACLs, enable_script_checks = true (the configuration
#                   Consul itself logs as DANGEROUS; the lab network is internal)
#             acl:  server, ACLs on with default_policy deny, no script checks
# Both plant the same three KV keys (two top-level prefixes) and one service.
FROM hashicorp/consul:1.22.7
ARG LAB_MODE
ENV LAB_MODE=${LAB_MODE}
COPY ${LAB_MODE}.hcl /consul/config/lab.hcl
COPY lab-entrypoint.sh plant.sh lib.sh health.sh state.sh /lab/
RUN chmod 0755 /lab/*.sh
# The image's entrypoint (dumb-init, then docker-entrypoint.sh) runs our script;
# it starts the agent the image's way ("docker-entrypoint.sh agent").
CMD ["/lab/lab-entrypoint.sh"]
