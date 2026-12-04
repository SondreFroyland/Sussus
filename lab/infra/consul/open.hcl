# Weak twin: no acl block (ACLs off) and remote script checks on, without
# http_config.allow_write_http_from. Consul logs this as DANGEROUS at start.
datacenter = "lab1"
node_name = "consul-open"
server = true
bootstrap_expect = 1
client_addr = "0.0.0.0"
ui_config { enabled = true }
disable_update_check = true
enable_script_checks = true
services {
  name = "billing-db"
  port = 5432
}
